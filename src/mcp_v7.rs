use std::path::Path;

use fang::json::JsonValue;

use crate::binfmt::inspect_binary_offline;
use crate::cluster_sim::run_cluster_sim;
use crate::contract_advisor::{advise_file, check_liskov};
use crate::datastruct::{BloomFilter, PrefixTrie, SlotMap};
use crate::re_bridge::ReConfig;
use crate::re_diff::diff_binaries;
use crate::release_check::{bench_diff, run_release_check};
use crate::scheduler::{simulate_timeline, CronExpr};
use crate::wire_proto::{
    cbor_decode, parse_http1_request, proto_decode_fields, proto_encode_varint, ws_decode_frame,
    ws_encode_frame,
};
use crate::xml_svg::{parse_xml_elements, render_svg_bar_chart};

fn tool_def(name: &str, desc: &str, props: Vec<(&str, JsonValue)>, req: &[&str]) -> JsonValue {
    JsonValue::obj(vec![
        ("name", JsonValue::Str(name.into())),
        ("description", JsonValue::Str(desc.into())),
        (
            "inputSchema",
            JsonValue::obj(vec![
                ("type", JsonValue::Str("object".into())),
                ("properties", JsonValue::obj(props)),
                ("required", JsonValue::Array(req.iter().map(|s| JsonValue::Str((*s).into())).collect())),
            ]),
        ),
    ])
}

fn str_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("string".into())), ("description", JsonValue::Str(desc.into()))])
}
fn bool_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("boolean".into())), ("description", JsonValue::Str(desc.into()))])
}
fn int_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("integer".into())), ("description", JsonValue::Str(desc.into()))])
}

fn parse_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex input must have even length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        out.push(u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "invalid hex byte")?);
    }
    Ok(out)
}

pub fn tools_list_v7() -> Vec<JsonValue> {
    vec![
        tool_def("fb_binfmt", "Offline PE/ELF/Mach-O/WASM header, section SHA-256 & entropy analyzer (binfmt_kernel).", vec![("file", str_prop("Path to binary"))], &["file"]),
        tool_def("fb_datastruct", "Verified generational SlotMap, depth-bounded PrefixTrie, or BloomFilter operations (datastruct_kernel).", vec![("op", str_prop("slotmap|trie|bloom")), ("items", str_prop("CSV items")), ("query", str_prop("Prefix or lookup key"))], &["op"]),
        tool_def("fb_schedule", "Verified 5-field cron next-fire calculator or virtual timeline simulator (schedule_kernel).", vec![("op", str_prop("cron-next|timeline")), ("expr", str_prop("Cron expr for cron-next")), ("epoch", int_prop("Start UTC epoch seconds")), ("duration_secs", int_prop("Timeline duration"))], &["op"]),
        tool_def("fb_wire", "Parse HTTP/1.1, round-trip RFC-6455 WebSocket frames, decode Protobuf or CBOR (wire_kernel).", vec![("op", str_prop("http|ws|proto|cbor")), ("payload", str_prop("Raw text, int, or hex bytes"))], &["op", "payload"]),
        tool_def("fb_contract_advisor", "Score Fang pub fn contracts (0-100) or verify Liskov compatibility (contract_advisor_kernel).", vec![("file", str_prop("Primary .fg file")), ("new_file", str_prop("Optional new .fg file for Liskov check"))], &["file"]),
        tool_def("fb_re_diff", "Diff two binaries by section SHA-256, entropy delta, and optional Zword function diff.", vec![("old_bin", str_prop("Old binary path")), ("new_bin", str_prop("New binary path")), ("use_zword", bool_prop("Include Zword function diff"))], &["old_bin", "new_bin"]),
        tool_def("fb_cluster_sim", "Deterministic Raft-lite consensus simulator with network partition/heal & safety invariants.", vec![("nodes", int_prop("Cluster size (3..=9)")), ("ticks", int_prop("Ticks (1..=200)")), ("seed", int_prop("RNG seed")), ("partition_at", int_prop("Optional partition tick")), ("heal_at", int_prop("Optional heal tick"))], &[]),
        tool_def("fb_xml_svg", "Zero-dep XML/HTML element extractor or dark-theme SVG bar chart renderer.", vec![("op", str_prop("xml|chart")), ("input", str_prop("XML text or k:v CSV for chart")), ("title", str_prop("Chart title"))], &["op", "input"]),
        tool_def("fb_release_check", "All-in-one release quality gate (embedded kernels, DAG, ratchet, <=750 lines, secret scan).", vec![("dir", str_prop("Workspace root"))], &[]),
        tool_def("fb_bench_diff", "Compare two saved bench/profile JSON files and compute per-benchmark microsecond deltas.", vec![("base_json", str_prop("Baseline JSON path")), ("head_json", str_prop("Head JSON path"))], &["base_json", "head_json"]),
    ]
}

fn dispatch_datastruct(args: &JsonValue) -> Result<JsonValue, String> {
    let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
    let items_csv = args.get("items").and_then(|v| v.as_str()).unwrap_or("alpha,beta");
    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
    let items: Vec<&str> = items_csv.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    match op {
        "slotmap" => {
            let mut sm = SlotMap::new();
            let mut handles = Vec::new();
            for &it in &items {
                handles.push(sm.insert(it.to_string())?);
            }
            let stale_rejected = if let Some(h) = handles.first().copied() {
                let _ = sm.remove(h);
                sm.get(h).is_none()
            } else {
                true
            };
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(stale_rejected)),
                ("inserted", JsonValue::Int(items.len() as i64)),
                ("stale_rejected", JsonValue::Bool(stale_rejected)),
            ]))
        }
        "trie" => {
            let mut trie = PrefixTrie::new();
            for &it in &items {
                trie.insert(it)?;
            }
            let matches = trie.autocomplete(query, 64);
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("matches", JsonValue::Array(matches.into_iter().map(JsonValue::Str).collect())),
            ]))
        }
        "bloom" => {
            let mut bf = BloomFilter::new(1024);
            for &it in &items {
                bf.insert(it);
            }
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("might_contain", JsonValue::Bool(bf.might_contain(query))),
            ]))
        }
        other => Err(format!("unknown datastruct op '{}'", other)),
    }
}

fn dispatch_schedule(args: &JsonValue) -> Result<JsonValue, String> {
    let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
    let epoch = match args.get("epoch") { Some(JsonValue::Int(n)) if *n >= 0 => *n as u64, _ => 0 };
    match op {
        "cron-next" => {
            let expr = args.get("expr").and_then(|v| v.as_str()).unwrap_or("*/5 * * * *");
            let next = CronExpr::parse(expr)?.next_fire_after(epoch);
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(next.is_some())),
                ("next_epoch", next.map(|t| JsonValue::Int(t as i64)).unwrap_or(JsonValue::Null)),
            ]))
        }
        "timeline" => {
            let dur = match args.get("duration_secs") { Some(JsonValue::Int(n)) if *n > 0 => *n as u64, _ => 3600 };
            simulate_timeline(&[("heartbeat", "*/15 * * * *"), ("rollup", "0 * * * *")], epoch, dur)
        }
        other => Err(format!("unknown schedule op '{}'", other)),
    }
}

fn dispatch_wire(args: &JsonValue) -> Result<JsonValue, String> {
    let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
    let payload = args.get("payload").and_then(|v| v.as_str()).ok_or("missing payload")?;
    match op {
        "http" => parse_http1_request(&payload.replace("\\r\\n", "\r\n").replace("\\n", "\n")),
        "ws" => {
            let frame = ws_encode_frame(1, payload.as_bytes(), Some([0x11, 0x22, 0x33, 0x44]))?;
            let (opcode, dec) = ws_decode_frame(&frame)?;
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(dec == payload.as_bytes())),
                ("opcode", JsonValue::Int(opcode as i64)),
                ("frame_bytes", JsonValue::Int(frame.len() as i64)),
            ]))
        }
        "proto" => {
            let bytes = if let Ok(n) = payload.parse::<u64>() {
                let mut b = vec![0x08];
                b.extend_from_slice(&proto_encode_varint(n));
                b
            } else {
                parse_hex(payload)?
            };
            proto_decode_fields(&bytes)
        }
        "cbor" => Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("value", cbor_decode(&parse_hex(payload)?)?)])),
        other => Err(format!("unknown wire op '{}'", other)),
    }
}

pub fn try_dispatch_v7(re_cfg: &ReConfig, name: &str, args: &JsonValue) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_binfmt" => Some(match args.get("file").and_then(|v| v.as_str()) {
            Some(f) => inspect_binary_offline(Path::new(f)),
            None => Err("missing file".into()),
        }),
        "fb_datastruct" => Some(dispatch_datastruct(args)),
        "fb_schedule" => Some(dispatch_schedule(args)),
        "fb_wire" => Some(dispatch_wire(args)),
        "fb_contract_advisor" => Some(match args.get("file").and_then(|v| v.as_str()) {
            Some(f) => match args.get("new_file").and_then(|v| v.as_str()) {
                Some(nf) => check_liskov(Path::new(f), Path::new(nf)).map(|(_, j)| j),
                None => advise_file(Path::new(f)),
            },
            None => Err("missing file".into()),
        }),
        "fb_re_diff" => Some(match (args.get("old_bin").and_then(|v| v.as_str()), args.get("new_bin").and_then(|v| v.as_str())) {
            (Some(o), Some(n)) => {
                let z = args.get("use_zword").and_then(|v| v.as_bool()).unwrap_or(false);
                diff_binaries(Path::new(o), Path::new(n), z, re_cfg)
            }
            _ => Err("missing old_bin or new_bin".into()),
        }),
        "fb_cluster_sim" => {
            let nodes = match args.get("nodes") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 5 };
            let ticks = match args.get("ticks") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 16 };
            let seed = match args.get("seed") { Some(JsonValue::Int(n)) => *n as u64, _ => 42 };
            let p_at = match args.get("partition_at") { Some(JsonValue::Int(n)) if *n >= 0 => Some(*n as usize), _ => None };
            let h_at = match args.get("heal_at") { Some(JsonValue::Int(n)) if *n >= 0 => Some(*n as usize), _ => None };
            Some(Ok(run_cluster_sim(nodes, ticks, seed, p_at, h_at)))
        }
        "fb_xml_svg" => Some(match (args.get("op").and_then(|v| v.as_str()), args.get("input").and_then(|v| v.as_str())) {
            (Some("xml"), Some(raw)) => Ok(parse_xml_elements(raw)),
            (Some("chart"), Some(csv)) => {
                let title = args.get("title").and_then(|v| v.as_str()).unwrap_or("Chart");
                let items: Vec<(String, f64)> = csv
                    .split(',')
                    .filter_map(|p| p.split_once(':'))
                    .map(|(k, v)| (k.trim().to_string(), v.trim().parse::<f64>().unwrap_or(0.0)))
                    .collect();
                Ok(JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("svg", JsonValue::Str(render_svg_bar_chart(title, &items))),
                ]))
            }
            _ => Err("missing or invalid op/input".into()),
        }),
        "fb_release_check" => {
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            Some(run_release_check(Path::new(dir)).map(|(_, j)| j))
        }
        "fb_bench_diff" => Some(match (args.get("base_json").and_then(|v| v.as_str()), args.get("head_json").and_then(|v| v.as_str())) {
            (Some(b), Some(h)) => bench_diff(Path::new(b), Path::new(h)),
            _ => Err("missing base_json or head_json".into()),
        }),
        _ => None,
    }
}
