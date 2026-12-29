use std::fs;
use std::path::Path;

use fang::json::JsonValue;

use crate::binfmt::inspect_binary_offline;
use crate::cluster_sim::run_cluster_sim;
use crate::contract_advisor::{advise_file, check_liskov};
use crate::datastruct::{BloomFilter, PrefixTrie, SlotMap};
use crate::re_bridge::ReConfig;
use crate::re_diff::diff_binaries;
use crate::release_check::run_release_check;
use crate::repl_watch::run_repl_stdio;
use crate::scheduler::{simulate_timeline, CronExpr};
use crate::wire_proto::{
    cbor_decode, parse_http1_request, proto_decode_fields, proto_encode_varint, ws_decode_frame,
    ws_encode_frame,
};
use crate::xml_svg::{parse_xml_elements, render_svg_bar_chart};

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn parse_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex input must have even length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let b = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|_| format!("invalid hex byte '{}'", &clean[i..i + 2]))?;
        out.push(b);
    }
    Ok(out)
}

fn run_ds(rest: &[String]) -> Result<bool, String> {
    let op = rest.first().ok_or("usage: fang-blood ds slotmap|trie|bloom <args...>")?;
    let json = match op.as_str() {
        "slotmap" => {
            let items: Vec<&str> = rest
                .get(1)
                .map(|s| s.split(',').filter(|x| !x.is_empty()).collect())
                .unwrap_or_else(|| vec!["alpha", "beta"]);
            let mut sm = SlotMap::new();
            let mut handles = Vec::new();
            for &it in &items {
                handles.push(sm.insert(it.to_string())?);
            }
            let first_val = handles.first().and_then(|h| sm.get(*h).cloned());
            let stale_ok = if let Some(h) = handles.first().copied() {
                let _ = sm.remove(h);
                sm.get(h).is_none()
            } else {
                true
            };
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(stale_ok)),
                ("inserted", JsonValue::Int(items.len() as i64)),
                ("first", first_val.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
                ("stale_rejected", JsonValue::Bool(stale_ok)),
            ])
        }
        "trie" => {
            let words_csv = rest.get(1).ok_or("usage: fang-blood ds trie <w1,w2,...> [prefix]")?;
            let prefix = rest.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut trie = PrefixTrie::new();
            for w in words_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                trie.insert(w)?;
            }
            let matches = trie.autocomplete(prefix, 64);
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("prefix", JsonValue::Str(prefix.into())),
                ("matches", JsonValue::Array(matches.into_iter().map(JsonValue::Str).collect())),
            ])
        }
        "bloom" => {
            let words_csv = rest.get(1).ok_or("usage: fang-blood ds bloom <w1,w2,...> <query>")?;
            let query = rest.get(2).ok_or("missing query")?;
            let mut bf = BloomFilter::new(1024);
            for w in words_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                bf.insert(w);
            }
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("query", JsonValue::Str(query.clone())),
                ("might_contain", JsonValue::Bool(bf.might_contain(query))),
            ])
        }
        other => return Err(format!("unknown ds op '{}'", other)),
    };
    println!("{}", json.to_json());
    Ok(true)
}

fn run_schedule(rest: &[String]) -> Result<bool, String> {
    let op = rest.first().ok_or("usage: fang-blood schedule cron-next \"<expr>\" <epoch> | timeline <dur_secs>")?;
    let json = match op.as_str() {
        "cron-next" => {
            let expr = rest.get(1).ok_or("missing cron expression")?;
            let epoch: u64 = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
            let cron = CronExpr::parse(expr)?;
            let next = cron.next_fire_after(epoch);
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(next.is_some())),
                ("expr", JsonValue::Str(expr.clone())),
                ("from_epoch", JsonValue::Int(epoch as i64)),
                ("next_epoch", next.map(|t| JsonValue::Int(t as i64)).unwrap_or(JsonValue::Null)),
            ])
        }
        "timeline" => {
            let dur: u64 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(3600);
            let start: u64 = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
            let jobs = [("heartbeat", "*/15 * * * *"), ("rollup", "0 * * * *")];
            simulate_timeline(&jobs, start, dur)?
        }
        other => return Err(format!("unknown schedule op '{}'", other)),
    };
    println!("{}", json.to_json());
    Ok(json.get("ok").and_then(|v| v.as_bool()).unwrap_or(true))
}

fn run_wire(rest: &[String]) -> Result<bool, String> {
    let op = rest.first().ok_or("usage: fang-blood wire http|ws|proto|cbor <payload>")?;
    let payload = rest.get(1).ok_or("missing payload")?;
    let json = match op.as_str() {
        "http" => {
            let normalized = payload.replace("\\r\\n", "\r\n").replace("\\n", "\n");
            parse_http1_request(&normalized)?
        }
        "ws" => {
            let frame = ws_encode_frame(1, payload.as_bytes(), Some([0x11, 0x22, 0x33, 0x44]))?;
            let (opcode, decoded) = ws_decode_frame(&frame)?;
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(decoded == payload.as_bytes())),
                ("opcode", JsonValue::Int(opcode as i64)),
                ("frame_bytes", JsonValue::Int(frame.len() as i64)),
                ("decoded", JsonValue::Str(String::from_utf8_lossy(&decoded).into())),
            ])
        }
        "proto" => {
            let bytes = if let Ok(n) = payload.parse::<u64>() {
                let mut b = vec![0x08];
                b.extend_from_slice(&proto_encode_varint(n));
                b
            } else {
                parse_hex_bytes(payload)?
            };
            proto_decode_fields(&bytes)?
        }
        "cbor" => {
            let bytes = parse_hex_bytes(payload)?;
            let val = cbor_decode(&bytes)?;
            JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("value", val)])
        }
        other => return Err(format!("unknown wire op '{}'", other)),
    };
    println!("{}", json.to_json());
    Ok(json.get("ok").and_then(|v| v.as_bool()).unwrap_or(true))
}

fn run_chart(rest: &[String]) -> Result<bool, String> {
    let title = rest.first().ok_or("usage: fang-blood chart <title> <k:v,...>")?;
    let csv = rest.get(1).ok_or("missing <k:v,...>")?;
    let items: Vec<(String, f64)> = csv
        .split(',')
        .filter_map(|p| p.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().parse::<f64>().unwrap_or(0.0)))
        .collect();
    println!("{}", render_svg_bar_chart(title, &items));
    Ok(true)
}

/// Dispatches v0.7.0 CLI subcommands.
pub fn try_run_v7(cmd: &str, rest: &[String], re_cfg: &ReConfig) -> Option<Result<bool, String>> {
    match cmd {
        "binfmt" => Some(match rest.first() {
            Some(p) => inspect_binary_offline(Path::new(p)).map(|j| {
                println!("{}", j.to_json());
                true
            }),
            None => Err("usage: fang-blood binfmt <file>".into()),
        }),
        "ds" => Some(run_ds(rest)),
        "schedule" => Some(run_schedule(rest)),
        "wire" => Some(run_wire(rest)),
        "advise" => Some(match rest.first() {
            Some(p) => advise_file(Path::new(p)).map(|j| {
                println!("{}", j.to_json());
                true
            }),
            None => Err("usage: fang-blood advise <file.fg>".into()),
        }),
        "liskov" => Some(match (rest.first(), rest.get(1)) {
            (Some(old_p), Some(new_p)) => check_liskov(Path::new(old_p), Path::new(new_p)).map(|(ok, j)| {
                println!("{}", j.to_json());
                ok
            }),
            _ => Err("usage: fang-blood liskov <old.fg> <new.fg>".into()),
        }),
        "re-diff" => Some(match (rest.first(), rest.get(1)) {
            (Some(old_b), Some(new_b)) => {
                diff_binaries(Path::new(old_b), Path::new(new_b), has_flag(rest, "--zword"), re_cfg).map(|j| {
                    println!("{}", j.to_json());
                    true
                })
            }
            _ => Err("usage: fang-blood re-diff <old_bin> <new_bin> [--zword]".into()),
        }),
        "cluster-sim" => {
            let nodes = flag_val(rest, "--nodes").and_then(|s| s.parse().ok()).unwrap_or(5);
            let ticks = flag_val(rest, "--ticks").and_then(|s| s.parse().ok()).unwrap_or(16);
            let seed = flag_val(rest, "--seed").and_then(|s| s.parse().ok()).unwrap_or(42);
            let p_at = flag_val(rest, "--partition-at").and_then(|s| s.parse().ok());
            let h_at = flag_val(rest, "--heal-at").and_then(|s| s.parse().ok());
            let json = run_cluster_sim(nodes, ticks, seed, p_at, h_at);
            let ok = json.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            println!("{}", json.to_json());
            Some(Ok(ok))
        }
        "xml" => Some(match rest.first() {
            Some(raw) => {
                let text = fs::read_to_string(raw).unwrap_or_else(|_| raw.clone());
                println!("{}", parse_xml_elements(&text).to_json());
                Ok(true)
            }
            None => Err("usage: fang-blood xml <raw-or-file>".into()),
        }),
        "chart" => Some(run_chart(rest)),
        "repl" => Some(run_repl_stdio().map(|()| true)),
        "release-check" => {
            let dir = rest.first().map(|s| s.as_str()).unwrap_or(".");
            Some(run_release_check(Path::new(dir)).map(|(ok, j)| {
                println!("{}", j.to_json());
                ok
            }))
        }
        _ => None,
    }
}
