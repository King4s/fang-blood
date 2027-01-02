use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fang::json::JsonValue;
use fang_blood::binfmt::{inspect_binary_offline, shannon_entropy_x100};
use fang_blood::cluster_sim::run_cluster_sim;
use fang_blood::contract_advisor::{advise_file, check_liskov};
use fang_blood::datastruct::{BloomFilter, PrefixTrie, SlotMap};
use fang_blood::mcp::tools_list;
use fang_blood::re_bridge::{doctor, verify_embedded_kernels, ReConfig};
use fang_blood::re_diff::diff_binaries;
use fang_blood::release_check::{bench_diff, run_release_check};
use fang_blood::repl_watch::{run_repl_line, watch_fbg_and_fg, ReplState};
use fang_blood::report_ui::generate_report;
use fang_blood::scheduler::{simulate_timeline, CronExpr};
use fang_blood::wire_proto::{
    cbor_decode, parse_http1_request, proto_decode_fields, proto_encode_varint, ws_decode_frame,
    ws_encode_frame,
};
use fang_blood::xml_svg::{parse_xml_elements, render_svg_bar_chart};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v7-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v7_all_21_kernels_271_vcs_and_55_mcp_tools() {
    let (ok, count, vcs) = verify_embedded_kernels();
    assert!(ok);
    assert_eq!(count, 60);
    assert_eq!(vcs, 536);

    let doc = doctor(&ReConfig::from_env());
    assert_eq!(doc.get("embedded_kernels"), Some(&JsonValue::Int(60)));
    assert_eq!(doc.get("embedded_vcs"), Some(&JsonValue::Int(536)));

    let tools = tools_list();
    let total = match tools {
        JsonValue::Array(ref a) => a.len(),
        _ => 0,
    };
    assert_eq!(total, 112);
}

#[test]
fn v7_binfmt_inspects_current_exe_and_wasm() {
    let exe = std::env::current_exe().unwrap();
    let info = inspect_binary_offline(&exe).unwrap();
    assert_eq!(info.get("ok").and_then(|v| v.as_bool()), Some(true));
    let fmt = info.get("format").and_then(|v| v.as_str()).unwrap();
    assert!(
        matches!(fmt, "PE" | "ELF" | "Mach-O"),
        "unexpected exe format: {}",
        fmt
    );
    assert!(shannon_entropy_x100(&[0u8; 64]) == 0);
    assert!(shannon_entropy_x100(&(0u8..=255).collect::<Vec<_>>()) >= 799);

    let dir = temp_dir("wasm");
    let wp = dir.join("tiny.wasm");
    // Minimal WASM header + empty custom section (id=0, size=2, body=[1, 'a']).
    fs::write(&wp, [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, b'a']).unwrap();
    let winfo = inspect_binary_offline(&wp).unwrap();
    assert_eq!(winfo.get("format").and_then(|v| v.as_str()), Some("WASM"));
    assert_eq!(winfo.get("section_count"), Some(&JsonValue::Int(1)));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v7_datastruct_slotmap_trie_and_bloom() {
    let mut sm = SlotMap::new();
    let h1 = sm.insert("alpha").unwrap();
    let h2 = sm.insert("beta").unwrap();
    assert_eq!(sm.get(h1), Some(&"alpha"));
    assert_eq!(sm.remove(h1), Some("alpha"));
    assert_eq!(sm.get(h1), None);
    let h3 = sm.insert("gamma").unwrap();
    // Stale handle h1 must still be rejected after slot reuse.
    assert_eq!(sm.get(h1), None);
    assert_eq!(sm.get(h3), Some(&"gamma"));
    assert_eq!(sm.get(h2), Some(&"beta"));

    let mut trie = PrefixTrie::new();
    trie.insert("fang").unwrap();
    trie.insert("fang-blood").unwrap();
    trie.insert("blood").unwrap();
    assert!(trie.contains("fang"));
    assert!(!trie.contains("fan"));
    assert_eq!(trie.autocomplete("fa", 10), vec!["fang", "fang-blood"]);

    let mut bf = BloomFilter::new(1024);
    bf.insert("kernel");
    bf.insert("prover");
    assert!(bf.might_contain("kernel"));
    assert!(bf.might_contain("prover"));
    assert!(!bf.might_contain("definitely_absent_xyz_999"));
}

#[test]
fn v7_scheduler_cron_and_virtual_timeline() {
    let cron = CronExpr::parse("*/5 * * * *").unwrap();
    assert_eq!(cron.next_fire_after(0), Some(300));
    assert_eq!(cron.next_fire_after(300), Some(600));
    assert!(CronExpr::parse("61 * * * *").is_err());

    let jobs = [("hb", "*/15 * * * *"), ("hr", "0 * * * *")];
    let sim = simulate_timeline(&jobs, 0, 3600).unwrap();
    assert_eq!(sim.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(matches!(sim.get("event_count"), Some(JsonValue::Int(n)) if *n >= 4));
}

#[test]
fn v7_wire_proto_http_ws_protobuf_cbor() {
    let req = parse_http1_request("GET /health HTTP/1.1\r\nHost: localhost\r\nX-Test: ok\r\n\r\nhi").unwrap();
    assert_eq!(req.get("method").and_then(|v| v.as_str()), Some("GET"));
    assert_eq!(req.get("path").and_then(|v| v.as_str()), Some("/health"));
    assert_eq!(req.get("body").and_then(|v| v.as_str()), Some("hi"));

    let frame = ws_encode_frame(1, b"hello ws", Some([1, 2, 3, 4])).unwrap();
    let (op, dec) = ws_decode_frame(&frame).unwrap();
    assert_eq!(op, 1);
    assert_eq!(dec, b"hello ws");

    // Protobuf field 1 (varint 150) + field 2 (len-delimited "hi").
    let mut pb = vec![0x08];
    pb.extend_from_slice(&proto_encode_varint(150));
    pb.extend_from_slice(&[0x12, 0x02, b'h', b'i']);
    let pdec = proto_decode_fields(&pb).unwrap();
    assert_eq!(pdec.get("count"), Some(&JsonValue::Int(2)));

    // CBOR map {"a": 1} -> A1 61 61 01.
    let cbor = cbor_decode(&[0xA1, 0x61, 0x61, 0x01]).unwrap();
    assert_eq!(cbor.get("a"), Some(&JsonValue::Int(1)));
}

#[test]
fn v7_contract_advisor_and_liskov() {
    let adv = advise_file(Path::new("examples/lock_protocol.fg")).unwrap();
    assert_eq!(adv.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(matches!(adv.get("pub_functions"), Some(JsonValue::Int(n)) if *n >= 1));

    let dir = temp_dir("liskov");
    let old_f = dir.join("old.fg");
    let new_ok = dir.join("new_ok.fg");
    let new_bad = dir.join("new_bad.fg");
    fs::write(
        &old_f,
        "pub fn clamp(x: i64) -> i64 requires { x >= 0 } ensures { result >= 0 } { x }\n",
    )
    .unwrap();
    fs::write(
        &new_ok,
        "pub fn clamp(x: i64) -> i64 requires { x >= 0 } ensures { result >= 0 } { x }\n",
    )
    .unwrap();
    fs::write(
        &new_bad,
        "pub fn clamp(x: i64) -> i64 requires { x >= 10 } ensures { result >= 0 } { x }\n",
    )
    .unwrap();

    assert!(check_liskov(&old_f, &new_ok).unwrap().0);
    assert!(!check_liskov(&old_f, &new_bad).unwrap().0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v7_re_diff_self_and_cluster_sim_partition_heal() {
    let exe = std::env::current_exe().unwrap();
    let cfg = ReConfig::from_env();
    let diff = diff_binaries(&exe, &exe, false, &cfg).unwrap();
    assert_eq!(diff.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(diff.get("identical").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(diff.get("size_delta"), Some(&JsonValue::Int(0)));

    let sim = run_cluster_sim(5, 16, 42, Some(4), Some(10));
    assert_eq!(sim.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(matches!(sim.get("elections"), Some(JsonValue::Int(n)) if *n >= 1));
    assert!(matches!(sim.get("replicated_entries"), Some(JsonValue::Int(n)) if *n >= 1));
}

#[test]
fn v7_xml_svg_and_report_embeds_chart() {
    let xml = parse_xml_elements("<root id=\"1\"><item name='ok'>hi</item><br/></root>");
    assert_eq!(xml.get("count"), Some(&JsonValue::Int(3)));

    let svg = render_svg_bar_chart("VCs", &[("a".into(), 10.0), ("b".into(), 20.0)]);
    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("<rect"));

    let dir = temp_dir("report-svg");
    let out_html = dir.join("report.html");
    let (ok, _rep) = generate_report(Path::new("examples"), Some(&out_html)).unwrap();
    assert!(ok);
    let html = fs::read_to_string(&out_html).unwrap();
    assert!(html.contains("<svg"), "report.html missing embedded SVG chart");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v7_repl_and_watch_fbg() {
    let mut state = ReplState::default();
    assert!(run_repl_line(&mut state, ":help").unwrap().is_some());
    assert!(run_repl_line(&mut state, ":load examples/lock_protocol.fg").unwrap().is_some());
    let ev = run_repl_line(&mut state, ":eval clamp_page_size(999)").unwrap().unwrap();
    assert_eq!(ev.get("result"), Some(&JsonValue::Int(256)));
    assert!(run_repl_line(&mut state, ":sql CREATE TABLE r(v INTEGER)").unwrap().is_some());
    assert!(run_repl_line(&mut state, ":sql INSERT INTO r(v) VALUES(7)").unwrap().is_some());
    let q = run_repl_line(&mut state, ":sql SELECT COUNT(*) FROM r").unwrap().unwrap();
    assert_eq!(q.get("row_count"), Some(&JsonValue::Int(1)));
    assert!(run_repl_line(&mut state, ":vars").unwrap().is_some());
    assert!(run_repl_line(&mut state, ":quit").unwrap().is_none());

    let dir = temp_dir("watch-fbg");
    fs::copy("examples/app_effects.fbg", dir.join("app_effects.fbg")).unwrap();
    fs::copy("examples/lock_protocol.fg", dir.join("lock_protocol.fg")).unwrap();
    let w = watch_fbg_and_fg(&dir, 20, 1).unwrap();
    assert_eq!(w.get("ok").and_then(|v| v.as_bool()), Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v7_release_check_and_bench_diff() {
    let (ok, rep) = run_release_check(Path::new(".")).unwrap();
    assert!(ok, "release-check failed: {}", rep.to_json());
    assert_eq!(rep.get("embedded_kernels"), Some(&JsonValue::Int(60)));
    assert_eq!(rep.get("embedded_vcs"), Some(&JsonValue::Int(536)));
    assert_eq!(rep.get("lines_ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(rep.get("secrets_ok").and_then(|v| v.as_bool()), Some(true));

    let dir = temp_dir("bdiff");
    let b1 = dir.join("base.json");
    let b2 = dir.join("head.json");
    fs::write(&b1, r#"{"benches":[{"name":"check","avg_us":100},{"name":"verify","avg_us":200}]}"#).unwrap();
    fs::write(&b2, r#"{"benches":[{"name":"check","avg_us":80},{"name":"verify","avg_us":220}]}"#).unwrap();
    let bd = bench_diff(&b1, &b2).unwrap();
    assert_eq!(bd.get("improved"), Some(&JsonValue::Int(1)));
    assert_eq!(bd.get("regressed"), Some(&JsonValue::Int(1)));
    let _ = fs::remove_dir_all(&dir);
}
