use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fang::json::{parse_json, JsonValue};
use fang_blood::archive_codec::{lz77_compress, lz77_decompress, tar_pack, tar_unpack, zip_pack_stored, zip_unpack_stored};
use fang_blood::code_nav::{impact_analysis, show_definitions};
use fang_blood::decimal_time::{utf8_char_count, utf8_safe_slice, DateTimeUtc, Decimal};
use fang_blood::doc_auth::{jwt_sign_hs256, jwt_verify_hs256, parse_markdown_outline, parse_yaml_flat, validate_json_schema};
use fang_blood::eval_pipeline::{eval_expr_in_file, run_pipeline};
use fang_blood::mcp::tools_list;
use fang_blood::model_check::{run_model_check, ModelCheckConfig};
use fang_blood::ratchet_sarif::{export_sarif, ratchet_diff};
use fang_blood::re_bridge::{doctor, verify_embedded_kernels, ReConfig};
use fang_blood::re_lifter::lift_pseudocode_to_fang;
use fang_blood::re_session::PersistentRePool;
use fang_blood::resilience::{CircuitBreaker, MetricsRegistry, RetryPolicy, TokenBucket};
use fang_blood::sql_engine::MemSql;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v6-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v6_all_sixteen_fang_kernels_and_45_mcp_tools() {
    let (ok, count, vcs) = verify_embedded_kernels();
    assert!(ok);
    assert_eq!(count, 58);
    assert_eq!(vcs, 516);
    let doc = doctor(&ReConfig::from_env());
    assert_eq!(doc.get("embedded_kernels"), Some(&JsonValue::Int(58)));
    assert_eq!(doc.get("embedded_vcs"), Some(&JsonValue::Int(516)));
    assert_eq!(match tools_list() { JsonValue::Array(a) => a.len(), _ => 0 }, 110);
}

#[test]
fn v6_show_returns_full_body_and_impact_analysis() {
    let shown = show_definitions(Path::new("."), &["clamp_page_size".into()], true, true, false).unwrap();
    let defs = match shown.get("definitions") { Some(JsonValue::Array(a)) => a, _ => panic!() };
    let src = defs[0].get("source").and_then(|v| v.as_str()).unwrap();
    assert!(src.contains("ensures"), "missing ensures:\n{}", src);
    assert!(src.contains("raw < 1"), "missing full body:\n{}", src);

    let imp = impact_analysis(Path::new("."), "clamp_page_size").unwrap();
    assert!(matches!(imp.get("affected_total"), Some(JsonValue::Int(n)) if *n >= 2));
}

#[test]
fn v6_memsql_v2_join_group_by_having_distinct_and_tx() {
    let mut db = MemSql::new();
    db.exec("CREATE TABLE users (id INTEGER, name TEXT)", &[]).unwrap();
    db.exec("CREATE TABLE orders (uid INTEGER, total INTEGER)", &[]).unwrap();
    db.exec("INSERT INTO users (id, name) VALUES (1, 'Ada'), (2, 'Bob')", &[]).unwrap();
    db.exec("INSERT INTO orders (uid, total) VALUES (1, 100), (1, 50), (2, 20)", &[]).unwrap();

    let joined = db.exec("SELECT users.name, orders.total FROM users INNER JOIN orders ON users.id = orders.uid WHERE orders.total >= 50", &[]).unwrap();
    assert_eq!(joined.rows.len(), 2);

    let distinct = db.exec("SELECT DISTINCT uid FROM orders", &[]).unwrap();
    assert_eq!(distinct.rows.len(), 2);

    let grouped = db.exec("SELECT uid, SUM(total) FROM orders GROUP BY uid HAVING SUM(total) > 100", &[]).unwrap();
    assert_eq!(grouped.rows.len(), 1);
    assert_eq!(grouped.rows[0][1].as_i64(), Some(150));

    db.exec("BEGIN", &[]).unwrap();
    db.exec("DELETE FROM orders", &[]).unwrap();
    assert_eq!(db.exec("SELECT COUNT(*) FROM orders", &[]).unwrap().rows[0][0].as_i64(), Some(0));
    db.exec("ROLLBACK", &[]).unwrap();
    assert_eq!(db.exec("SELECT COUNT(*) FROM orders", &[]).unwrap().rows[0][0].as_i64(), Some(3));
}

#[test]
fn v6_archive_lz77_tar_zip_roundtrips() {
    let payload = b"fang-blood verified fang-blood verified fang-blood verified 1234567890!";
    let comp = lz77_compress(payload);
    assert_eq!(lz77_decompress(&comp).unwrap(), payload);

    let entries = vec![("a.txt".into(), b"hello tar".to_vec()), ("dir/b.txt".into(), payload.to_vec())];
    let tar = tar_pack(&entries);
    assert_eq!(tar_unpack(&tar).unwrap(), entries);

    let zip = zip_pack_stored(&entries);
    assert_eq!(zip_unpack_stored(&zip).unwrap(), entries);
}

#[test]
fn v6_resilience_and_metrics() {
    let mut tb = TokenBucket::new(10);
    assert!(tb.try_take(6));
    assert!(!tb.try_take(6));
    tb.refill(5);
    assert_eq!(tb.tokens, 9);

    let rp = RetryPolicy::new(100, 1000, 5);
    assert_eq!(rp.delay_for(0), 100);
    assert_eq!(rp.delay_for(3), 800);
    assert_eq!(rp.delay_for(6), 1000);

    let mut cb = CircuitBreaker::new(2);
    cb.record_failure();
    assert_eq!(cb.state_name(), "closed");
    cb.record_failure();
    assert_eq!(cb.state_name(), "open");
    assert!(!cb.allow_request());
    cb.probe_half_open();
    assert_eq!(cb.state_name(), "half_open");
    cb.record_success();
    assert_eq!(cb.state_name(), "closed");

    let mut m = MetricsRegistry::new();
    m.inc_counter("reqs", 3);
    m.observe_histogram("lat", 10);
    m.observe_histogram("lat", 50);
    assert_eq!(m.snapshot_json().get("ok").and_then(|v| v.as_bool()), Some(true));
}

#[test]
fn v6_yaml_schema_markdown_and_jwt() {
    let y = parse_yaml_flat("app:\n  name: fang-blood\n  tags:\n    - verified\n    - fast\n");
    assert_eq!(y.get("app.name").map(|s| s.as_str()), Some("fang-blood"));
    assert_eq!(y.get("app.tags[1]").map(|s| s.as_str()), Some("fast"));

    let inst = parse_json(r#"{"name":"Ada","age":30}"#).unwrap();
    let sch = parse_json(r#"{"type":"object","required":["name","age"],"properties":{"age":{"type":"integer","minimum":18,"maximum":120}}}"#).unwrap();
    assert_eq!(validate_json_schema(&inst, &sch).get("ok").and_then(|v| v.as_bool()), Some(true));

    let md = parse_markdown_outline("# Title\n\n```rust\nfn main() {}\n```\n## Sub\n");
    assert_eq!(md.get("heading_count"), Some(&JsonValue::Int(2)));
    assert_eq!(md.get("code_block_count"), Some(&JsonValue::Int(1)));

    let tok = jwt_sign_hs256(r#"{"sub":"ada","exp":2000,"nbf":500}"#, "dev-secret");
    assert_eq!(jwt_verify_hs256(&tok, "dev-secret", 1000, 60).get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(jwt_verify_hs256(&tok, "dev-secret", 3000, 60).get("ok").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(jwt_verify_hs256(&tok, "wrong", 1000, 60).get("ok").and_then(|v| v.as_bool()), Some(false));
}

#[test]
fn v6_model_check_leads_to_extra_invariants_and_html_graph() {
    let dir = temp_dir("mc-v6");
    let fg = dir.join("proto.fg");
    let html = dir.join("graph.html");
    fs::write(
        &fg,
        "pub fn init() -> i64 { 0 }\n\
         pub fn step(s: i64, a: i64) -> i64 { if s == 0 && a == 1 { 1 } else if s == 1 { 2 } else { s } }\n\
         pub fn inv(s: i64) -> bool { s >= 0 }\n\
         pub fn is_p(s: i64) -> bool { s == 2 }\n\
         pub fn is_q(s: i64) -> bool { s == 9 }\n\
         pub fn ex_inv(s: i64) -> bool { s <= 1 }\n",
    ).unwrap();

    let cfg = ModelCheckConfig {
        init_fn: "init".into(),
        step_fn: "step".into(),
        invariant_fn: "inv".into(),
        actions: vec![0, 1],
        max_states: 50,
        max_depth: 10,
        check_deadlocks: false,
        terminal_fn: None,
        eventually_fn: None,
        action_names: vec!["stay".into(), "go".into()],
        emit_mermaid: true,
        extra_invariants: Vec::new(),
        leads_to: Some(("is_p".into(), "is_q".into())),
        emit_html_path: Some(html.clone()),
    };
    let (ok, rep) = run_model_check(&fg, &cfg).unwrap();
    assert!(!ok);
    assert_eq!(rep.get("status").and_then(|v| v.as_str()), Some("leads_to_violated"));
    assert!(fs::read_to_string(&html).unwrap().contains("<svg"));

    let cfg2 = ModelCheckConfig { leads_to: None, extra_invariants: vec!["ex_inv".into()], ..cfg };
    let (ok2, rep2) = run_model_check(&fg, &cfg2).unwrap();
    assert!(!ok2);
    assert_eq!(rep2.get("violated_invariant").and_then(|v| v.as_str()), Some("ex_inv"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v6_lifter_multibranch_and_while_loop() {
    let branch_c = "int64_t cls(int64_t x) {\n    if (x < 0) return -1;\n    else if (x == 0) return 0;\n    else return 1;\n}\n";
    let lifted = lift_pseudocode_to_fang("0x5000", branch_c, 3, 6, "demo.exe", "abc");
    assert_eq!(lifted.lift_mode, "pure_lift", "src:\n{}", lifted.fg_source);
    assert!(lifted.typechecks, "src:\n{}", lifted.fg_source);

    let loop_c = "int64_t sum_to(int64_t n) {\n    int64_t i = 0;\n    int64_t acc = 0;\n    while (i < n) {\n        acc += i;\n        i += 1;\n    }\n    return acc;\n}\n";
    let lifted_loop = lift_pseudocode_to_fang("0x5100", loop_c, 3, 12, "demo.exe", "abc");
    assert_eq!(lifted_loop.lift_mode, "pure_lift", "src:\n{}", lifted_loop.fg_source);
    assert!(lifted_loop.fg_source.contains("decreases"), "src:\n{}", lifted_loop.fg_source);
    assert!(lifted_loop.typechecks, "loop failed typecheck:\n{}", lifted_loop.fg_source);
}

#[test]
fn v6_decimal_rfc3339_and_utf8() {
    let a = Decimal::parse("12.34").unwrap();
    let b = Decimal::parse("0.66").unwrap();
    assert_eq!(a.checked_add(b).unwrap().format(), "13");
    assert_eq!(a.apply_bps(2500).unwrap().format(), "3.085");

    let dt = DateTimeUtc::parse_rfc3339("2026-12-29T18:00:00Z").unwrap();
    assert_eq!(dt.format_rfc3339(), "2026-12-29T18:00:00Z");
    assert_eq!(DateTimeUtc(dt.0 + 3600).format_rfc3339(), "2026-12-29T19:00:00Z");
    assert_eq!(utf8_char_count("æøå"), 3);
    assert_eq!(utf8_safe_slice("æøå", 3), "æ");
}

#[test]
fn v6_ratchet_sarif_eval_and_pipeline() {
    let dir = temp_dir("ratchet-pipe");
    let base = dir.join("base.json");
    let sarif_p = dir.join("out.sarif");

    let (ok1, _) = ratchet_diff(Path::new("."), None, Some(&base)).unwrap();
    assert!(ok1);
    let (ok2, r2) = ratchet_diff(Path::new("."), Some(&base), None).unwrap();
    assert!(ok2, "ratchet: {}", r2.to_json());

    let sarif = export_sarif(Path::new("."), Some(&sarif_p)).unwrap();
    assert_eq!(sarif.get("version").and_then(|v| v.as_str()), Some("2.1.0"));
    assert!(sarif_p.is_file());

    let ev = eval_expr_in_file(Path::new("examples/lock_protocol.fg"), "clamp_page_size(999)").unwrap();
    assert_eq!(ev.get("result"), Some(&JsonValue::Int(256)));

    let mut pool = PersistentRePool::new();
    let cfg = ReConfig::from_env();
    let steps = vec![
        JsonValue::obj(vec![("op", JsonValue::Str("check".into())), ("file", JsonValue::Str("examples/lock_protocol.fg".into()))]),
        JsonValue::obj(vec![("op", JsonValue::Str("eval".into())), ("file", JsonValue::Str("examples/lock_protocol.fg".into())), ("expr", JsonValue::Str("clamp_page_size(0)".into()))]),
        JsonValue::obj(vec![("op", JsonValue::Str("sql".into())), ("script", JsonValue::Str("CREATE TABLE x(n INTEGER); INSERT INTO x(n) VALUES(7); SELECT COUNT(*) FROM x".into()))]),
    ];
    let (pok, prep) = run_pipeline(&mut pool, &cfg, &steps).unwrap();
    assert!(pok, "pipeline: {}", prep.to_json());
    assert_eq!(prep.get("steps_executed"), Some(&JsonValue::Int(3)));
    let _ = fs::remove_dir_all(&dir);
}
