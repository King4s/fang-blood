use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fang::cert::sha256_hex;
use fang::json::{parse_json, JsonValue};
use fang_blood::arch_map::generate_arch_map;
use fang_blood::bin_scanner::{extract_strings, scan_yara_lite, YaraRule};
use fang_blood::cert_bundle::{generate_cert_bundle, verify_cert_bundle};
use fang_blood::crdt::{verify_crdt_laws, EventLog, GCounter, LwwRegister, OrSet, PnCounter};
use fang_blood::crypto_merkle::{
    bytes_to_hex, constant_time_eq, hkdf_sha256, hmac_sha256, pbkdf2_hmac_sha256, MerkleTree,
};
use fang_blood::fbg_lang::run_fbg_file;
use fang_blood::fuzz_corpus::{corpus_add, corpus_list, shrink_and_export};
use fang_blood::mcp::tools_list;
use fang_blood::policy::{audit_policy_conflicts, evaluate_policy, parse_rules_json, who_can_access};
use fang_blood::re_bridge::{doctor, verify_embedded_kernels, ReConfig};
use fang_blood::re_lifter::lift_pseudocode_to_fang;
use fang_blood::re_lifter_v4::lift_v4_structured;
use fang_blood::sql_engine::{MemSql, SqlValue};
use fang_blood::sql_v3::verify_migrations;
use fang_blood::workflow::run_workflow_json;

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v8-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v8_all_26_kernels_305_vcs_and_65_mcp_tools() {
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
fn v8_crypto_hmac_hkdf_pbkdf2_and_merkle_bundle() {
    // RFC 4231 test vector 2 ("Jefe", "what do ya want for nothing?")
    let mac = bytes_to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?"));
    assert_eq!(mac, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    let okm = hkdf_sha256(b"salt", b"ikm", b"info", 42).unwrap();
    assert_eq!(okm.len(), 42);
    assert!(hkdf_sha256(b"s", b"i", b"x", 0).is_err());

    let dk = pbkdf2_hmac_sha256(b"password", b"salt", 2, 32).unwrap();
    assert_eq!(dk.len(), 32);
    assert!(pbkdf2_hmac_sha256(b"p", b"s", 0, 32).is_err());

    assert!(constant_time_eq(b"fang-blood", b"fang-blood"));
    assert!(!constant_time_eq(b"fang-blood", b"fang-blooX"));

    let leaves: Vec<String> = ["a", "b", "c", "d", "e"]
        .iter()
        .map(|s| sha256_hex(s.as_bytes()))
        .collect();
    let tree = MerkleTree::from_leaves(&leaves);
    let root = tree.root_hex();
    for (idx, leaf) in leaves.iter().enumerate() {
        let proof = tree.proof(idx).unwrap();
        assert!(MerkleTree::verify_proof(leaf, &proof, &root));
    }
    assert!(!MerkleTree::verify_proof(&sha256_hex(b"tampered"), &tree.proof(0).unwrap(), &root));

    let dir = temp_dir("bundle-merkle");
    let bpath = dir.join("bundle.json");
    let (ok, bundle) = generate_cert_bundle(Path::new("examples"), &bpath).unwrap();
    assert!(ok);
    assert!(bundle.get("merkle_root").and_then(|v| v.as_str()).is_some());
    assert!(verify_cert_bundle(&bpath).unwrap().0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v8_crdt_and_hash_chained_event_log() {
    let laws = verify_crdt_laws();
    assert_eq!(laws.get("ok").and_then(|v| v.as_bool()), Some(true));

    let mut g1 = GCounter::new();
    let mut g2 = GCounter::new();
    g1.inc(0, 4).unwrap();
    g2.inc(1, 6).unwrap();
    assert_eq!(g1.merge(&g2).value(), 10);

    let mut p = PnCounter::new();
    p.inc(0, 10).unwrap();
    p.dec(1, 3).unwrap();
    assert_eq!(p.value(), 7);

    let l = LwwRegister::new("old", 10, 1).merge(&LwwRegister::new("new", 20, 0));
    assert_eq!(l.value, "new");

    let mut o = OrSet::new();
    o.add("item", 0);
    assert!(o.contains("item"));
    o.remove("item");
    assert!(!o.contains("item"));

    let mut log = EventLog::new();
    log.append("created");
    log.append("updated");
    assert!(log.verify_chain());
    log.events[0].1 = "tampered".into();
    assert!(!log.verify_chain());
}

#[test]
fn v8_workflow_saga_retry_and_compensation() {
    let ok_spec = parse_json(
        r#"{
          "name": "deploy",
          "context": { "amount": 50 },
          "steps": [
            { "id": "reserve", "guard": "amount > 0", "max_retries": 2, "fail_attempts": 1, "compensate": "release" },
            { "id": "commit", "max_retries": 1, "fail_attempts": 0, "compensate": "revert" }
          ]
        }"#,
    )
    .unwrap();
    let (ok, rep) = run_workflow_json(&ok_spec).unwrap();
    assert!(ok, "{}", rep.to_json());
    assert!(rep.get("mermaid").and_then(|v| v.as_str()).unwrap().starts_with("flowchart LR"));

    let fail_spec = parse_json(
        r#"{
          "name": "order",
          "steps": [
            { "id": "step_a", "compensate": "undo_a" },
            { "id": "step_b", "compensate": "undo_b" },
            { "id": "step_c", "max_retries": 1, "fail_attempts": 5, "compensate": "undo_c" }
          ]
        }"#,
    )
    .unwrap();
    let (fok, frep) = run_workflow_json(&fail_spec).unwrap();
    assert!(!fok);
    assert_eq!(frep.get("status").and_then(|v| v.as_str()), Some("rolled_back"));
    let comp = match frep.get("compensated") { Some(JsonValue::Array(a)) => a, _ => panic!() };
    assert_eq!(comp[0].as_str(), Some("undo_b"));
    assert_eq!(comp[1].as_str(), Some("undo_a"));
}

#[test]
fn v8_lifter_v4_for_switch_and_bitfield() {
    let sw_c = "int64_t map_code(int64_t k) {\n    switch (k) {\n        case 1: return 10;\n        case 2: return 20;\n        default: return 0;\n    }\n}\n";
    let lifted_sw = lift_pseudocode_to_fang("0x6000", sw_c, 2, 10, "demo.exe", "abc");
    assert_eq!(lifted_sw.lift_mode, "pure_lift", "{}", lifted_sw.fg_source);
    assert!(lifted_sw.typechecks, "{}", lifted_sw.fg_source);

    let for_c = "int64_t sum_for(int64_t n) {\n    int64_t acc = 0;\n    for (int64_t i = 0; i < n; i++) {\n        acc += i;\n    }\n    return acc;\n}\n";
    let lifted_for = lift_v4_structured(for_c, &[("n".into(), "i64".into())]).unwrap();
    assert!(lifted_for.contains("while i < n decreases { n - i }"), "{}", lifted_for);

    let bf_c = "int64_t nibble(int64_t x) {\n    return (x >> 4) & 0xF;\n}\n";
    let lifted_bf = lift_pseudocode_to_fang("0x6100", bf_c, 1, 3, "demo.exe", "abc");
    assert_eq!(lifted_bf.lift_mode, "pure_lift", "{}", lifted_bf.fg_source);
    assert!(lifted_bf.typechecks, "{}", lifted_bf.fg_source);
    let v4_bf = lift_v4_structured(bf_c, &[("x".into(), "i64".into())]).unwrap();
    assert!(v4_bf.contains("& 15"), "{}", v4_bf);
}

#[test]
fn v8_bin_scanner_yara_strings_and_imports() {
    let exe = std::env::current_exe().unwrap();
    let custom = [YaraRule {
        name: "TEST_SELF_MARKER".into(),
        pattern: b"FANG_BLOOD_V8_UNIQUE_MARKER_77".to_vec(),
        description: "Test marker embedded in binary".into(),
    }];
    let scan = scan_yara_lite(&exe, &custom).unwrap();
    assert_eq!(scan.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(matches!(scan.get("match_count"), Some(JsonValue::Int(n)) if *n >= 1));

    let strs = extract_strings(&exe, 6, 32).unwrap();
    assert_eq!(strs.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(matches!(strs.get("ascii_count"), Some(JsonValue::Int(n)) if *n >= 1));
}

#[test]
fn v8_policy_rbac_abac_conflicts_and_who_can_access() {
    let rules_json = parse_json(
        r#"[
          {"id":"allow_dev","effect":"allow","subject":"dev","action":"deploy","resource":"staging/*"},
          {"id":"allow_admin","effect":"allow","subject":"admin","action":"*","resource":"prod/*"},
          {"id":"deny_admin_prod","effect":"deny","subject":"admin","action":"*","resource":"prod/*"},
          {"id":"abac_env","effect":"allow","subject":"bot","action":"read","resource":"cfg","condition":"env=ci"}
        ]"#,
    )
    .unwrap();
    let arr = match rules_json { JsonValue::Array(a) => a, _ => panic!() };
    let rules = parse_rules_json(&arr).unwrap();

    // deny-overrides rejects admin on prod/* due to conflict.
    let d1 = evaluate_policy(&rules, "deny-overrides", "admin", "delete", "prod/db", &BTreeMap::new());
    assert_eq!(d1.get("allowed").and_then(|v| v.as_bool()), Some(false));
    // allow-overrides allows admin on prod/*.
    let d2 = evaluate_policy(&rules, "allow-overrides", "admin", "delete", "prod/db", &BTreeMap::new());
    assert_eq!(d2.get("allowed").and_then(|v| v.as_bool()), Some(true));
    // default-deny on unmatched subject.
    let d3 = evaluate_policy(&rules, "deny-overrides", "anon", "read", "secret", &BTreeMap::new());
    assert_eq!(d3.get("allowed").and_then(|v| v.as_bool()), Some(false));
    // ABAC condition check.
    let mut attrs = BTreeMap::new();
    attrs.insert("env".into(), "ci".into());
    let d4 = evaluate_policy(&rules, "deny-overrides", "bot", "read", "cfg", &attrs);
    assert_eq!(d4.get("allowed").and_then(|v| v.as_bool()), Some(true));

    let aud = audit_policy_conflicts(&rules);
    assert_eq!(aud.get("conflict_count"), Some(&JsonValue::Int(1)));

    let who = who_can_access(&rules, "deny-overrides", "deploy", "staging/app", &["dev", "anon"]);
    let allowed = match who.get("allowed_subjects") { Some(JsonValue::Array(a)) => a, _ => panic!() };
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0].as_str(), Some("dev"));
}

#[test]
fn v8_memsql_v3_index_alter_left_join_explain_and_migrations() {
    let mut db = MemSql::new();
    db.exec("CREATE TABLE users (id INTEGER, name TEXT)", &[]).unwrap();
    db.exec("CREATE TABLE orders (uid INTEGER, total INTEGER)", &[]).unwrap();
    db.exec("INSERT INTO users (id, name) VALUES (1, 'Ada'), (2, 'Bob')", &[]).unwrap();
    db.exec("INSERT INTO orders (uid, total) VALUES (1, 100)", &[]).unwrap();

    let ex_scan = db.exec("EXPLAIN SELECT name FROM users WHERE id = 1", &[]).unwrap();
    assert_eq!(ex_scan.rows[0][0], SqlValue::Text("FULL_TABLE_SCAN".into()));

    db.exec("CREATE INDEX idx_users_id ON users(id)", &[]).unwrap();
    let ex_idx = db.exec("EXPLAIN SELECT name FROM users WHERE id = 1", &[]).unwrap();
    assert_eq!(ex_idx.rows[0][0], SqlValue::Text("INDEX_LOOKUP".into()));

    db.exec("ALTER TABLE users ADD COLUMN role TEXT", &[]).unwrap();
    let lj = db.exec("SELECT users.name, orders.total FROM users LEFT JOIN orders ON users.id = orders.uid", &[]).unwrap();
    assert_eq!(lj.rows.len(), 2);
    assert_eq!(lj.rows[1][1], SqlValue::Null);

    let mig = verify_migrations(
        &["CREATE TABLE m(id INTEGER)".into()],
        &["DROP TABLE m".into()],
    )
    .unwrap();
    assert_eq!(mig.get("repeatable").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(mig.get("tables_after_down"), Some(&JsonValue::Int(0)));
    assert_eq!(mig.get("tables_after_up"), Some(&JsonValue::Int(1)));
}

#[test]
fn v8_fuzz_corpus_and_shrink_export() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("corpus");
    std::env::set_var("FANG_BLOOD_CACHE_DIR", dir.join("cache"));

    let a1 = corpus_add("demo_mod", r#"{"x":42}"#).unwrap();
    assert_eq!(a1.get("deduplicated").and_then(|v| v.as_bool()), Some(false));
    let a2 = corpus_add("demo_mod", r#"{"x":42}"#).unwrap();
    assert_eq!(a2.get("deduplicated").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(corpus_list("demo_mod").get("count"), Some(&JsonValue::Int(1)));

    let fg = dir.join("buggy.fg");
    fs::write(&fg, "pub fn check_lt_100(x: i64) -> bool { x < 100 }\n").unwrap();
    let sh = shrink_and_export(&fg, "check_lt_100", &[9999]).unwrap();
    assert_eq!(sh.get("reproduced").and_then(|v| v.as_bool()), Some(true));
    let shrunk = match sh.get("shrunk_args") { Some(JsonValue::Array(a)) => a, _ => panic!() };
    assert_eq!(shrunk[0], JsonValue::Int(100));
    assert!(sh.get("regression_test_fg").and_then(|v| v.as_str()).unwrap().contains("test_regression_check_lt_100"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v8_arch_map_and_fbg_v3_channels_pipeline_mock() {
    let dir = temp_dir("arch");
    let out = dir.join("arch.html");
    let map = generate_arch_map(Path::new("examples"), Some(&out)).unwrap();
    assert_eq!(map.get("ok").and_then(|v| v.as_bool()), Some(true));
    let html = fs::read_to_string(&out).unwrap();
    assert!(html.contains("<svg"), "arch map missing SVG");
    let _ = fs::remove_dir_all(&dir);

    let (fok, frep) = run_fbg_file(Path::new("examples/v8_channels_pipeline.fbg")).unwrap();
    assert!(fok, "v8 fbg failed: {}", frep.to_json());
}
