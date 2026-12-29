use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fang::cert::{sha256_hex, verify_certificate};
use fang::json::JsonValue;
use fang_blood::actor_sim::run_actor_scenario_file;
use fang_blood::cert_bundle::{generate_cert_bundle, verify_cert_bundle};
use fang_blood::dep_graph::{analyze_workspace_dag, run_contract_diff};
use fang_blood::ledger::{Ledger, LedgerEntry};
use fang_blood::mutation_gate::{run_mutation_gate, verify_snapshot};
use fang_blood::re_lifter::lift_pseudocode_to_fang;
use fang_blood::repair_loop::repair_file;
use fang_blood::report_ui::generate_report;
use fang_blood::spec_synth::synthesize_spec_offline;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v3-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn all_six_fang_kernels_have_valid_sha256_certificates() {
    let kernels = [
        ("blood_scheduler", 29),
        ("ir_lifter_kernel", 18),
        ("contract_oracle", 15),
        ("patch_planner", 16),
        ("actor_router", 17),
        ("semver_graph", 10),
    ];
    for (name, expected_vcs) in kernels {
        let fg = format!("fang_core/{}.fg", name);
        let cert_p = format!("fang_core/{}.cert.json", name);
        let src = fs::read(&fg).unwrap();
        let cert_text = fs::read_to_string(&cert_p).unwrap();
        let ver = verify_certificate(&cert_text).unwrap();
        assert_eq!(ver.get("valid").and_then(|v| v.as_bool()), Some(true), "cert invalid: {}", name);
        assert_eq!(ver.get("proved_vcs"), Some(&JsonValue::Int(expected_vcs)), "vcs mismatch: {}", name);
        let parsed = fang::json::parse_json(&cert_text).unwrap();
        let rec_sha = parsed
            .get("files")
            .and_then(|v| match v { JsonValue::Array(a) => a.first(), _ => None })
            .and_then(|f| f.get("sha256"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert_eq!(rec_sha, sha256_hex(&src));
    }
}

#[test]
fn upgrade_11_multi_stmt_c_lifter_and_shift_masking() {
    let c = "int64_t mix(int64_t x, int64_t y) {\n    int64_t t = x + y;\n    int64_t s = t << 65;\n    return s ^ x;\n}\n";
    let lifted = lift_pseudocode_to_fang("0x3000", c, 1, 5, "demo.exe", "abc");
    assert_eq!(lifted.lift_mode, "pure_lift");
    assert!(lifted.fg_source.contains("let t: i64 = x + y;"));
    assert!(lifted.fg_source.contains("<< 1"), "expected shift masked mod 64:\n{}", lifted.fg_source);
    assert!(lifted.typechecks, "lifted code did not typecheck:\n{}", lifted.fg_source);
}

#[test]
fn upgrade_12_spec_synthesizer_and_upgrade_16_repair() {
    let dir = temp_dir("synth-repair");
    let fg = dir.join("spec.fg");
    fs::write(
        &fg,
        "#[pure]\n#[total]\n#[no_alloc]\n#[no_recursion]\npub fn always_seven(x: i64) -> i64 {\n    7\n}\n",
    ).unwrap();
    let (ok, rep) = synthesize_spec_offline(&fg, "always_seven", &[7, 7, 7], true).unwrap();
    assert!(ok, "synth: {}", rep.to_json());
    assert_eq!(rep.get("range_kind").and_then(|v| v.as_str()), Some("constant"));
    assert!(fs::read_to_string(&fg).unwrap().contains("ensures { result == 7 }"));

    let bad_fg = dir.join("needs_repair.fg");
    fs::write(
        &bad_fg,
        "#[pure]\n#[total]\npub fn div_safe(a: i64, b: i64) -> i64 {\n    a / b\n}\n",
    ).unwrap();
    let (rok, rrep) = repair_file(&bad_fg, true).unwrap();
    assert!(rok, "repair: {}", rrep.to_json());
    assert_eq!(rrep.get("repaired").and_then(|v| v.as_bool()), Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_13_ledger_overlap_and_monotonic_promotion() {
    let dir = temp_dir("ledger");
    let lp = dir.join("ledger.json");
    let mut l = Ledger::new("deadbeef");
    l.upsert(LedgerEntry { address: 0x1000, size: 16, name: "f1".into(), stage: 2, fg_path: "".into(), cert_sha256: "".into() }).unwrap();
    // Overlapping distinct address rejected.
    assert!(l.upsert(LedgerEntry { address: 0x1008, size: 8, name: "f2".into(), stage: 1, fg_path: "".into(), cert_sha256: "".into() }).is_err());
    // Stage demotion rejected.
    assert!(l.upsert(LedgerEntry { address: 0x1000, size: 16, name: "f1".into(), stage: 1, fg_path: "".into(), cert_sha256: "".into() }).is_err());
    // Promotion allowed.
    l.upsert(LedgerEntry { address: 0x1000, size: 16, name: "f1".into(), stage: 4, fg_path: "f1.fg".into(), cert_sha256: "abc".into() }).unwrap();
    assert_eq!(l.coverage_pct(4), 100);
    l.save(&lp).unwrap();
    let reloaded = Ledger::load(&lp).unwrap();
    assert_eq!(reloaded.entries.len(), 1);
    assert_eq!(reloaded.coverage_pct(4), 100);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_14_actor_sim_ring_backpressure() {
    let (ok, rep) = run_actor_scenario_file(Path::new("examples/actor_ring.json"), None).unwrap();
    assert!(ok, "actor sim: {}", rep.to_json());
    assert_eq!(rep.get("total_delivered"), Some(&JsonValue::Int(5)));
    assert_eq!(rep.get("total_dead_letters"), Some(&JsonValue::Int(1)));
}

#[test]
fn upgrade_15_dag_and_contract_diff() {
    let (ok, dag) = analyze_workspace_dag(Path::new(".")).unwrap();
    assert!(ok, "dag: {}", dag.to_json());
    assert_eq!(dag.get("has_cycle").and_then(|v| v.as_bool()), Some(false));
    assert!(matches!(dag.get("total_nodes"), Some(JsonValue::Int(n)) if *n >= 10));

    let dir = temp_dir("cdiff");
    let old_fg = dir.join("old.fg");
    let new_fg = dir.join("new.fg");
    fs::write(&old_fg, "#[pure]\n#[total]\npub fn f(x: i64) -> i64 ensures { result >= 0 } { if x < 0 { 0 } else { x } }\n").unwrap();
    fs::write(&new_fg, "#[pure]\n#[total]\npub fn f(x: i64) -> i64 ensures { result >= -10 } { if x < 0 { 0 } else { x } }\n").unwrap();
    let (ok_diff, rep) = run_contract_diff(&old_fg, &new_fg, true).unwrap();
    assert!(!ok_diff, "expected regression failure: {}", rep.to_json());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_18_mutate_and_snapshot() {
    let dir = temp_dir("snap");
    let (ok, rep) = run_mutation_gate(Path::new("fang_core/contract_oracle.fg")).unwrap();
    assert!(ok, "mutation gate: {}", rep.to_json());
    assert_eq!(rep.get("trojan_findings"), Some(&JsonValue::Int(0)));

    let sp = dir.join("out.snap");
    let (uok, _) = verify_snapshot(&sp, "hello\nworld\n", true).unwrap();
    assert!(uok);
    let (mok, _) = verify_snapshot(&sp, "hello\r\nworld\r\n", false).unwrap();
    assert!(mok);
    let (fok, _) = verify_snapshot(&sp, "drifted\n", false).unwrap();
    assert!(!fok);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_19_cert_bundle_detects_tamper_and_upgrade_20_report() {
    let dir = temp_dir("bundle");
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join("src/generated")).unwrap();
    fs::write(ws.join("fang-blood.toml"), "name = \"demo\"\nmembers = [\".\"]\n").unwrap();
    fs::write(
        ws.join("m.fg"),
        "#[pure]\n#[total]\n#[no_alloc]\n#[no_recursion]\npub fn id(x: i64) -> i64 ensures { result == x } { x }\n",
    ).unwrap();
    fs::write(ws.join("src/generated/m.rs"), "pub fn id(x: i64) -> i64 { x }\n").unwrap();

    let bp = dir.join("bundle.cert.json");
    let (ok, _) = generate_cert_bundle(&ws, &bp).unwrap();
    assert!(ok);
    let (vok, _) = verify_cert_bundle(&bp).unwrap();
    assert!(vok);

    // Tamper 1 byte in generated Rust -> bundle MUST reject.
    fs::write(ws.join("src/generated/m.rs"), "pub fn id(x: i64) -> i64 { x + 1 }\n").unwrap();
    let (tok, trep) = verify_cert_bundle(&bp).unwrap();
    assert!(!tok, "expected tamper detection: {}", trep.to_json());

    let html_p = dir.join("report.html");
    let (rok, rrep) = generate_report(&ws, Some(&html_p)).unwrap();
    assert!(rok, "report: {}", rrep.to_json());
    assert!(fs::read_to_string(&html_p).unwrap().contains("fang-blood Proof"));
    let _ = fs::remove_dir_all(&dir);
}
