use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fang::json::JsonValue;
use fang_blood::accounting::{DoubleEntryLedger, JournalLeg};
use fang_blood::bin_cfg::{scan_bin_cfg, simulate_patch};
use fang_blood::chaos_net::{run_chaos_net, ChaosNetConfig};
use fang_blood::context_pack::pack_context;
use fang_blood::decision_table::{DecisionRule, DecisionTable};
use fang_blood::expr_solver::{eval_formula_dag, solve_int_constraints};
use fang_blood::fbg_lang::run_fbg_file;
use fang_blood::sbom::generate_cyclonedx_sbom;
use fang_blood::search_bm25::Bm25Index;
use fang_blood::timeseries::{analyze_series, ema_x100};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v9-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v9_bm25_search() {
    let mut idx = Bm25Index::new();
    idx.add_doc("a.fg", "verified lock protocol clamp_page_size");
    idx.add_doc("b.fg", "unrelated graphics shader pipeline");
    let res = idx.query("clamp_page_size lock", 5);
    let hits = match res.get("hits") { Some(JsonValue::Array(a)) => a, _ => panic!() };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].get("doc").and_then(|v| v.as_str()), Some("a.fg"));
}

#[test]
fn v9_expr_dag_and_constraint_solver() {
    let mut f = BTreeMap::new();
    f.insert("a".into(), "10".into());
    f.insert("b".into(), "a * 2 + 5".into());
    f.insert("c".into(), "(b + a) / 5".into());
    let ev = eval_formula_dag(&f).unwrap();
    assert_eq!(ev.get("values").and_then(|v| v.get("c")), Some(&JsonValue::Int(7)));

    let mut cyc = BTreeMap::new();
    cyc.insert("x".into(), "y + 1".into());
    cyc.insert("y".into(), "x + 1".into());
    assert!(eval_formula_dag(&cyc).is_err());

    let sol = solve_int_constraints(&[("x".into(), 5, 20), ("y".into(), 10, 20)], Some(20), Some(15));
    assert_eq!(sol.get("sat").and_then(|v| v.as_bool()), Some(true));
}

#[test]
fn v9_timeseries_ema_percentile_anomaly_sparkline() {
    let vals = [10.0, 10.0, 11.0, 10.0, 9.0, 10.0, 100.0];
    let rep = analyze_series(&vals, 3, 2.0);
    assert_eq!(rep.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(matches!(rep.get("anomalies"), Some(JsonValue::Array(a)) if a.contains(&JsonValue::Int(6))));
    assert!(rep.get("sparkline_svg").and_then(|v| v.as_str()).unwrap().starts_with("<svg"));
    assert_eq!(ema_x100(&[10.0, 20.0], 50), vec![1000, 1500]);
}

#[test]
fn v9_double_entry_accounting_and_idempotency() {
    let mut led = DoubleEntryLedger::new();
    // Unbalanced rejected.
    assert!(led.post("bad", "oops", vec![
        JournalLeg { account: "cash".into(), debit_cents: 100, credit_cents: 0 },
        JournalLeg { account: "rev".into(), debit_cents: 0, credit_cents: 99 },
    ]).is_err());

    let r1 = led.post("tx1", "sale", vec![
        JournalLeg { account: "cash".into(), debit_cents: 500, credit_cents: 0 },
        JournalLeg { account: "rev".into(), debit_cents: 0, credit_cents: 500 },
    ]).unwrap();
    assert_eq!(r1.get("duplicate").and_then(|v| v.as_bool()), Some(false));
    let r2 = led.post("tx1", "sale", vec![]).unwrap();
    assert_eq!(r2.get("duplicate").and_then(|v| v.as_bool()), Some(true));
    let tb = led.trial_balance();
    assert_eq!(tb.get("balanced").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(tb.get("debit_total_cents"), Some(&JsonValue::Int(500)));
}

#[test]
fn v9_decision_table_overlap_gap_and_fang_codegen() {
    let dt = DecisionTable {
        hit_policy: "unique".into(),
        default_output: 0,
        rules: vec![
            DecisionRule { lo: 0, hi: 49, output: 1, label: "low".into() },
            DecisionRule { lo: 50, hi: 100, output: 2, label: "high".into() },
        ],
    };
    let aud = dt.audit_overlaps_and_gaps(0, 100).unwrap();
    assert_eq!(aud.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(aud.get("gap_count"), Some(&JsonValue::Int(0)));
    assert_eq!(dt.evaluate(75), vec![2]);
    let fg = dt.compile_to_fang("tier");
    assert!(fang::check_source(&fg).is_ok(), "generated Fang failed check:\n{}", fg);

    let bad = DecisionTable {
        hit_policy: "unique".into(),
        default_output: 0,
        rules: vec![
            DecisionRule { lo: 0, hi: 60, output: 1, label: "a".into() },
            DecisionRule { lo: 50, hi: 100, output: 2, label: "b".into() },
        ],
    };
    assert_eq!(bad.audit_overlaps_and_gaps(0, 100).unwrap().get("ok").and_then(|v| v.as_bool()), Some(false));
}

#[test]
fn v9_bin_cfg_and_non_destructive_patch_sim() {
    let exe = std::env::current_exe().unwrap();
    let cfg = scan_bin_cfg(&exe, 16).unwrap();
    assert_eq!(cfg.get("ok").and_then(|v| v.as_bool()), Some(true));

    let dir = temp_dir("patch");
    let f = dir.join("sample.bin");
    fs::write(&f, b"ABCDEFGH").unwrap();
    let sim = simulate_patch(&f, 2, b"ZZ").unwrap();
    assert_eq!(sim.get("non_destructive").and_then(|v| v.as_bool()), Some(true));
    assert_ne!(sim.get("old_sha256"), sim.get("new_sha256"));
    assert_eq!(fs::read(&f).unwrap(), b"ABCDEFGH");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v9_chaos_net_context_pack_sbom_and_fbg_v4() {
    let c = run_chaos_net(&ChaosNetConfig { packets: 50, seed: 7, loss_pct: 10, reorder_pct: 20, dup_pct: 10, base_ms: 15, jitter_ms: 10 });
    assert_eq!(c.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(c.get("replay_token").and_then(|v| v.as_str()).unwrap().starts_with("fb1_"));

    let pack = pack_context(Path::new("examples"), "clamp_page_size", Some("clamp_page_size"), 400).unwrap();
    assert!(matches!(pack.get("file_count"), Some(JsonValue::Int(n)) if *n >= 1));

    let dir = temp_dir("sbom");
    let sp = dir.join("sbom.json");
    let sbom = generate_cyclonedx_sbom(Some(&sp)).unwrap();
    assert_eq!(sbom.get("bomFormat").and_then(|v| v.as_str()), Some("CycloneDX"));
    assert_eq!(sbom.get("specVersion").and_then(|v| v.as_str()), Some("1.5"));
    assert!(sp.is_file());
    let _ = fs::remove_dir_all(&dir);

    let (ok, rep) = run_fbg_file(Path::new("examples/v9_import_fuzz.fbg")).unwrap();
    assert!(ok, "v9 fbg failed: {}", rep.to_json());
}
