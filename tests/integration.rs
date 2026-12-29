use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use fang::cert::{sha256_hex, verify_certificate};
use fang::json::JsonValue;
use fang_blood::builder::build_verified;
use fang_blood::effects_sandbox::run_scenario_file;
use fang_blood::incremental::{run_incremental_tests, TestRunConfig};
use fang_blood::model_check::{run_model_check, ModelCheckConfig};
use fang_blood::verified_kernel;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-test-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn scheduler_cert_matches_source_sha256() {
    let src = fs::read("fang_core/blood_scheduler.fg").unwrap();
    let cert_text = fs::read_to_string("fang_core/blood_scheduler.cert.json").unwrap();
    let verified = verify_certificate(&cert_text).unwrap();
    assert_eq!(verified.get("valid").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(verified.get("proved_vcs"), Some(&JsonValue::Int(29)));
    let cert_json = fang::json::parse_json(&cert_text).unwrap();
    let recorded = cert_json
        .get("files")
        .and_then(|v| match v {
            JsonValue::Array(arr) => arr.first(),
            _ => None,
        })
        .and_then(|f| f.get("sha256"))
        .and_then(|s| s.as_str())
        .unwrap();
    assert_eq!(recorded, sha256_hex(&src));
    assert_eq!(verified_kernel::race_winner_index(40, 10), 1);
    assert_eq!(verified_kernel::clock_advance(10, 50), 60);
}

#[test]
fn incremental_tests_skip_unchanged_passing_tests() {
    let dir = temp_dir("inc");
    let fg_path = dir.join("sample.fg");
    fs::copy("examples/lock_protocol.fg", &fg_path).unwrap();

    let mut cfg = TestRunConfig::for_file(&fg_path);
    cfg.changed_only = true;
    cfg.cases = 25;

    let (ok1, r1) = run_incremental_tests(&fg_path, &cfg).unwrap();
    assert!(ok1);
    assert_eq!(r1.get("tests_run"), Some(&JsonValue::Int(3)));
    assert_eq!(r1.get("tests_skipped"), Some(&JsonValue::Int(0)));

    let (ok2, r2) = run_incremental_tests(&fg_path, &cfg).unwrap();
    assert!(ok2);
    assert_eq!(r2.get("tests_run"), Some(&JsonValue::Int(0)));
    assert_eq!(r2.get("tests_skipped"), Some(&JsonValue::Int(3)));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn model_check_proves_safe_and_catches_buggy_protocol() {
    let safe_cfg = ModelCheckConfig::basic(
        "lock_init".into(),
        "lock_step".into(),
        "lock_invariant".into(),
        vec![0, 1, 2, 3],
        1000,
        16,
    );
    let (ok, report) = run_model_check(std::path::Path::new("examples/lock_protocol.fg"), &safe_cfg).unwrap();
    assert!(ok);
    assert_eq!(report.get("status").and_then(|v| v.as_str()), Some("verified"));
    assert_eq!(report.get("exhausted").and_then(|v| v.as_bool()), Some(true));

    let dir = temp_dir("mc-bug");
    let buggy_fg = dir.join("buggy.fg");
    fs::write(
        &buggy_fg,
        "pub fn init() -> i64 { 0 }\n\
         pub fn step(s: i64, a: i64) -> i64 { if a == 1 { s + 1 } else { s } }\n\
         pub fn inv(s: i64) -> bool { s < 3 }\n",
    )
    .unwrap();
    let bug_cfg = ModelCheckConfig::basic(
        "init".into(),
        "step".into(),
        "inv".into(),
        vec![0, 1],
        100,
        10,
    );
    let (ok_bug, bug_report) = run_model_check(&buggy_fg, &bug_cfg).unwrap();
    assert!(!ok_bug);
    assert_eq!(
        bug_report.get("status").and_then(|v| v.as_str()),
        Some("invariant_violated")
    );
    assert_eq!(
        bug_report.get("violated_state").and_then(|v| v.as_str()),
        Some("i:3")
    );
    let trace_len = match bug_report.get("trace") {
        Some(JsonValue::Array(arr)) => arr.len(),
        _ => 0,
    };
    assert_eq!(trace_len, 3);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn effects_sandbox_runs_deterministic_race_and_memfs() {
    let (ok, report) = run_scenario_file(
        std::path::Path::new("examples/race_memfs.blood.json"),
        Some(std::path::Path::new("examples/lock_protocol.fg")),
    )
    .unwrap();
    assert!(ok);
    assert_eq!(report.get("final_clock_ms"), Some(&JsonValue::Int(47)));
    assert_eq!(report.get("memfs_bytes"), Some(&JsonValue::Int(9)));
}

#[test]
fn builder_exports_certified_rust_and_ts_artifacts() {
    let dir = temp_dir("build");
    let (ok, rep) = build_verified(
        std::path::Path::new("examples/lock_protocol.fg"),
        "rust",
        &dir.join("rust"),
    )
    .unwrap();
    assert!(ok);
    assert_eq!(rep.get("cert_valid").and_then(|v| v.as_bool()), Some(true));
    assert!(dir.join("rust/lock_protocol.rs").is_file());
    assert!(dir.join("rust/lock_protocol.cert.json").is_file());

    let (ok_ts, rep_ts) = build_verified(
        std::path::Path::new("examples/lock_protocol.fg"),
        "ts",
        &dir.join("ts"),
    )
    .unwrap();
    assert!(ok_ts);
    assert_eq!(rep_ts.get("cert_valid").and_then(|v| v.as_bool()), Some(true));
    assert!(dir.join("ts/lock_protocol.wasm").is_file());
    let _ = fs::remove_dir_all(&dir);
}
