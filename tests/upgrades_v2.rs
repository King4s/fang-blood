use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fang::json::JsonValue;
use fang_blood::batteries::{LoopbackHttp, MemKv, TapeRng};
use fang_blood::concurrency::{scoped_join, scoped_race, RaceOutcome, RaceTask};
use fang_blood::derive_gen::generate_derives_file;
use fang_blood::effects_sandbox::run_scenario_file;
use fang_blood::fbg_lang::run_fbg_file;
use fang_blood::fmt_lint::{fmt_file, lint_file};
use fang_blood::model_check::{run_model_check, ModelCheckConfig};
use fang_blood::re_lifter::lift_pseudocode_to_fang;
use fang_blood::runner_bench::{bench_file, run_native};
use fang_blood::templates::scaffold_template;
use fang_blood::workspace::{run_workspace, watch_workspace};

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v2-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn upgrade_1_fbg_service_layer_provide_test() {
    let (ok, rep) = run_fbg_file(Path::new("examples/app_effects.fbg")).unwrap();
    assert!(ok, "fbg report: {}", rep.to_json());
    assert_eq!(rep.get("verified").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(rep.get("services"), Some(&JsonValue::Int(1)));
    assert_eq!(rep.get("layers"), Some(&JsonValue::Int(1)));
}

#[test]
fn upgrade_2_derive_generates_compilable_safe_rust() {
    let dir = temp_dir("derive");
    let rep = generate_derives_file(Path::new("examples/api_types.fg"), &dir).unwrap();
    assert_eq!(rep.get("structs_count"), Some(&JsonValue::Int(1)));
    let rs = dir.join("api_types_derived.rs");
    let exe = dir.join(if cfg!(windows) { "derived_test.exe" } else { "derived_test" });
    let status = Command::new("rustc")
        .args(["--test", "-D", "warnings", &rs.display().to_string(), "-o", &exe.display().to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "rustc failed on generated derive file");
    let run_status = Command::new(&exe).status().unwrap();
    assert!(run_status.success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_3_real_scoped_race_and_join() {
    let tasks: Vec<RaceTask<&'static str>> = vec![
        ("slow".into(), Box::new(|tok| {
            for _ in 0..40 {
                if tok.is_cancelled() { return "cancelled"; }
                std::thread::sleep(Duration::from_millis(5));
            }
            "slow"
        })),
        ("fast".into(), Box::new(|_| {
            std::thread::sleep(Duration::from_millis(10));
            "fast"
        })),
    ];
    match scoped_race(tasks, Some(Duration::from_secs(2))) {
        RaceOutcome::Won { winner_name, value, cancelled, .. } => {
            assert_eq!(winner_name, "fast");
            assert_eq!(value, "fast");
            assert_eq!(cancelled, vec!["slow".to_string()]);
        }
        other => panic!("expected Won, got {:?}", other),
    }

    let joined = scoped_join(vec![
        Box::new(|| 10 + 1),
        Box::new(|| 20 + 2),
        Box::new(|| 30 + 3),
    ]);
    assert_eq!(joined, vec![11, 22, 33]);
}

#[test]
fn upgrade_4_struct_model_check_deadlock_and_liveness() {
    let cfg = ModelCheckConfig {
        init_fn: "door_init".into(),
        step_fn: "door_step".into(),
        invariant_fn: "door_invariant".into(),
        actions: vec![0, 1, 2],
        max_states: 500,
        max_depth: 16,
        check_deadlocks: true,
        terminal_fn: None,
        eventually_fn: Some("door_eventually_unlocked".into()),
        action_names: Vec::new(),
        emit_mermaid: false,
        extra_invariants: Vec::new(),
        leads_to: None,
        emit_html_path: None,
    };
    let (ok, rep) = run_model_check(Path::new("examples/struct_protocol.fg"), &cfg).unwrap();
    assert!(ok, "struct model-check: {}", rep.to_json());
    assert_eq!(rep.get("exhausted").and_then(|v| v.as_bool()), Some(true));

    // Deadlock test: state 0 transitions to 1, state 1 loops to 1 forever.
    let dir = temp_dir("deadlock");
    let fg = dir.join("stuck.fg");
    fs::write(
        &fg,
        "pub fn init() -> i64 { 0 }\n\
         pub fn step(s: i64, _a: i64) -> i64 { if s == 0 { 1 } else { 1 } }\n\
         pub fn inv(s: i64) -> bool { s >= 0 }\n\
         pub fn goal(s: i64) -> bool { s == 9 }\n",
    ).unwrap();
    let dl_cfg = ModelCheckConfig {
        init_fn: "init".into(),
        step_fn: "step".into(),
        invariant_fn: "inv".into(),
        actions: vec![0, 1],
        max_states: 50,
        max_depth: 8,
        check_deadlocks: true,
        terminal_fn: None,
        eventually_fn: None,
        action_names: Vec::new(),
        emit_mermaid: false,
        extra_invariants: Vec::new(),
        leads_to: None,
        emit_html_path: None,
    };
    let (ok_dl, rep_dl) = run_model_check(&fg, &dl_cfg).unwrap();
    assert!(!ok_dl);
    assert_eq!(rep_dl.get("status").and_then(|v| v.as_str()), Some("deadlock"));

    let lv_cfg = ModelCheckConfig {
        check_deadlocks: false,
        eventually_fn: Some("goal".into()),
        ..dl_cfg
    };
    let (ok_lv, rep_lv) = run_model_check(&fg, &lv_cfg).unwrap();
    assert!(!ok_lv);
    assert_eq!(rep_lv.get("status").and_then(|v| v.as_str()), Some("liveness_violated"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_5_workspace_and_watch() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("ws");
    std::env::set_var("FANG_BLOOD_CACHE_DIR", dir.join("cache"));
    let ws = dir.join("proj");
    scaffold_template(&ws, "ws_mod", "cli").unwrap();
    let (ok1, r1) = run_workspace(&ws, true, true, 99, 25).unwrap();
    assert!(ok1, "ws1: {}", r1.to_json());
    assert!(matches!(r1.get("tests_run"), Some(JsonValue::Int(n)) if *n >= 1));
    let (ok2, r2) = run_workspace(&ws, true, true, 99, 25).unwrap();
    assert!(ok2);
    assert_eq!(r2.get("tests_run"), Some(&JsonValue::Int(0)));
    let w = watch_workspace(&ws, 20, 1).unwrap();
    assert_eq!(w.get("ticks"), Some(&JsonValue::Int(1)));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_6_native_run_and_bench() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("run-bench");
    std::env::set_var("FANG_BLOOD_CACHE_DIR", dir.join("cache"));
    let (ok, rep) = run_native(Path::new("examples/hello_native.fg"), false).unwrap();
    assert!(ok, "run rep: {}", rep.to_json());
    assert_eq!(rep.get("stdout").and_then(|v| v.as_str()).map(|s| s.trim()), Some("100"));

    let base = dir.join("bench_base.json");
    let (bok, brep) = bench_file(Path::new("examples/lock_protocol.fg"), 10, None, Some(&base)).unwrap();
    assert!(bok, "bench: {}", brep.to_json());
    assert!(base.is_file());
    let (_bok2, brep2) = bench_file(Path::new("examples/lock_protocol.fg"), 10, Some(&base), None).unwrap();
    assert_eq!(brep2.get("proved_vcs"), Some(&JsonValue::Int(6)));
    assert!(matches!(brep2.get("benches"), Some(JsonValue::Array(arr)) if !arr.is_empty()), "bench output: {}", brep2.to_json());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_7_batteries_memkv_loopback_tape() {
    let mut kv = MemKv::new();
    kv.put("k", "v");
    assert_eq!(kv.get("k").as_deref(), Some("v"));
    let mut row = std::collections::BTreeMap::new();
    row.insert("total".into(), "150".into());
    kv.insert_row("orders", row);
    assert_eq!(kv.query_gt_i64("orders", "total", 100).len(), 1);

    let mut http = LoopbackHttp::new();
    http.route("GET", "/hi/{name}", 200, "hello {name}");
    assert_eq!(http.request("GET", "/hi/Ada", "").body, "hello Ada");
    assert_eq!(http.request("GET", "/nope", "").status, 404);

    let mut t1 = TapeRng::from_seed(1234);
    let mut t2 = TapeRng::from_seed(1234);
    assert_eq!(t1.pick(100), t2.pick(100));
    assert_eq!(t1.replay_token(), t2.replay_token());

    let (ok, rep) = run_scenario_file(
        Path::new("examples/batteries_full.blood.json"),
        Some(Path::new("examples/lock_protocol.fg")),
    ).unwrap();
    assert!(ok, "batteries_full: {}", rep.to_json());
}

#[test]
fn upgrade_8_c_pseudocode_lifter_produces_valid_fang() {
    let pure_c = "int64_t sub_1000(int64_t a, int64_t b) {\n    if (a < b) return b - a;\n    return a - b;\n}\n";
    let lifted = lift_pseudocode_to_fang("0x1000", pure_c, 3, 7, "demo.exe", "deadbeef");
    assert_eq!(lifted.lift_mode, "pure_lift");
    assert!(lifted.typechecks, "lifted code failed typecheck:\n{}", lifted.fg_source);

    let ext_c = "int64_t sub_2000(int64_t x) {\n    return external_call(x);\n}\n";
    let stub = lift_pseudocode_to_fang("0x2000", ext_c, 1, 2, "demo.exe", "deadbeef");
    assert_eq!(stub.lift_mode, "contract_stub");
    assert!(stub.typechecks);
}

#[test]
fn upgrade_10_fmt_lint_and_templates() {
    let dir = temp_dir("fmt-tpl");
    let messy = dir.join("messy.fg");
    fs::write(&messy, "pub fn ok(x: i64) -> i64   \r\n    ensures { result == x }\r\n{\r\n\tx\r\n}\r\n\r\n\r\n").unwrap();
    let (chk_before, _) = fmt_file(&messy, true).unwrap();
    assert!(!chk_before);
    let (fmt_ok, _) = fmt_file(&messy, false).unwrap();
    assert!(fmt_ok);
    let (chk_after, _) = fmt_file(&messy, true).unwrap();
    assert!(chk_after);

    let (lint_ok, lint_rep) = lint_file(&messy).unwrap();
    assert!(lint_ok, "lint: {}", lint_rep.to_json());

    for tpl in ["cli", "mcp", "tui", "web"] {
        let tdir = dir.join(format!("app_{}", tpl));
        let res = scaffold_template(&tdir, "demo", tpl).unwrap();
        assert_eq!(res.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert!(tdir.join("fang-blood.toml").is_file());
    }
    let _ = fs::remove_dir_all(&dir);
}
