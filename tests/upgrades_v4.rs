use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use fang::cert::{sha256_hex, verify_certificate};
use fang::json::JsonValue;
use fang_blood::derive_gen::generate_derives_file;
use fang_blood::fbg_lang::run_fbg_file;
use fang_blood::incremental::{run_incremental_tests, TestRunConfig};
use fang_blood::lsp_ext::{build_diagnostics, build_document_symbols};
use fang_blood::mcp::tools_list;
use fang_blood::model_check::{run_model_check, ModelCheckConfig};
use fang_blood::re_bridge::{doctor, ReConfig};
use fang_blood::re_lifter::lift_pseudocode_to_fang;
use fang_blood::workspace::run_workspace;

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v4-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn all_eight_fang_kernels_have_valid_sha256_certificates() {
    let kernels = [
        ("blood_scheduler", 29),
        ("ir_lifter_kernel", 18),
        ("contract_oracle", 15),
        ("patch_planner", 16),
        ("actor_router", 17),
        ("semver_graph", 10),
        ("bfs_parent_kernel", 10),
        ("cache_policy", 10),
    ];
    let mut total_vcs = 0i64;
    for (name, expected_vcs) in kernels {
        let fg = format!("fang_core/{}.fg", name);
        let cert_p = format!("fang_core/{}.cert.json", name);
        let src = fs::read(&fg).unwrap();
        let cert_text = fs::read_to_string(&cert_p).unwrap();
        let ver = verify_certificate(&cert_text).unwrap();
        assert_eq!(ver.get("valid").and_then(|v| v.as_bool()), Some(true), "cert invalid: {}", name);
        assert_eq!(ver.get("proved_vcs"), Some(&JsonValue::Int(expected_vcs)), "vcs mismatch: {}", name);
        total_vcs += expected_vcs;
        let parsed = fang::json::parse_json(&cert_text).unwrap();
        let rec_sha = parsed
            .get("files")
            .and_then(|v| match v {
                JsonValue::Array(a) => a.first(),
                _ => None,
            })
            .and_then(|f| f.get("sha256"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert_eq!(rec_sha, sha256_hex(&src));
    }
    assert_eq!(total_vcs, 125);
}

#[test]
fn v4_prop_batch_cache_skip_and_parallel_workspace() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("cache-ws");
    let fg_path = dir.join("prop_mod.fg");
    fs::copy("examples/lock_protocol.fg", &fg_path).unwrap();

    let mut cfg = TestRunConfig::for_file(&fg_path);
    cfg.changed_only = true;
    cfg.cases = 25;

    let (ok1, r1) = run_incremental_tests(&fg_path, &cfg).unwrap();
    assert!(ok1);
    assert_eq!(r1.get("prop_batch_skipped").and_then(|v| v.as_bool()), Some(false));

    let (ok2, r2) = run_incremental_tests(&fg_path, &cfg).unwrap();
    assert!(ok2);
    assert_eq!(r2.get("prop_batch_skipped").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(r2.get("tests_run"), Some(&JsonValue::Int(0)));

    std::env::set_var("FANG_BLOOD_CACHE_DIR", dir.join("gcache"));
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("fang-blood.toml"), "name = \"par\"\nmembers = [\".\"]\n").unwrap();
    fs::copy("examples/lock_protocol.fg", ws.join("a.fg")).unwrap();
    fs::copy("examples/struct_protocol.fg", ws.join("b.fg")).unwrap();

    let (wok, wrep) = run_workspace(&ws, true, true, 7, 20).unwrap();
    assert!(wok, "ws: {}", wrep.to_json());
    assert!(matches!(wrep.get("workers"), Some(JsonValue::Int(w)) if *w >= 1));
    let files = match wrep.get("files") {
        Some(JsonValue::Array(arr)) => arr,
        _ => panic!("expected files array"),
    };
    assert_eq!(files.len(), 2);
    let f0 = files[0].get("file").and_then(|v| v.as_str()).unwrap();
    let f1 = files[1].get("file").and_then(|v| v.as_str()).unwrap();
    assert!(f0 < f1, "expected sorted output order: {} vs {}", f0, f1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v4_model_check_parent_pointers_action_names_and_mermaid() {
    let dir = temp_dir("mc-v4");
    let fg = dir.join("counter.fg");
    fs::write(
        &fg,
        "pub fn init() -> i64 { 0 }\n\
         pub fn step(s: i64, a: i64) -> i64 { if a == 1 { s + 1 } else { s } }\n\
         pub fn inv(s: i64) -> bool { s < 2 }\n",
    )
    .unwrap();
    let cfg = ModelCheckConfig {
        init_fn: "init".into(),
        step_fn: "step".into(),
        invariant_fn: "inv".into(),
        actions: vec![0, 1],
        max_states: 100,
        max_depth: 10,
        check_deadlocks: false,
        terminal_fn: None,
        eventually_fn: None,
        action_names: vec!["noop".into(), "inc".into()],
        emit_mermaid: true,
        extra_invariants: Vec::new(),
        leads_to: None,
        emit_html_path: None,
    };
    let (ok, rep) = run_model_check(&fg, &cfg).unwrap();
    assert!(!ok);
    assert!(matches!(rep.get("transitions_explored"), Some(JsonValue::Int(n)) if *n >= 2));
    let mermaid = rep.get("mermaid").and_then(|v| v.as_str()).unwrap();
    assert!(mermaid.starts_with("stateDiagram-v2\n"));
    assert!(mermaid.contains("-->"));
    assert!(mermaid.contains("inc"));
    let trace = match rep.get("trace") {
        Some(JsonValue::Array(arr)) => arr,
        _ => panic!("expected trace"),
    };
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0].get("action_label").and_then(|v| v.as_str()), Some("inc"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v4_derive_json_roundtrip_and_http_crud_compile_clean() {
    let dir = temp_dir("derive-v4");
    let src = dir.join("models.fg");
    fs::write(
        &src,
        "//@derive(Json, HttpApi, KvRow, Cli)\n\
         pub struct TaskItem {\n\
             id: u64,\n\
             title: String,\n\
             done: bool,\n\
         }\n",
    )
    .unwrap();
    let rep = generate_derives_file(&src, &dir).unwrap();
    assert_eq!(rep.get("structs_count"), Some(&JsonValue::Int(1)));
    let rs = dir.join("models_derived.rs");
    let content = fs::read_to_string(&rs).unwrap();
    assert!(content.contains("pub fn from_json("));
    assert!(content.contains("pub fn delete("));
    assert!(content.contains("pub fn get("));

    let exe = dir.join(if cfg!(windows) { "models_test.exe" } else { "models_test" });
    let status = Command::new("rustc")
        .args(["--test", "-D", "warnings", &rs.display().to_string(), "-o", &exe.display().to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "rustc failed on v4 derive");
    assert!(Command::new(&exe).status().unwrap().success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v4_fbg_let_params_table_and_comparisons() {
    let (ok, rep) = run_fbg_file(Path::new("examples/app_effects.fbg")).unwrap();
    assert!(ok, "fbg v4 failed: {}", rep.to_json());
}

#[test]
fn v4_c_lifter_compound_assign_and_ternary() {
    let c = "int64_t calc(int64_t x, int64_t y) {\n    int64_t acc = x > y ? x : y;\n    acc += y;\n    acc ^= 7;\n    return acc;\n}\n";
    let lifted = lift_pseudocode_to_fang("0x4000", c, 2, 8, "demo.exe", "cafebabe");
    assert_eq!(lifted.lift_mode, "pure_lift", "source:\n{}", lifted.fg_source);
    assert!(lifted.fg_source.contains("if x > y { x } else { y }"));
    assert!(lifted.typechecks, "lifted failed typecheck:\n{}", lifted.fg_source);
}

#[test]
fn v4_lsp_diagnostics_and_document_symbols() {
    let good = "pub const LIMIT: i64 = 10;\npub struct BoxVal { v: i64 }\npub fn id(x: i64) -> i64 ensures { result == x } { x }\n";
    let d_good = build_diagnostics(good);
    assert_eq!(match d_good { JsonValue::Array(a) => a.len(), _ => 99 }, 0);
    let syms = build_document_symbols(good);
    assert_eq!(match syms { JsonValue::Array(a) => a.len(), _ => 0 }, 3);

    let bad_smt = "pub fn bad(x: i64) -> i64 ensures { result > x } { x }\n";
    let d_bad = build_diagnostics(bad_smt);
    assert!(matches!(d_bad, JsonValue::Array(a) if !a.is_empty()));
}

#[test]
fn v4_doctor_embedded_kernels_and_mcp_25_tools() {
    let cfg = ReConfig::from_env();
    let doc = doctor(&cfg);
    assert_eq!(doc.get("fang_kernel_cert_valid").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(doc.get("embedded_kernels"), Some(&JsonValue::Int(53)));
    assert_eq!(doc.get("embedded_vcs"), Some(&JsonValue::Int(469)));
    assert!(doc.get("global_cache_dir").and_then(|v| v.as_str()).is_some());

    let tools = tools_list();
    let count = match tools {
        JsonValue::Array(arr) => arr.len(),
        _ => 0,
    };
    assert_eq!(count, 105);
}
