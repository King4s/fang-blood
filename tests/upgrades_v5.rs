use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use fang::json::JsonValue;
use fang_blood::builder::build_emit;
use fang_blood::cache_mgmt::{cache_prune, cache_status, profile_file};
use fang_blood::code_nav::{lint_dead_and_fix, map_workspace, rewrite_workspace, show_definitions};
use fang_blood::derive_gen::generate_derives_file;
use fang_blood::effects_sandbox::run_scenario_json;
use fang_blood::fbg_lang::run_fbg_file;
use fang_blood::incremental::TestRunConfig;
use fang_blood::mcp::tools_list;
use fang_blood::pkg_guide::{guide_topic, pkg_command};
use fang_blood::re_bridge::{doctor, verify_embedded_kernels, ReConfig};
use fang_blood::sql_engine::{MemSql, SqlValue};
use fang_blood::std_batteries::{
    base64_decode, base64_encode, crc32_ieee, fuzzy_score, hex_decode, hex_encode,
    regex_is_match, rle_compress, rle_decompress, unified_diff,
};
use fang_blood::std_formats::{
    json_query, parse_csv, parse_toml_flat, parse_url, run_fd, run_grep, run_jq,
    semver_satisfies, uuid_from_seed, write_csv,
};
use fang_blood::test_runner_ext::{
    decode_replay_token, encode_replay_token, run_extended_tests, ExtendedTestConfig,
};

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v5-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v5_all_eleven_fang_kernels_embedded_and_valid() {
    let (ok, count, total_vcs) = verify_embedded_kernels();
    assert!(ok);
    assert_eq!(count, 60);
    assert_eq!(total_vcs, 536);
    let doc = doctor(&ReConfig::from_env());
    assert_eq!(doc.get("embedded_kernels"), Some(&JsonValue::Int(60)));
    assert_eq!(doc.get("embedded_vcs"), Some(&JsonValue::Int(536)));
    assert_eq!(match tools_list() { JsonValue::Array(a) => a.len(), _ => 0 }, 112);
}

#[test]
fn v5_code_nav_map_show_lint_dead_fix_and_rewrite() {
    let map = map_workspace(Path::new("."), None, Some("*clamp*"), true).unwrap();
    assert!(matches!(map.get("count"), Some(JsonValue::Int(n)) if *n >= 1));

    let shown = show_definitions(
        Path::new("."),
        &["clamp_page_size".into()],
        true,
        true,
        false,
    )
    .unwrap();
    assert_eq!(shown.get("ok").and_then(|v| v.as_bool()), Some(true));

    let dir = temp_dir("nav");
    let fg = dir.join("dead.fg");
    fs::write(
        &fg,
        "pub fn main() -> i64 { live_fn(1) }\r\n\
         fn live_fn(x: i64) -> i64 { x }\r\n\
         fn unused_helper(x: i64) -> i64 { x + 1 }\r\n",
    )
    .unwrap();

    let (_ok, lint) = lint_dead_and_fix(&fg, true, None, false, false).unwrap();
    assert_eq!(lint.get("dead_count"), Some(&JsonValue::Int(1)));

    let rw_dry = rewrite_workspace(&fg, false).unwrap();
    assert_eq!(rw_dry.get("changed_count"), Some(&JsonValue::Int(1)));
    let (_ok2, lint_fixed) = lint_dead_and_fix(&fg, false, None, true, false).unwrap();
    assert!(matches!(lint_fixed.get("fixed_files"), Some(JsonValue::Array(a)) if a.len() == 1));
    let rw_after = rewrite_workspace(&fg, false).unwrap();
    assert_eq!(rw_after.get("changed_count"), Some(&JsonValue::Int(0)));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v5_extended_test_runner_list_filter_slowest_fuzz_replay_trace() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("test-ext");
    std::env::set_var("FANG_BLOOD_CACHE_DIR", dir.join("cache"));

    let tok = encode_replay_token(0x1234_ABCD, 50);
    assert!(tok.starts_with("fb1_"));
    assert_eq!(decode_replay_token(&tok), Some((0x1234_ABCD, 50)));
    assert_eq!(decode_replay_token("42"), Some((42, 200)));

    let fg = Path::new("examples/lock_protocol.fg");
    let list_cfg = ExtendedTestConfig {
        base: TestRunConfig::for_file(fg),
        filter_k: None,
        list_target: Some("clamp_page_size".into()),
        only_failed: false,
        show_last: false,
        slowest: None,
        seed_range: None,
        fuzz_ms: None,
        trace_fn: None,
    };
    let (lok, lrep) = run_extended_tests(fg, &list_cfg).unwrap();
    assert!(lok);
    assert!(matches!(lrep.get("count"), Some(JsonValue::Int(n)) if *n >= 1));

    let filt_cfg = ExtendedTestConfig {
        list_target: None,
        filter_k: Some("clamp".into()),
        slowest: Some(2),
        ..list_cfg.clone()
    };
    let (fok, frep) = run_extended_tests(fg, &filt_cfg).unwrap();
    assert!(fok);
    assert!(matches!(frep.get("slowest"), Some(JsonValue::Array(a)) if !a.is_empty()));

    let trace_cfg = ExtendedTestConfig {
        list_target: None,
        trace_fn: Some("test_lock_transitions".into()),
        ..list_cfg.clone()
    };
    let (tok_tr, trep) = run_extended_tests(fg, &trace_cfg).unwrap();
    assert!(tok_tr, "trace: {}", trep.to_json());

    let seed_cfg = ExtendedTestConfig {
        list_target: None,
        seed_range: Some((0, 3)),
        ..list_cfg.clone()
    };
    assert!(run_extended_tests(fg, &seed_cfg).unwrap().0);

    let fuzz_cfg = ExtendedTestConfig {
        list_target: None,
        fuzz_ms: Some(40),
        ..list_cfg
    };
    assert!(run_extended_tests(fg, &fuzz_cfg).unwrap().0);

    let last_cfg = ExtendedTestConfig {
        base: TestRunConfig::for_file(Path::new(".")),
        filter_k: None,
        list_target: None,
        only_failed: false,
        show_last: true,
        slowest: None,
        seed_range: None,
        fuzz_ms: None,
        trace_fn: None,
    };
    assert!(run_extended_tests(Path::new("."), &last_cfg).unwrap().0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v5_memsql_engine_fbg_and_sandbox() {
    let mut db = MemSql::new();
    db.exec("CREATE TABLE orders (customer TEXT, total INTEGER)", &[]).unwrap();
    db.exec(
        "INSERT INTO orders (customer, total) VALUES (?, ?), (?, ?)",
        &[
            SqlValue::Text("Acme".into()),
            SqlValue::Int(45),
            SqlValue::Text("Beacon".into()),
            SqlValue::Int(180),
        ],
    )
    .unwrap();
    let res = db.exec("SELECT customer, total FROM orders WHERE total > 100 ORDER BY total DESC LIMIT 1", &[]).unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0].as_display(), "Beacon");
    assert_eq!(db.exec("SELECT SUM(total) FROM orders", &[]).unwrap().rows[0][0], SqlValue::Int(225));
    db.exec("UPDATE orders SET total = 200 WHERE customer = 'Beacon'", &[]).unwrap();
    assert_eq!(db.exec("SELECT MAX(total) FROM orders", &[]).unwrap().rows[0][0], SqlValue::Int(200));
    db.exec("DELETE FROM orders WHERE total < 100", &[]).unwrap();
    assert_eq!(db.exec("SELECT COUNT(*) FROM orders", &[]).unwrap().rows[0][0], SqlValue::Int(1));

    let (fbg_ok, fbg_rep) = run_fbg_file(Path::new("examples/sql_orders.fbg")).unwrap();
    assert!(fbg_ok, "sql_orders.fbg: {}", fbg_rep.to_json());

    let scen = fang::json::parse_json(
        r#"{"steps":[
            {"op":"sql_exec","sql":"CREATE TABLE t(id INTEGER, name TEXT)"},
            {"op":"sql_exec","sql":"INSERT INTO t(id, name) VALUES(1, 'Ada')"},
            {"op":"sql_assert","sql":"SELECT name FROM t WHERE id = 1","expect_count":1,"expect_val":"Ada"}
        ]}"#,
    )
    .unwrap();
    assert!(run_scenario_json(&scen, None).unwrap().0);
}

#[test]
fn v5_derive_sqlrow_show_eq_copy_and_service_http_api() {
    let dir = temp_dir("derive-v5");
    let src = dir.join("api.fg");
    fs::write(
        &src,
        "//@derive(Json, SqlRow, Eq, Show)\n\
         pub struct Order {\n    customer: String,\n    total: i64,\n}\n\n\
         //@derive(Copy, Eq, Show)\n\
         pub struct Point {\n    x: i64,\n    y: i64,\n}\n\n\
         //@derive(HttpApi)\n\
         service Users {\n\
             //@http.get(path: \"/users/{id}\")\n\
             fn get(id: i64) -> String\n\
         }\n",
    )
    .unwrap();
    let rep = generate_derives_file(&src, &dir).unwrap();
    assert_eq!(rep.get("structs_count"), Some(&JsonValue::Int(2)));
    assert_eq!(rep.get("services_count"), Some(&JsonValue::Int(1)));

    let rs = dir.join("api_derived.rs");
    let code = fs::read_to_string(&rs).unwrap();
    assert!(code.contains("pub trait UsersService"));
    assert!(code.contains("pub struct UsersHttpApp"));
    assert!(code.contains("pub struct UsersHttpClient"));
    assert!(code.contains("pub fn create_table_sql()"));

    // Append service test and compile+run with rustc --test -D warnings.
    let mut with_svc_test = code;
    with_svc_test.push_str(
        "\nstruct LiveUsers;\nimpl UsersService for LiveUsers { fn get(&self, id: i64) -> String { format!(\"user-{}\", id) } }\n\
         #[test] fn service_loopback_roundtrip() {\n\
             let app = UsersHttpApp::new(LiveUsers);\n\
             let client = UsersHttpClient::new(&app);\n\
             assert_eq!(client.get(42).0, 200);\n\
         }\n",
    );
    fs::write(&rs, with_svc_test).unwrap();
    let exe = dir.join(if cfg!(windows) { "api_test.exe" } else { "api_test" });
    let status = Command::new("rustc")
        .args(["--test", "-D", "warnings", &rs.display().to_string(), "-o", &exe.display().to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "rustc failed on v5 derive");
    assert!(Command::new(&exe).status().unwrap().success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v5_cache_prune_profile_guide_and_pkg() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("cache-pkg");
    let gcache = dir.join("cache");
    fs::create_dir_all(gcache.join("modules")).unwrap();
    std::env::set_var("FANG_BLOOD_CACHE_DIR", &gcache);
    fs::write(gcache.join("modules/a.bin"), vec![1u8; 2048]).unwrap();
    fs::write(gcache.join("modules/b.bin"), vec![2u8; 2048]).unwrap();

    let st = cache_status();
    assert_eq!(st.get("file_count"), Some(&JsonValue::Int(2)));
    let dry = cache_prune(Some(0), true).unwrap();
    assert_eq!(dry.get("evicted_count"), Some(&JsonValue::Int(2)));
    assert_eq!(cache_status().get("file_count"), Some(&JsonValue::Int(2)));
    let real = cache_prune(Some(0), false).unwrap();
    assert_eq!(real.get("remaining_bytes"), Some(&JsonValue::Int(0)));

    let (pok, prep) = profile_file(Path::new("examples/lock_protocol.fg"), 5, None).unwrap();
    assert!(pok, "profile: {}", prep.to_json());

    let g = guide_topic(Some("sql"));
    assert!(g.get("content").and_then(|v| v.as_str()).unwrap().contains("MemSql"));

    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();
    assert!(matches!(pkg_command(&proj, "search", Some("sql"), false).unwrap().get("count"), Some(JsonValue::Int(n)) if *n >= 1));
    pkg_command(&proj, "add", Some("sql"), false).unwrap();
    let lk = pkg_command(&proj, "lock", None, false).unwrap();
    assert_eq!(lk.get("locked_count"), Some(&JsonValue::Int(1)));
    assert!(proj.join("fang-blood.lock").is_file());
    assert_eq!(pkg_command(&proj, "why", Some("sql"), false).unwrap().get("direct_dependency").and_then(|v| v.as_bool()), Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v5_stdlib_batteries_formats_apps_and_build_emit() {
    let raw = b"aaaaabbbbbcccccdd";
    let comp = rle_compress(raw);
    assert_eq!(rle_decompress(&comp).unwrap(), raw);
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    let b64 = base64_encode(b"fang-blood");
    assert_eq!(base64_decode(&b64).unwrap(), b"fang-blood");
    let hx = hex_encode(b"\xde\xad\xbe\xef");
    assert_eq!(hx, "deadbeef");
    assert_eq!(hex_decode(&hx).unwrap(), b"\xde\xad\xbe\xef");
    assert!(regex_is_match("^fang-[a-z]+$", "fang-blood"));
    assert!(!regex_is_match("^fang-[0-9]+$", "fang-blood"));
    assert!(unified_diff("a\nb\n", "a\nc\n").contains("-b\n+c"));
    assert!(fuzzy_score("fb", "fang_blood").is_some());

    let csv_rows = parse_csv("a,\"b,c\"\n1,\"d\"\"e\"\n");
    assert_eq!(csv_rows[0][1], "b,c");
    assert_eq!(csv_rows[1][1], "d\"e");
    assert!(write_csv(&csv_rows).contains("\"b,c\""));
    assert_eq!(parse_toml_flat("[pkg]\nname = \"demo\"\n").get("pkg.name").map(|s| s.as_str()), Some("demo"));
    let doc = fang::json::parse_json(r#"{"items":[{"name":"Ada"}]}"#).unwrap();
    assert_eq!(json_query(&doc, "$.items[0].name").unwrap(), JsonValue::Str("Ada".into()));
    assert_eq!(parse_url("https://example.com:8443/v1?x=1").unwrap().get("host"), Some(&JsonValue::Str("example.com".into())));
    assert!(semver_satisfies("1.4.2", "^1.2.0").unwrap());
    assert!(!semver_satisfies("2.0.0", "^1.2.0").unwrap());
    assert_eq!(uuid_from_seed(7), uuid_from_seed(7));
    assert_eq!(uuid_from_seed(7).len(), 36);

    assert!(matches!(run_grep("MAX_SQL_ROWS", Path::new("fang_core")).unwrap().get("count"), Some(JsonValue::Int(n)) if *n >= 1));
    assert!(matches!(run_fd(Some("*.fbg"), Path::new("examples")).unwrap().get("count"), Some(JsonValue::Int(n)) if *n >= 2));
    assert_eq!(run_jq(".entry", Path::new("fang_core/sql_kernel.cert.json")).unwrap().get("result"), Some(&JsonValue::Str("fang_core/sql_kernel.fg".into())));

    let dir = temp_dir("emit");
    let (sok, srep) = build_emit(Path::new("examples/lock_protocol.fg"), "staticlib", &dir).unwrap();
    assert!(sok, "staticlib emit: {}", srep.to_json());
    let (wok, wrep) = build_emit(Path::new("examples/lock_protocol.fg"), "wasm-opt", &dir).unwrap();
    assert!(wok, "wasm-opt emit: {}", wrep.to_json());
    let _ = fs::remove_dir_all(&dir);
}
