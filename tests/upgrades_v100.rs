use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fang::json::{parse_json, JsonValue};
use fang_blood::crypto_merkle::bytes_to_hex;
use fang_blood::curve25519_sig::{sign_attestation, verify_attestation, x25519, x25519_basepoint};
use fang_blood::embedded_kernels::verify_embedded_kernels;
use fang_blood::fbg_compiler::compile_fbg_to_native;
use fang_blood::fbg_effects::check_fbg_effects;
use fang_blood::fbg_lang::run_fbg_file;
use fang_blood::live_runtime::{serve_http_requests, PersistentSqlDb};
use fang_blood::lsp_v10::{
    build_code_actions, build_definition, build_fbg_diagnostics, build_rich_hover,
};
use fang_blood::mcp::tools_list;
use fang_blood::mcp_discover::{discover_tools, try_dispatch_v100};
use fang_blood::policy::PolicyRule;
use fang_blood::re_bridge::{doctor, ReConfig};
use fang_blood::re_lifter_v5::{lift_call_graph_module, lift_v5_struct_array};
use fang_blood::sat_solver::{solve_cnf, verify_policy_sat};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v100-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn hex_to_32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn v100_all_58_kernels_516_vcs_and_110_mcp_tools() {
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
fn v100_static_effects_and_fbg_run() {
    let app_path = Path::new("examples/v10_blood_effects_app.fbg");
    let src = fs::read_to_string(app_path).unwrap();
    let (ok, rep) = check_fbg_effects(&src).unwrap();
    assert!(ok, "effect check failed: {}", rep.to_json());

    let (rok, rrep) = run_fbg_file(app_path).unwrap();
    assert!(rok, "fbg run failed: {}", rrep.to_json());

    let pure_leak = "#[pure]\npub fn bad() with [Logger] {\n}\n";
    let (lok, lrep) = check_fbg_effects(pure_leak).unwrap();
    assert!(!lok);
    assert!(lrep.to_json().contains("pure_effect_leak"));

    let unhandled = "pub fn needs_net() with [Net] {\n}\n";
    let (uok, urep) = check_fbg_effects(unhandled).unwrap();
    assert!(!uok);
    assert!(urep.to_json().contains("unhandled_effect"));
}

#[test]
fn v100_fbg_native_exe_compiler() {
    let dir = temp_dir("fbg-exe");
    let app_path = Path::new("examples/v10_blood_effects_app.fbg");
    let (ok, rep) = compile_fbg_to_native(app_path, "exe", &dir).unwrap();
    assert!(ok, "fbg native compile failed: {}", rep.to_json());
    let stdout = rep.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
    assert!(stdout.contains("\"ok\":true"), "unexpected stdout: {}", stdout);
    assert!(
        stdout.contains("\"compiled_from\":\"v10_blood_effects_app\""),
        "unexpected stdout: {}",
        stdout
    );
    let rs_path = rep.get("rust_path").and_then(|v| v.as_str()).unwrap();
    let exe_path = rep.get("exe_path").and_then(|v| v.as_str()).unwrap();
    assert!(Path::new(rs_path).is_file());
    assert!(Path::new(exe_path).is_file());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v100_persistent_sql_wal_and_live_http_server() {
    let dir = temp_dir("wal-http");
    let wal_path = dir.join("orders.wal");
    {
        let mut db = PersistentSqlDb::open(&wal_path).unwrap();
        assert_eq!(db.replayed_frames, 0);
        db.exec("CREATE TABLE orders(id INTEGER, amount INTEGER)").unwrap();
        db.exec("INSERT INTO orders(id, amount) VALUES(7, 420)").unwrap();
        assert!(db.wal_bytes() > 0);
    }
    {
        let mut db = PersistentSqlDb::open(&wal_path).unwrap();
        assert_eq!(db.replayed_frames, 2);
        let res = db.exec("SELECT amount FROM orders WHERE id = 7").unwrap();
        assert!(res.to_json().to_json().contains("420"));
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut routes = BTreeMap::new();
    routes.insert("GET /health".to_string(), (200u16, "{\"status\":\"alive\"}".to_string()));

    let client_resp = std::thread::scope(|s| {
        let srv = s.spawn(move || serve_http_requests(&listener, &routes, 1));
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        let srep = srv.join().unwrap().unwrap();
        assert_eq!(srep.get("requests_handled"), Some(&JsonValue::Int(1)));
        buf
    });
    assert!(client_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", client_resp);
    assert!(client_resp.contains("alive"), "resp={}", client_resp);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v100_lsp_hover_definition_code_action_and_fbg_diags() {
    let fg = "#[pure]\n#[total]\npub fn clamp_val(x: i64) -> i64\n    requires { x >= 0 }\n    ensures { result >= 0 }\n{\n    x\n}\n";
    let hover = build_rich_hover(fg, 2, 8, "fallback");
    assert!(hover.contains("clamp_val"), "hover={}", hover);
    assert!(hover.contains("Contract score"), "hover={}", hover);

    let def = build_definition("file:///test.fg", fg, 2, 8);
    assert_eq!(def.get("uri").and_then(|v| v.as_str()), Some("file:///test.fg"));

    let fbg = "effect Logger {\n}\n";
    let edef = build_definition("file:///app.fbg", fbg, 0, 8);
    assert_eq!(edef.get("uri").and_then(|v| v.as_str()), Some("file:///app.fbg"));

    let bad_fg = "#[pure]\npub fn bump(x: i64) -> i64\n    ensures { result > 0 }\n{\n    x + 1\n}\n";
    let actions = build_code_actions("file:///bad.fg", bad_fg);
    if let JsonValue::Array(arr) = actions {
        assert!(!arr.is_empty(), "expected quickfix code action");
    } else {
        panic!("expected array");
    }

    let diags = build_fbg_diagnostics("pub fn f() with [MissingEff] {\n}\n");
    if let JsonValue::Array(arr) = diags {
        assert!(!arr.is_empty(), "expected fbg effect diagnostic");
    } else {
        panic!("expected array");
    }
}

#[test]
fn v100_sat_solver_and_policy_consistency() {
    let sat = solve_cnf(3, &[vec![1, 2], vec![-1, 3], vec![-2, -3]]).unwrap();
    assert_eq!(sat.get("sat").and_then(|v| v.as_bool()), Some(true));
    let model = match sat.get("model") {
        Some(JsonValue::Array(a)) => a
            .iter()
            .map(|v| match v {
                JsonValue::Int(n) => *n as i32,
                _ => 0,
            })
            .collect::<Vec<_>>(),
        _ => panic!("missing model"),
    };
    assert_eq!(model.len(), 3);
    for cl in [vec![1, 2], vec![-1, 3], vec![-2, -3]] {
        assert!(cl.iter().any(|lit| model.contains(lit)), "clause {:?} not satisfied by {:?}", cl, model);
    }

    let unsat = solve_cnf(1, &[vec![1], vec![-1]]).unwrap();
    assert_eq!(unsat.get("sat").and_then(|v| v.as_bool()), Some(false));

    let rules = vec![
        PolicyRule { id: "r1".into(), effect: "allow".into(), subject: "alice".into(), action: "read".into(), resource: "docs/*".into(), condition: None },
        PolicyRule { id: "r2".into(), effect: "deny".into(), subject: "alice".into(), action: "read".into(), resource: "*".into(), condition: None },
    ];
    let pchk = verify_policy_sat(&rules).unwrap();
    assert_eq!(pchk.get("consistent").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(pchk.get("conflict_count"), Some(&JsonValue::Int(1)));
}

#[test]
fn v100_lifter_v5_and_call_graph_module() {
    let flattened = lift_v5_struct_array("int f() { return ctx->x + arr[0]; }", &[]).unwrap();
    assert_eq!(flattened, "ctx_x + arr_0");

    let mod_json = lift_call_graph_module(&[
        ("0x1000", "int64_t f(int64_t x) { return x + 1; }"),
        ("0x1010", "int64_t g(int64_t a, int64_t b) { return a + b; }"),
    ]);
    assert_eq!(mod_json.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(mod_json.get("functions_lifted"), Some(&JsonValue::Int(2)));
    assert_eq!(mod_json.get("typechecks").and_then(|v| v.as_bool()), Some(true));
}

#[test]
fn v100_rfc7748_x25519_test_vector_and_attestation() {
    // Official RFC 7748 Section 6.1 X25519 test vector.
    let alice_priv = hex_to_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_pub_expected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    let bob_priv = hex_to_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_pub_expected = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    let shared_expected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    let alice_pub = x25519_basepoint(&alice_priv);
    let bob_pub = x25519_basepoint(&bob_priv);
    assert_eq!(bytes_to_hex(&alice_pub), alice_pub_expected);
    assert_eq!(bytes_to_hex(&bob_pub), bob_pub_expected);

    let shared_a = x25519(&alice_priv, &bob_pub);
    let shared_b = x25519(&bob_priv, &alice_pub);
    assert_eq!(bytes_to_hex(&shared_a), shared_expected);
    assert_eq!(bytes_to_hex(&shared_b), shared_expected);

    let (pk, sig) = sign_attestation(&alice_priv, b"fang-blood-v1.0.0-cert");
    assert_eq!(pk, alice_pub);
    assert!(verify_attestation(&alice_priv, b"fang-blood-v1.0.0-cert", &sig));
    let mut tampered = sig;
    tampered[0] ^= 0x01;
    assert!(!verify_attestation(&alice_priv, b"fang-blood-v1.0.0-cert", &tampered));
}

#[test]
fn v100_mcp_discover_and_batch_router() {
    let found = discover_tools("verify fang contracts", 5);
    assert!(found.to_json().contains("fb_check"), "found={}", found.to_json());

    let batch_args = parse_json(
        r#"{"calls":[
            {"tool":"fb_sat_solve","arguments":{"num_vars":2,"clauses":"1 2;-1 2"}},
            {"tool":"fb_discover","arguments":{"intent":"verify fang contracts","top_k":3}},
            {"tool":"fb_batch","arguments":{"calls":[]}}
        ]}"#,
    )
    .unwrap();
    let res = try_dispatch_v100("fb_batch", &batch_args).unwrap().unwrap();
    assert_eq!(res.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(res.get("count"), Some(&JsonValue::Int(3)));
    let results = match res.get("results") {
        Some(JsonValue::Array(a)) => a,
        _ => panic!("missing results"),
    };
    assert_eq!(results[0].get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(results[1].get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(results[2].get("ok").and_then(|v| v.as_bool()), Some(false));
}
