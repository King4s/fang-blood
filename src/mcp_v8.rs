use std::collections::BTreeMap;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::arch_map::generate_arch_map;
use crate::bin_scanner::{extract_strings, scan_yara_lite};
use crate::crdt::verify_crdt_laws;
use crate::crypto_merkle::{
    bytes_to_hex, hkdf_sha256, hmac_sha256, pbkdf2_hmac_sha256, MerkleTree,
};
use crate::fuzz_corpus::{corpus_add, corpus_list, shrink_and_export};
use crate::policy::{audit_policy_conflicts, evaluate_policy, parse_rules_json};
use crate::re_lifter_v4::lift_v4_structured;
use crate::sql_v3::verify_migrations;
use crate::workflow::run_workflow_json;

fn tool_def(name: &str, desc: &str, props: Vec<(&str, JsonValue)>, req: &[&str]) -> JsonValue {
    JsonValue::obj(vec![
        ("name", JsonValue::Str(name.into())),
        ("description", JsonValue::Str(desc.into())),
        (
            "inputSchema",
            JsonValue::obj(vec![
                ("type", JsonValue::Str("object".into())),
                ("properties", JsonValue::obj(props)),
                ("required", JsonValue::Array(req.iter().map(|s| JsonValue::Str((*s).into())).collect())),
            ]),
        ),
    ])
}

fn str_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("string".into())), ("description", JsonValue::Str(desc.into()))])
}
fn bool_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("boolean".into())), ("description", JsonValue::Str(desc.into()))])
}
fn int_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("integer".into())), ("description", JsonValue::Str(desc.into()))])
}

pub fn tools_list_v8() -> Vec<JsonValue> {
    vec![
        tool_def("fb_crypto", "Pure-Rust HMAC-SHA256, HKDF-SHA256, PBKDF2-HMAC-SHA256 (crypto_kernel).", vec![("op", str_prop("hmac|hkdf|pbkdf2")), ("key", str_prop("Key, IKM, or password")), ("msg", str_prop("Message, info, or salt")), ("iterations", int_prop("PBKDF2 iterations"))], &["op", "key", "msg"]),
        tool_def("fb_merkle_proof", "Build a SHA-256 Merkle tree and verify an inclusion proof (crypto_kernel).", vec![("leaves", str_prop("Comma-separated leaf strings")), ("index", int_prop("Leaf index to prove"))], &["leaves"]),
        tool_def("fb_crdt", "Verify algebraic CRDT semilattice laws across GCounter, PnCounter, LwwRegister, OrSet (crdt_kernel).", vec![], &[]),
        tool_def("fb_workflow", "Run a saga/workflow JSON spec with guards, retries & LIFO compensation rollback (workflow_kernel).", vec![("spec_json", str_prop("Workflow JSON specification"))], &["spec_json"]),
        tool_def("fb_yara", "Scan a binary with YARA-lite byte/entropy rules or extract ASCII/UTF-16 strings (scanner_kernel).", vec![("file", str_prop("Path to binary")), ("strings_only", bool_prop("Extract strings instead of scanning"))], &["file"]),
        tool_def("fb_policy", "Evaluate or conflict-audit RBAC/ABAC Policy-as-Code rules (policy_kernel).", vec![("op", str_prop("eval|audit")), ("rules_json", str_prop("JSON object with rules array")), ("subject", str_prop("Subject")), ("action", str_prop("Action")), ("resource", str_prop("Resource"))], &["op", "rules_json"]),
        tool_def("fb_sql_migrate", "Verify repeatable MemSql v3 up -> down -> up migrations.", vec![("up_sql", str_prop("Semicolon-separated UP SQL")), ("down_sql", str_prop("Semicolon-separated DOWN SQL"))], &["up_sql", "down_sql"]),
        tool_def("fb_fuzz_corpus", "Manage persistent fuzz corpus or shrink a failing Fang input into a regression test.", vec![("op", str_prop("add|list|shrink")), ("key_or_file", str_prop("Module key or .fg file path")), ("arg", str_prop("Input JSON or fn_name")), ("failing_args", str_prop("CSV integer args for shrink"))], &["op", "key_or_file"]),
        tool_def("fb_arch_map", "Generate offline HTML+SVG architecture, DAG, contract-score & dead-code explorer.", vec![("dir", str_prop("Workspace root")), ("out_html", str_prop("Optional output HTML path"))], &[]),
        tool_def("fb_lifter_v4", "Lift C for-loops, switch/case, or bitfields directly to verifiable Fang code.", vec![("pseudocode", str_prop("C pseudocode snippet"))], &["pseudocode"]),
    ]
}

fn dispatch_crypto(args: &JsonValue) -> Result<JsonValue, String> {
    let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
    let key = args.get("key").and_then(|v| v.as_str()).ok_or("missing key")?;
    let msg = args.get("msg").and_then(|v| v.as_str()).ok_or("missing msg")?;
    match op {
        "hmac" => Ok(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("hmac_sha256", JsonValue::Str(bytes_to_hex(&hmac_sha256(key.as_bytes(), msg.as_bytes())))),
        ])),
        "hkdf" => Ok(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("okm_hex", JsonValue::Str(bytes_to_hex(&hkdf_sha256(b"", key.as_bytes(), msg.as_bytes(), 32)?))),
        ])),
        "pbkdf2" => {
            let iters = match args.get("iterations") { Some(JsonValue::Int(n)) if *n > 0 => *n as u64, _ => 1000 };
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("dk_hex", JsonValue::Str(bytes_to_hex(&pbkdf2_hmac_sha256(key.as_bytes(), msg.as_bytes(), iters, 32)?))),
            ]))
        }
        other => Err(format!("unknown crypto op '{}'", other)),
    }
}

fn dispatch_policy(args: &JsonValue) -> Result<JsonValue, String> {
    let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
    let raw = args.get("rules_json").and_then(|v| v.as_str()).ok_or("missing rules_json")?;
    let parsed = parse_json(raw)?;
    let arr = match parsed.get("rules") {
        Some(JsonValue::Array(a)) => a,
        _ => return Err("rules_json missing 'rules' array".into()),
    };
    let rules = parse_rules_json(arr)?;
    let mode = parsed.get("mode").and_then(|v| v.as_str()).unwrap_or("deny-overrides");
    match op {
        "audit" => Ok(audit_policy_conflicts(&rules)),
        "eval" => {
            let sub = args.get("subject").and_then(|v| v.as_str()).unwrap_or("guest");
            let act = args.get("action").and_then(|v| v.as_str()).unwrap_or("read");
            let res = args.get("resource").and_then(|v| v.as_str()).unwrap_or("/");
            Ok(evaluate_policy(&rules, mode, sub, act, res, &BTreeMap::new()))
        }
        other => Err(format!("unknown policy op '{}'", other)),
    }
}

fn dispatch_fuzz(args: &JsonValue) -> Result<JsonValue, String> {
    let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
    let key = args.get("key_or_file").and_then(|v| v.as_str()).ok_or("missing key_or_file")?;
    match op {
        "list" => Ok(corpus_list(key)),
        "add" => corpus_add(key, args.get("arg").and_then(|v| v.as_str()).ok_or("missing arg")?),
        "shrink" => {
            let fn_name = args.get("arg").and_then(|v| v.as_str()).ok_or("missing arg (fn_name)")?;
            let csv = args.get("failing_args").and_then(|v| v.as_str()).ok_or("missing failing_args")?;
            let nums: Vec<i128> = csv
                .split(',')
                .map(|s| s.trim().parse::<i128>().map_err(|_| "invalid arg"))
                .collect::<Result<_, _>>()?;
            shrink_and_export(Path::new(key), fn_name, &nums)
        }
        other => Err(format!("unknown fuzz_corpus op '{}'", other)),
    }
}

pub fn try_dispatch_v8(name: &str, args: &JsonValue) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_crypto" => Some(dispatch_crypto(args)),
        "fb_merkle_proof" => Some(match args.get("leaves").and_then(|v| v.as_str()) {
            Some(csv) => {
                let leaves: Vec<String> = csv.split(',').map(|s| fang::cert::sha256_hex(s.trim().as_bytes())).collect();
                let idx = match args.get("index") { Some(JsonValue::Int(n)) if *n >= 0 => *n as usize, _ => 0 };
                let tree = MerkleTree::from_leaves(&leaves);
                let root = tree.root_hex();
                let proof = tree.proof(idx).unwrap_or_default();
                let valid = leaves.get(idx).map(|l| MerkleTree::verify_proof(l, &proof, &root)).unwrap_or(false);
                Ok(JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(valid)),
                    ("merkle_root", JsonValue::Str(root)),
                    ("verified", JsonValue::Bool(valid)),
                    ("proof_len", JsonValue::Int(proof.len() as i64)),
                ]))
            }
            None => Err("missing leaves".into()),
        }),
        "fb_crdt" => Some(Ok(verify_crdt_laws())),
        "fb_workflow" => Some(match args.get("spec_json").and_then(|v| v.as_str()) {
            Some(raw) => parse_json(raw).and_then(|s| run_workflow_json(&s).map(|(_, j)| j)),
            None => Err("missing spec_json".into()),
        }),
        "fb_yara" => Some(match args.get("file").and_then(|v| v.as_str()) {
            Some(f) => {
                if args.get("strings_only").and_then(|v| v.as_bool()).unwrap_or(false) {
                    extract_strings(Path::new(f), 4, 64)
                } else {
                    scan_yara_lite(Path::new(f), &[])
                }
            }
            None => Err("missing file".into()),
        }),
        "fb_policy" => Some(dispatch_policy(args)),
        "fb_sql_migrate" => Some(match (args.get("up_sql").and_then(|v| v.as_str()), args.get("down_sql").and_then(|v| v.as_str())) {
            (Some(up), Some(down)) => {
                let ups: Vec<String> = up.split(';').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
                let downs: Vec<String> = down.split(';').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
                verify_migrations(&ups, &downs)
            }
            _ => Err("missing up_sql or down_sql".into()),
        }),
        "fb_fuzz_corpus" => Some(dispatch_fuzz(args)),
        "fb_arch_map" => {
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let out = args.get("out_html").and_then(|v| v.as_str()).map(Path::new);
            Some(generate_arch_map(Path::new(dir), out))
        }
        "fb_lifter_v4" => Some(match args.get("pseudocode").and_then(|v| v.as_str()) {
            Some(pseudo) => {
                let lifted = lift_v4_structured(pseudo, &[("n".into(), "i64".into())]);
                Ok(JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(lifted.is_some())),
                    ("lifted_fang", lifted.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
                ]))
            }
            None => Err("missing pseudocode".into()),
        }),
        _ => None,
    }
}
