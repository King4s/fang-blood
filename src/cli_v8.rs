use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::arch_map::generate_arch_map;
use crate::bin_scanner::{extract_strings, scan_yara_lite};
use crate::crdt::{verify_crdt_laws, GCounter, LwwRegister};
use crate::crypto_merkle::{
    bytes_to_hex, hkdf_sha256, hmac_sha256, pbkdf2_hmac_sha256, MerkleTree,
};
use crate::fuzz_corpus::{corpus_add, corpus_list, shrink_and_export};
use crate::policy::{audit_policy_conflicts, evaluate_policy, parse_rules_json};
use crate::workflow::{run_workflow_json, workflow_to_mermaid};

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn run_crypto(rest: &[String]) -> Result<bool, String> {
    let op = rest.first().ok_or("usage: fang-blood crypto hmac|hkdf|pbkdf2|merkle <args...>")?;
    let json = match op.as_str() {
        "hmac" => {
            let key = rest.get(1).ok_or("missing key")?;
            let msg = rest.get(2).ok_or("missing message")?;
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("hmac_sha256", JsonValue::Str(bytes_to_hex(&hmac_sha256(key.as_bytes(), msg.as_bytes())))),
            ])
        }
        "hkdf" => {
            let ikm = rest.get(1).ok_or("missing ikm")?;
            let info = rest.get(2).map(|s| s.as_str()).unwrap_or("fang-blood");
            let out_len: usize = rest.get(3).and_then(|s| s.parse().ok()).unwrap_or(32);
            let okm = hkdf_sha256(b"", ikm.as_bytes(), info.as_bytes(), out_len)?;
            JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("okm_hex", JsonValue::Str(bytes_to_hex(&okm)))])
        }
        "pbkdf2" => {
            let pass = rest.get(1).ok_or("missing password")?;
            let salt = rest.get(2).ok_or("missing salt")?;
            let iters: u64 = rest.get(3).and_then(|s| s.parse().ok()).unwrap_or(1000);
            let dk = pbkdf2_hmac_sha256(pass.as_bytes(), salt.as_bytes(), iters, 32)?;
            JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("dk_hex", JsonValue::Str(bytes_to_hex(&dk)))])
        }
        "merkle" => {
            let leaves: Vec<String> = rest
                .get(1)
                .ok_or("missing comma-separated leaves")?
                .split(',')
                .map(|s| fang::cert::sha256_hex(s.trim().as_bytes()))
                .collect();
            let tree = MerkleTree::from_leaves(&leaves);
            let root = tree.root_hex();
            let proof0 = tree.proof(0).unwrap_or_default();
            let valid = MerkleTree::verify_proof(&leaves[0], &proof0, &root);
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(valid)),
                ("merkle_root", JsonValue::Str(root)),
                ("proof_len", JsonValue::Int(proof0.len() as i64)),
                ("verified", JsonValue::Bool(valid)),
            ])
        }
        other => return Err(format!("unknown crypto op '{}'", other)),
    };
    println!("{}", json.to_json());
    Ok(json.get("ok").and_then(|v| v.as_bool()).unwrap_or(true))
}

fn run_crdt(rest: &[String]) -> Result<bool, String> {
    let op = rest.first().ok_or("usage: fang-blood crdt laws|gcounter|lww <args...>")?;
    let json = match op.as_str() {
        "laws" => verify_crdt_laws(),
        "gcounter" => {
            let a_v: u64 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
            let b_v: u64 = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(7);
            let mut a = GCounter::new();
            let mut b = GCounter::new();
            a.inc(0, a_v)?;
            b.inc(1, b_v)?;
            let merged = a.merge(&b);
            JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("value", JsonValue::Int(merged.value() as i64))])
        }
        "lww" => {
            let v1 = rest.get(1).map(|s| s.as_str()).unwrap_or("a");
            let t1: u64 = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
            let v2 = rest.get(3).map(|s| s.as_str()).unwrap_or("b");
            let t2: u64 = rest.get(4).and_then(|s| s.parse().ok()).unwrap_or(2);
            let w = LwwRegister::new(v1, t1, 0).merge(&LwwRegister::new(v2, t2, 1));
            JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("winner", JsonValue::Str(w.value)), ("timestamp", JsonValue::Int(w.timestamp as i64))])
        }
        other => return Err(format!("unknown crdt op '{}'", other)),
    };
    println!("{}", json.to_json());
    Ok(json.get("ok").and_then(|v| v.as_bool()).unwrap_or(true))
}

fn run_policy(rest: &[String]) -> Result<bool, String> {
    let op = rest.first().ok_or("usage: fang-blood policy eval|audit <policy.json> [subject action resource]")?;
    let path = rest.get(1).ok_or("missing policy json path")?;
    let raw = fs::read_to_string(path).map_err(|e| format!("failed reading '{}': {}", path, e))?;
    let parsed = parse_json(&raw)?;
    let arr = match parsed.get("rules") {
        Some(JsonValue::Array(a)) => a,
        _ => return Err("policy JSON missing 'rules' array".into()),
    };
    let rules = parse_rules_json(arr)?;
    let mode = parsed.get("mode").and_then(|v| v.as_str()).unwrap_or("deny-overrides");
    let json = match op.as_str() {
        "audit" => audit_policy_conflicts(&rules),
        "eval" => {
            let sub = rest.get(2).map(|s| s.as_str()).unwrap_or("guest");
            let act = rest.get(3).map(|s| s.as_str()).unwrap_or("read");
            let res = rest.get(4).map(|s| s.as_str()).unwrap_or("/");
            evaluate_policy(&rules, mode, sub, act, res, &BTreeMap::new())
        }
        other => return Err(format!("unknown policy op '{}'", other)),
    };
    println!("{}", json.to_json());
    Ok(true)
}

fn run_fuzz_corpus(rest: &[String]) -> Result<bool, String> {
    let op = rest.first().ok_or("usage: fang-blood fuzz-corpus list|add|shrink <args...>")?;
    let json = match op.as_str() {
        "list" => corpus_list(rest.get(1).ok_or("missing module key")?),
        "add" => corpus_add(rest.get(1).ok_or("missing module key")?, rest.get(2).ok_or("missing input json")?)?,
        "shrink" => {
            let fg = rest.get(1).ok_or("missing <file.fg>")?;
            let fn_name = rest.get(2).ok_or("missing <fn_name>")?;
            let args_csv = rest.get(3).ok_or("missing <a,b,...>")?;
            let args: Vec<i128> = args_csv
                .split(',')
                .map(|s| s.trim().parse::<i128>().map_err(|_| format!("invalid arg '{}'", s)))
                .collect::<Result<_, _>>()?;
            shrink_and_export(Path::new(fg), fn_name, &args)?
        }
        other => return Err(format!("unknown fuzz-corpus op '{}'", other)),
    };
    println!("{}", json.to_json());
    Ok(true)
}

/// Dispatches v0.8.0 CLI subcommands.
pub fn try_run_v8(cmd: &str, rest: &[String]) -> Option<Result<bool, String>> {
    match cmd {
        "crypto" => Some(run_crypto(rest)),
        "crdt" => Some(run_crdt(rest)),
        "workflow" => Some(match rest.first() {
            Some(fp) => fs::read_to_string(fp)
                .map_err(|e| e.to_string())
                .and_then(|s| parse_json(&s))
                .and_then(|spec| {
                    if has_flag(rest, "--mermaid") {
                        println!("{}", workflow_to_mermaid(&spec));
                        Ok(true)
                    } else {
                        let (ok, j) = run_workflow_json(&spec)?;
                        println!("{}", j.to_json());
                        Ok(ok)
                    }
                }),
            None => Err("usage: fang-blood workflow <spec.json> [--mermaid]".into()),
        }),
        "yara" => Some(match rest.first() {
            Some(bin) => {
                if has_flag(rest, "--strings") {
                    extract_strings(Path::new(bin), 4, 64).map(|j| {
                        println!("{}", j.to_json());
                        true
                    })
                } else {
                    scan_yara_lite(Path::new(bin), &[]).map(|j| {
                        println!("{}", j.to_json());
                        true
                    })
                }
            }
            None => Err("usage: fang-blood yara <binary> [--strings]".into()),
        }),
        "policy" => Some(run_policy(rest)),
        "fuzz-corpus" => Some(run_fuzz_corpus(rest)),
        "arch-map" => {
            let dir = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let out = flag_val(rest, "-o");
            Some(generate_arch_map(Path::new(dir), out.as_deref().map(Path::new)).map(|j| {
                println!("{}", j.to_json());
                true
            }))
        }
        _ => None,
    }
}
