use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::blood_v30::{
    check_grammar_bounds, check_sealed_and_impl_visibility, parse_bibtex, s3_sigv4_sign, LogSim,
};
use crate::crypto_merkle::bytes_to_hex;
use crate::curve25519_sig::{sign_attestation, x25519, x25519_basepoint};
use crate::fbg_compiler::compile_fbg_to_native;
use crate::sat_solver::solve_cnf;
use crate::search_bm25::Bm25Index;
use crate::updater::{resolve_repo_dir, run_dual_update, DualUpdateOptions, UpdateSide};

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
fn int_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("integer".into())), ("description", JsonValue::Str(desc.into()))])
}

pub fn tools_list_v100() -> Vec<JsonValue> {
    vec![
        tool_def("fb_discover", "BM25 discovery router finding the best tools among all 112 MCP tools for an intent.", vec![("intent", str_prop("Natural language task description")), ("top_k", int_prop("Max tools to return"))], &["intent"]),
        tool_def("fb_blood_v30", "Blood v0.0.29+v0.0.30 parity helpers: sealed/impl visibility checker, LogSim, AWS SigV4 signer, BibTeX parser, grammar ERR_LIMIT bounds.", vec![("op", str_prop("sealed|log_sim|sigv4|bibtex|grammar_bounds")), ("source", str_prop("Source text for sealed/bibtex")), ("same_package", JsonValue::obj(vec![("type", JsonValue::Str("boolean".into())), ("description", JsonValue::Str("Check @sealed inside home package".into()))])), ("states", int_prop("Grammar state count")), ("suffixes", int_prop("Grammar suffix count"))], &["op"]),
        tool_def("fb_update", "Dual-sided update checker/applier across both Fang (King4s/fang + fang-blood) and upstream Blood (anomalyco/blood).", vec![("mode", str_prop("check|apply (default: check)")), ("side", str_prop("both|fang|blood (default: both)")), ("offline", JsonValue::obj(vec![("type", JsonValue::Str("boolean".into())), ("description", JsonValue::Str("Skip network fetches".into()))])), ("no_install", JsonValue::obj(vec![("type", JsonValue::Str("boolean".into())), ("description", JsonValue::Str("Skip cargo install --force (default: true in MCP)".into()))])), ("since_blood", str_prop("Optional upstream Blood base tag override")), ("mark_blood_synced", str_prop("Optional tag to record in upstream-blood.json")), ("dir", str_prop("Optional fang-blood repository root"))], &[]),
        tool_def("fb_batch", "Execute multiple MCP tool calls in a single round-trip (non-recursive).", vec![("calls", JsonValue::obj(vec![("type", JsonValue::Str("array".into())), ("description", JsonValue::Str("Array of {tool, arguments} objects".into()))]))], &["calls"]),
        tool_def("fb_fbg_build", "Effect-check, SMT-verify, and compile a .fbg app to standalone safe Rust or native .exe.", vec![("file", str_prop("Path to .fbg file")), ("emit", str_prop("rust|exe")), ("out_dir", str_prop("Output directory"))], &["file", "out_dir"]),
        tool_def("fb_sat_solve", "Pure-Rust DPLL SAT-solver over CNF clauses (sat_kernel).", vec![("num_vars", int_prop("Variable count")), ("clauses", str_prop("Semicolon-separated space-delimited literals, e.g. '1 2;-1 3'"))], &["num_vars", "clauses"]),
        tool_def("fb_x25519_sign", "RFC 7748 X25519 key derivation / ECDH or certificate attestation signing (ed25519_kernel).", vec![("priv_hex", str_prop("64-char hex scalar")), ("peer_pub_hex", str_prop("Optional peer pubkey hex for ECDH")), ("message", str_prop("Optional message to attest"))], &["priv_hex"]),
    ]
}

/// Indexes all registered MCP tools via BM25 and returns the top-K matches for `intent`.
pub fn discover_tools(intent: &str, top_k: usize) -> JsonValue {
    let tools = crate::mcp::tools_list();
    let mut idx = Bm25Index::new();
    if let JsonValue::Array(arr) = &tools {
        for t in arr {
            let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let desc = t.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let doc = format!("{} {}", name, desc);
            idx.add_doc(name, doc);
        }
    }
    idx.query(intent, top_k.clamp(1, 20))
}

fn parse_hex32(hex: &str) -> Result<[u8; 32], String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() != 64 {
        return Err("expected 64 hex chars (32 bytes)".into());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).map_err(|_| "invalid hex byte")?;
    }
    Ok(out)
}

pub fn parse_cnf_str(raw: &str) -> Result<Vec<Vec<i32>>, String> {
    let mut clauses = Vec::new();
    for part in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let lits: Vec<i32> = part
            .split_whitespace()
            .map(|t| t.parse::<i32>().map_err(|_| format!("invalid literal '{}'", t)))
            .collect::<Result<_, _>>()?;
        if !lits.is_empty() {
            clauses.push(lits);
        }
    }
    Ok(clauses)
}

pub fn try_dispatch_v100(name: &str, args: &JsonValue) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_discover" => Some(match args.get("intent").and_then(|v| v.as_str()) {
            Some(intent) => {
                let k = match args.get("top_k") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 6 };
                Ok(discover_tools(intent, k))
            }
            None => Err("missing intent".into()),
        }),
        "fb_fbg_build" => Some(match (args.get("file").and_then(|v| v.as_str()), args.get("out_dir").and_then(|v| v.as_str())) {
            (Some(f), Some(o)) => {
                let emit = args.get("emit").and_then(|v| v.as_str()).unwrap_or("exe");
                compile_fbg_to_native(Path::new(f), emit, Path::new(o)).map(|(_, j)| j)
            }
            _ => Err("missing file or out_dir".into()),
        }),
        "fb_sat_solve" => Some(match (args.get("num_vars"), args.get("clauses").and_then(|v| v.as_str())) {
            (Some(JsonValue::Int(nv)), Some(raw)) if *nv > 0 => {
                parse_cnf_str(raw).and_then(|cl| solve_cnf(*nv as usize, &cl))
            }
            _ => Err("missing num_vars or clauses".into()),
        }),
        "fb_x25519_sign" => Some(match args.get("priv_hex").and_then(|v| v.as_str()) {
            Some(ph) => parse_hex32(ph).and_then(|sk| {
                let pk = x25519_basepoint(&sk);
                let shared = match args.get("peer_pub_hex").and_then(|v| v.as_str()) {
                    Some(peer) => JsonValue::Str(bytes_to_hex(&x25519(&sk, &parse_hex32(peer)?))),
                    None => JsonValue::Null,
                };
                let sig = args.get("message").and_then(|v| v.as_str()).map(|m| {
                    let (_p, s) = sign_attestation(&sk, m.as_bytes());
                    JsonValue::Str(bytes_to_hex(&s))
                }).unwrap_or(JsonValue::Null);
                Ok(JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("public_key_hex", JsonValue::Str(bytes_to_hex(&pk))),
                    ("shared_secret_hex", shared),
                    ("signature_hex", sig),
                ]))
            }),
            None => Err("missing priv_hex".into()),
        }),
        "fb_batch" => Some(match args.get("calls") {
            Some(JsonValue::Array(calls)) => {
                let mut results = Vec::new();
                for c in calls {
                    let tool = c.get("tool").and_then(|v| v.as_str()).unwrap_or("");
                    if tool == "fb_batch" {
                        results.push(JsonValue::obj(vec![("tool", JsonValue::Str(tool.into())), ("ok", JsonValue::Bool(false)), ("error", JsonValue::Str("nested fb_batch disallowed".into()))]));
                        continue;
                    }
                    let targs = c.get("arguments").cloned().unwrap_or_else(|| JsonValue::obj(vec![]));
                    let out = crate::mcp::dispatch_tool_stateless(tool, &targs);
                    match out {
                        Ok(val) => results.push(JsonValue::obj(vec![("tool", JsonValue::Str(tool.into())), ("ok", JsonValue::Bool(true)), ("result", val)])),
                        Err(err) => results.push(JsonValue::obj(vec![("tool", JsonValue::Str(tool.into())), ("ok", JsonValue::Bool(false)), ("error", JsonValue::Str(err))])),
                    }
                }
                Ok(JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("count", JsonValue::Int(results.len() as i64)),
                    ("results", JsonValue::Array(results)),
                ]))
            }
            _ => Err("missing calls array".into()),
        }),
        "fb_update" => Some((|| {
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("check");
            let apply = mode == "apply";
            let side = UpdateSide::parse(args.get("side").and_then(|v| v.as_str()).unwrap_or("both"))?;
            let offline = args.get("offline").and_then(|v| v.as_bool()).unwrap_or(false);
            let no_install = args.get("no_install").and_then(|v| v.as_bool()).unwrap_or(true);
            let explicit_dir = args.get("dir").and_then(|v| v.as_str());
            let opts = DualUpdateOptions {
                repo_dir: resolve_repo_dir(explicit_dir.map(Path::new)),
                side,
                apply,
                offline,
                allow_dirty: args.get("allow_dirty").and_then(|v| v.as_bool()).unwrap_or(false),
                no_install,
                force_install: args.get("force_install").and_then(|v| v.as_bool()).unwrap_or(false),
                with_blood_cli: args.get("with_blood_cli").and_then(|v| v.as_bool()).unwrap_or(false),
                since_blood: args.get("since_blood").and_then(|v| v.as_str()).map(|s| s.to_string()),
                mark_blood_synced: args.get("mark_blood_synced").and_then(|v| v.as_str()).map(|s| s.to_string()),
            };
            run_dual_update(&opts).map(|(_, j)| j)
        })()),
        "fb_blood_v30" => Some(match args.get("op").and_then(|v| v.as_str()) {
            Some("sealed") => match args.get("source").and_then(|v| v.as_str()) {
                Some(src) => {
                    let same_pkg = args.get("same_package").and_then(|v| v.as_bool()).unwrap_or(false);
                    Ok(check_sealed_and_impl_visibility(src, same_pkg).1)
                }
                None => Err("missing source".into()),
            },
            Some("log_sim") => {
                let mut sim = LogSim::new(64);
                let msg = args.get("message").and_then(|v| v.as_str()).unwrap_or("started");
                sim.span("mcp", vec![("op".into(), "log_sim".into())]);
                sim.info(msg, vec![("step".into(), "1".into())]);
                Ok(sim.to_json())
            }
            Some("sigv4") => {
                let s = |k: &str, d: &'static str| args.get(k).and_then(|v| v.as_str()).unwrap_or(d);
                let expires = match args.get("expires") { Some(JsonValue::Int(n)) if *n >= 0 => Some(*n as u64), _ => None };
                s3_sigv4_sign(
                    s("method", "GET"), s("host", "examplebucket.s3.amazonaws.com"),
                    s("uri", "/test.txt"), s("query", ""),
                    s("region", "us-east-1"), s("service", "s3"),
                    s("amz_date", "20130524T000000Z"),
                    s("access_key", "AKIAIOSFODNN7EXAMPLE"),
                    s("secret_key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
                    s("payload", "").as_bytes(), expires,
                )
            }
            Some("bibtex") => match args.get("source").and_then(|v| v.as_str()) {
                Some(src) => parse_bibtex(src),
                None => Err("missing source".into()),
            },
            Some("grammar_bounds") => {
                let st = match args.get("states") { Some(JsonValue::Int(n)) if *n >= 0 => *n as u64, _ => 0 };
                let sx = match args.get("suffixes") { Some(JsonValue::Int(n)) if *n >= 0 => *n as u64, _ => 0 };
                Ok(check_grammar_bounds(st, sx).1)
            }
            _ => Err("invalid op (expected sealed|log_sim|sigv4|bibtex|grammar_bounds)".into()),
        }),
        _ => None,
    }
}

/// Convenience helper for CLI parsing JSON args into `discover_tools`.
pub fn parse_json_or_obj(raw: Option<&str>) -> JsonValue {
    raw.and_then(|s| parse_json(s).ok()).unwrap_or_else(|| JsonValue::obj(vec![]))
}
