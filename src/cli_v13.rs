use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::Path;

use fang::json::JsonValue;

use crate::blood_v30::{
    check_grammar_bounds, check_sealed_and_impl_visibility, parse_bibtex, s3_sigv4_sign, LogSim,
};
use crate::crypto_merkle::bytes_to_hex;
use crate::curve25519_sig::{x25519, x25519_basepoint};
use crate::fbg_compiler::compile_fbg_to_native;
use crate::fbg_effects::check_fbg_effects;
use crate::live_runtime::{serve_http_requests, PersistentSqlDb};
use crate::mcp_discover::{discover_tools, parse_cnf_str};
use crate::sat_solver::solve_cnf;
use crate::updater::{resolve_repo_dir, run_dual_update, DualUpdateOptions, UpdateSide};

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn parse_hex32(hex: &str) -> Result<[u8; 32], String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() != 64 { return Err("expected 64 hex chars (32 bytes)".into()); }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).map_err(|_| "invalid hex byte")?;
    }
    Ok(out)
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// Dispatches v1.0.0 CLI subcommands (`fbg build|check-effects`, `serve`, `sat`, `x25519`, `discover`, `update`, `blood-v30`).
pub fn try_run_v100(cmd: &str, rest: &[String]) -> Option<Result<bool, String>> {
    match cmd {
        "fbg" if rest.first().map(|s| s.as_str()) == Some("build") => Some(match rest.get(1) {
            Some(fp) => {
                let emit = flag_val(rest, "--emit").unwrap_or_else(|| "exe".into());
                let out_dir = flag_val(rest, "-o").unwrap_or_else(|| "dist/fbg".into());
                compile_fbg_to_native(Path::new(fp), &emit, Path::new(&out_dir)).map(|(ok, j)| {
                    println!("{}", j.to_json());
                    ok
                })
            }
            None => Err("usage: fang-blood fbg build <app.fbg> [--emit rust|exe] -o <dir>".into()),
        }),
        "fbg" if rest.first().map(|s| s.as_str()) == Some("check-effects") => Some(match rest.get(1) {
            Some(fp) => fs::read_to_string(fp)
                .map_err(|e| format!("failed reading '{}': {}", fp, e))
                .and_then(|s| check_fbg_effects(&s))
                .map(|(ok, j)| { println!("{}", j.to_json()); ok }),
            None => Err("usage: fang-blood fbg check-effects <app.fbg>".into()),
        }),
        "serve" => {
            let port: u16 = flag_val(rest, "--port").and_then(|s| s.parse().ok()).unwrap_or(0);
            let max_req: usize = flag_val(rest, "--max-requests").and_then(|s| s.parse().ok()).unwrap_or(1);
            let db_path = flag_val(rest, "--db");
            let addr = format!("127.0.0.1:{}", port);
            Some(TcpListener::bind(&addr).map_err(|e| e.to_string()).and_then(|listener| {
                let bound = listener.local_addr().map_err(|e| e.to_string())?;
                eprintln!("fang-blood serving on http://{}", bound);
                let mut routes = BTreeMap::new();
                let health = format!("{{\"ok\":true,\"version\":\"{}\"}}", env!("CARGO_PKG_VERSION"));
                routes.insert("GET /health".into(), (200u16, health));
                if let Some(dp) = db_path {
                    let db = PersistentSqlDb::open(Path::new(&dp))?;
                    routes.insert("GET /db/info".into(), (200u16, format!("{{\"replayed\":{},\"wal_bytes\":{}}}", db.replayed_frames, db.wal_bytes())));
                }
                serve_http_requests(&listener, &routes, max_req).map(|j| { println!("{}", j.to_json()); true })
            }))
        }
        "sat" => Some(match (rest.first(), rest.get(1)) {
            (Some(nv_s), Some(raw)) => nv_s.parse::<usize>().map_err(|_| "invalid num_vars".into())
                .and_then(|nv| parse_cnf_str(raw).and_then(|cl| solve_cnf(nv, &cl)))
                .map(|j| { println!("{}", j.to_json()); true }),
            _ => Err("usage: fang-blood sat <num_vars> \"1 2;-1 3\"".into()),
        }),
        "x25519" => Some(match rest.first() {
            Some(ph) => parse_hex32(ph).and_then(|sk| {
                let pk = x25519_basepoint(&sk);
                let shared = match rest.get(1) {
                    Some(peer) => JsonValue::Str(bytes_to_hex(&x25519(&sk, &parse_hex32(peer)?))),
                    None => JsonValue::Null,
                };
                println!("{}", JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("public_key_hex", JsonValue::Str(bytes_to_hex(&pk))),
                    ("shared_secret_hex", shared),
                ]).to_json());
                Ok(true)
            }),
            None => Err("usage: fang-blood x25519 <priv_hex> [peer_pub_hex]".into()),
        }),
        "discover" => Some(match rest.first() {
            Some(intent) => {
                let top_k = flag_val(rest, "--top-k").and_then(|s| s.parse().ok()).unwrap_or(6);
                println!("{}", discover_tools(intent, top_k).to_json());
                Ok(true)
            }
            None => Err("usage: fang-blood discover <intent> [--top-k N]".into()),
        }),
        "update" => Some((|| {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("check");
            let apply = sub == "apply" || has_flag(rest, "--apply");
            let side = match flag_val(rest, "--side") {
                Some(ref s) => UpdateSide::parse(s)?,
                None => UpdateSide::Both,
            };
            let explicit_dir = flag_val(rest, "--dir");
            let repo_dir = resolve_repo_dir(explicit_dir.as_deref().map(Path::new));
            let opts = DualUpdateOptions {
                repo_dir,
                side,
                apply,
                offline: has_flag(rest, "--offline"),
                allow_dirty: has_flag(rest, "--allow-dirty"),
                no_install: has_flag(rest, "--no-install"),
                force_install: has_flag(rest, "--force-install"),
                with_blood_cli: has_flag(rest, "--with-blood-cli"),
                since_blood: flag_val(rest, "--since-blood"),
                mark_blood_synced: flag_val(rest, "--mark-blood-synced"),
            };
            let (ok, json) = run_dual_update(&opts)?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "blood-v30" => Some(match rest.first().map(|s| s.as_str()) {
            Some("sealed") => match rest.get(1) {
                Some(fp) => fs::read_to_string(fp)
                    .map_err(|e| format!("failed reading '{}': {}", fp, e))
                    .map(|src| {
                        let (ok, j) = check_sealed_and_impl_visibility(&src, !has_flag(rest, "--external"));
                        println!("{}", j.to_json());
                        ok
                    }),
                None => Err("usage: fang-blood blood-v30 sealed <file> [--external]".into()),
            },
            Some("sigv4") => {
                if rest.len() < 9 {
                    Err("usage: fang-blood blood-v30 sigv4 <method> <host> <uri> <region> <service> <amz_date> <access_key> <secret_key> [--expires N]".into())
                } else {
                    let expires = flag_val(rest, "--expires").and_then(|s| s.parse::<u64>().ok());
                    s3_sigv4_sign(
                        &rest[1], &rest[2], &rest[3], "", &rest[4], &rest[5],
                        &rest[6], &rest[7], &rest[8], b"", expires,
                    ).map(|j| { println!("{}", j.to_json()); true })
                }
            }
            Some("bibtex") => match rest.get(1) {
                Some(raw_or_path) => {
                    let input = if Path::new(raw_or_path).exists() {
                        fs::read_to_string(raw_or_path).map_err(|e| format!("failed reading '{}': {}", raw_or_path, e))
                    } else {
                        Ok(raw_or_path.clone())
                    };
                    input.and_then(|s| parse_bibtex(&s)).map(|j| { println!("{}", j.to_json()); true })
                }
                None => Err("usage: fang-blood blood-v30 bibtex <file-or-raw>".into()),
            },
            Some("grammar-bounds") => match (rest.get(1), rest.get(2)) {
                (Some(s), Some(x)) => match (s.parse::<u64>(), x.parse::<u64>()) {
                    (Ok(states), Ok(suffixes)) => {
                        let (ok, j) = check_grammar_bounds(states, suffixes);
                        println!("{}", j.to_json());
                        Ok(ok)
                    }
                    _ => Err("usage: fang-blood blood-v30 grammar-bounds <states> <suffixes>".into()),
                },
                _ => Err("usage: fang-blood blood-v30 grammar-bounds <states> <suffixes>".into()),
            },
            Some("log-sim") => {
                let mut sim = LogSim::new(64);
                sim.span("sync", vec![("target".into(), "v0.0.30".into())]);
                sim.info("started", vec![("step".into(), "1".into())]);
                println!("{}", sim.to_json().to_json());
                Ok(true)
            }
            _ => Err("usage: fang-blood blood-v30 sealed|sigv4|bibtex|grammar-bounds|log-sim <args...>".into()),
        }),
        _ => None,
    }
}
