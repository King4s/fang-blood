use std::fs;
use std::path::Path;

use crate::actor_sim::run_actor_scenario_file;
use crate::cert_bundle::{generate_cert_bundle, verify_cert_bundle};
use crate::dep_graph::{analyze_workspace_dag, run_contract_diff};
use crate::ledger::{stage_from_str, Ledger, LedgerEntry};
use crate::mutation_gate::{run_mutation_gate, verify_snapshot};
use crate::re_bridge::ReConfig;
use crate::re_crate::generate_verified_crate;
use crate::re_session::PersistentRePool;
use crate::repair_loop::repair_file;
use crate::report_ui::generate_report;
use crate::spec_synth::{synthesize_spec_from_zword, synthesize_spec_offline};

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// Dispatches v0.3.0 CLI subcommands. Returns `None` if `cmd` is not a v3 command.
pub fn try_run_v3(cmd: &str, rest: &[String], re_cfg: &ReConfig) -> Option<Result<bool, String>> {
    match cmd {
        "repair" => Some((|| {
            let file = rest.first().ok_or("usage: fang-blood repair <file.fg> [--apply]")?;
            let (ok, json) = repair_file(Path::new(file), has_flag(rest, "--apply"))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "contract-diff" => Some((|| {
            let old = rest.first().ok_or("usage: fang-blood contract-diff <old.fg> <new.fg> [--fail-on-regression]")?;
            let new = rest.get(1).ok_or("missing <new.fg>")?;
            let (ok, json) = run_contract_diff(Path::new(old), Path::new(new), has_flag(rest, "--fail-on-regression"))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "dag" => Some((|| {
            let dir = rest.first().map(|s| s.as_str()).unwrap_or(".");
            let (ok, json) = analyze_workspace_dag(Path::new(dir))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "actor-sim" => Some((|| {
            let scen = rest.first().ok_or("usage: fang-blood actor-sim <scenario.json> [--fg <file.fg>]")?;
            let fg = flag_val(rest, "--fg");
            let (ok, json) = run_actor_scenario_file(Path::new(scen), fg.as_deref().map(Path::new))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "synthesize-spec" => Some((|| {
            let apply = has_flag(rest, "--apply");
            if let Some(samples_csv) = flag_val(rest, "--samples") {
                let fg = rest.first().ok_or("usage: fang-blood synthesize-spec <file.fg> <fn> --samples <csv> [--apply]")?;
                let fn_name = rest.get(1).ok_or("missing <fn>")?;
                let samples: Vec<i64> = samples_csv
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().parse::<i64>().map_err(|_| format!("invalid sample '{}'", s)))
                    .collect::<Result<_, _>>()?;
                let (ok, json) = synthesize_spec_offline(Path::new(fg), fn_name, &samples, apply)?;
                println!("{}", json.to_json());
                return Ok(ok);
            }
            if rest.len() < 4 {
                return Err("usage: fang-blood synthesize-spec <binary> <addr> <file.fg> <fn> [--apply]".into());
            }
            let (ok, json) = synthesize_spec_from_zword(re_cfg, Path::new(&rest[0]), &rest[1], Path::new(&rest[2]), &rest[3], apply)?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "ledger" => Some((|| {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("status");
            let path = rest.get(1).ok_or("usage: fang-blood ledger init|upsert|status <ledger.json>")?;
            let lp = Path::new(path);
            match sub {
                "init" => {
                    let bid = flag_val(rest, "--binary-id").unwrap_or_else(|| "unknown".into());
                    let l = Ledger::new(&bid);
                    l.save(lp)?;
                    println!("{}", l.to_json().to_json());
                    Ok(true)
                }
                "upsert" => {
                    let mut l = Ledger::load(lp)?;
                    let addr_s = flag_val(rest, "--addr").ok_or("missing --addr 0x...")?;
                    let address = u64::from_str_radix(addr_s.trim_start_matches("0x").trim_start_matches("0X"), 16)
                        .map_err(|_| "invalid hex --addr")?;
                    let size = flag_val(rest, "--size").and_then(|s| s.parse::<u64>().ok()).unwrap_or(1).max(1);
                    let name = flag_val(rest, "--name").unwrap_or_else(|| format!("fn_{:x}", address));
                    let stage_s = flag_val(rest, "--stage").unwrap_or_else(|| "discovered".into());
                    let stage = stage_from_str(&stage_s).ok_or("invalid --stage")?;
                    l.upsert(LedgerEntry {
                        address,
                        size,
                        name,
                        stage,
                        fg_path: flag_val(rest, "--fg").unwrap_or_default(),
                        cert_sha256: flag_val(rest, "--cert-sha256").unwrap_or_default(),
                    })?;
                    l.save(lp)?;
                    println!("{}", l.to_json().to_json());
                    Ok(true)
                }
                _ => {
                    let l = Ledger::load(lp)?;
                    println!("{}", l.to_json().to_json());
                    Ok(true)
                }
            }
        })()),
        "re-crate" => Some((|| {
            let bin = rest.first().ok_or("usage: fang-blood re-crate <binary> <addr1,addr2> -o <out_dir>")?;
            let targets_csv = rest.get(1).ok_or("missing target addresses csv")?;
            let out_dir = flag_val(rest, "-o").ok_or("missing -o <out_dir>")?;
            let targets: Vec<String> = targets_csv
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let mut pool = PersistentRePool::new();
            let (ok, json) = generate_verified_crate(&mut pool, re_cfg, Path::new(bin), &targets, Path::new(&out_dir))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "mutate" => Some((|| {
            let file = rest.first().ok_or("usage: fang-blood mutate <file.fg>")?;
            let (ok, json) = run_mutation_gate(Path::new(file))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "snapshot" => Some((|| {
            let snap = rest.first().ok_or("usage: fang-blood snapshot <snap.txt> --input <actual_file> [--update]")?;
            let input_p = flag_val(rest, "--input").ok_or("missing --input <file>")?;
            let actual = fs::read_to_string(&input_p).map_err(|e| format!("failed reading '{}': {}", input_p, e))?;
            let (ok, json) = verify_snapshot(Path::new(snap), &actual, has_flag(rest, "--update"))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "cert-bundle" => Some((|| {
            if has_flag(rest, "--verify") {
                let bp = rest.iter().find(|a| !a.starts_with('-')).ok_or("usage: fang-blood cert-bundle --verify <bundle.json>")?;
                let (ok, json) = verify_cert_bundle(Path::new(bp))?;
                println!("{}", json.to_json());
                return Ok(ok);
            }
            let dir = rest.first().map(|s| s.as_str()).unwrap_or(".");
            let out = flag_val(rest, "-o").ok_or("usage: fang-blood cert-bundle <dir> -o <bundle.json>")?;
            let (ok, json) = generate_cert_bundle(Path::new(dir), Path::new(&out))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "report" => Some((|| {
            let dir = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let out = flag_val(rest, "-o");
            let (ok, json) = generate_report(Path::new(dir), out.as_deref().map(Path::new))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        _ => None,
    }
}
