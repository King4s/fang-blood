use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::accounting::{DoubleEntryLedger, JournalLeg};
use crate::bin_cfg::{scan_bin_cfg, simulate_patch};
use crate::chaos_net::{run_chaos_net, ChaosNetConfig};
use crate::context_pack::pack_context;
use crate::decision_table::{DecisionRule, DecisionTable};
use crate::expr_solver::eval_formula_dag;
use crate::sbom::generate_cyclonedx_sbom;
use crate::search_bm25::Bm25Index;
use crate::timeseries::analyze_series;

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn parse_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) { return Err("hex must have even length".into()); }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        out.push(u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "invalid hex byte")?);
    }
    Ok(out)
}

/// Dispatches v0.9.0 CLI subcommands (#1–#10).
pub fn try_run_v9(cmd: &str, rest: &[String]) -> Option<Result<bool, String>> {
    match cmd {
        "search" => Some(match rest.first() {
            Some(q) => {
                let dir = flag_val(rest, "--dir").unwrap_or_else(|| ".".into());
                let top_k = flag_val(rest, "--top-k").and_then(|s| s.parse().ok()).unwrap_or(10);
                let mut idx = Bm25Index::new();
                idx.index_directory(Path::new(&dir));
                println!("{}", idx.query(q, top_k).to_json());
                Ok(true)
            }
            None => Err("usage: fang-blood search <query> [--dir <dir>] [--top-k N]".into()),
        }),
        "expr-solve" => Some(match rest.first() {
            Some(raw) => parse_json(raw).and_then(|j| {
                let mut map = BTreeMap::new();
                if let JsonValue::Object(pairs) = j {
                    for (k, v) in pairs {
                        if let Some(s) = v.as_str() { map.insert(k, s.to_string()); }
                    }
                }
                eval_formula_dag(&map).map(|res| { println!("{}", res.to_json()); true })
            }),
            None => Err("usage: fang-blood expr-solve '{\"a\":\"10\",\"b\":\"a*2\"}'".into()),
        }),
        "timeseries" => Some(match rest.first() {
            Some(csv) => {
                let vals: Vec<f64> = csv.split(',').filter_map(|s| s.trim().parse().ok()).collect();
                let w = flag_val(rest, "--window").and_then(|s| s.parse().ok()).unwrap_or(3);
                let z = flag_val(rest, "--z").and_then(|s| s.parse().ok()).unwrap_or(2.0);
                println!("{}", analyze_series(&vals, w, z).to_json());
                Ok(true)
            }
            None => Err("usage: fang-blood timeseries <v1,v2,...> [--window N] [--z F]".into()),
        }),
        "accounting" => {
            let amount: i64 = rest.first().and_then(|s| s.parse().ok()).unwrap_or(1000);
            let mut ledger = DoubleEntryLedger::new();
            let res = ledger.post("tx-1", "demo", vec![
                JournalLeg { account: "cash".into(), debit_cents: amount, credit_cents: 0 },
                JournalLeg { account: "revenue".into(), debit_cents: 0, credit_cents: amount },
            ]);
            Some(res.map(|_| { println!("{}", ledger.trial_balance().to_json()); true }))
        }
        "decision-table" => {
            let dt = DecisionTable {
                hit_policy: "unique".into(),
                default_output: 0,
                rules: vec![
                    DecisionRule { lo: 0, hi: 49, output: 1, label: "low".into() },
                    DecisionRule { lo: 50, hi: 100, output: 2, label: "high".into() },
                ],
            };
            Some(dt.audit_overlaps_and_gaps(0, 100).map(|aud| {
                let fang_fn = dt.compile_to_fang("tier");
                let out = JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("audit", aud), ("fang_code", JsonValue::Str(fang_fn))]);
                println!("{}", out.to_json());
                true
            }))
        }
        "bin-cfg" => Some(match rest.first() {
            Some(p) => {
                if let (Some(off_s), Some(hx)) = (flag_val(rest, "--patch-off"), flag_val(rest, "--patch-hex")) {
                    off_s.parse::<usize>().map_err(|_| "invalid --patch-off".into())
                        .and_then(|off| parse_hex(&hx).map(|b| (off, b)))
                        .and_then(|(off, b)| simulate_patch(Path::new(p), off, &b))
                        .map(|j| { println!("{}", j.to_json()); true })
                } else {
                    scan_bin_cfg(Path::new(p), 32).map(|j| { println!("{}", j.to_json()); true })
                }
            }
            None => Err("usage: fang-blood bin-cfg <binary> [--patch-off N --patch-hex HEX]".into()),
        }),
        "chaos-net" => {
            let cfg = ChaosNetConfig {
                packets: flag_val(rest, "--packets").and_then(|s| s.parse().ok()).unwrap_or(100),
                seed: flag_val(rest, "--seed").and_then(|s| s.parse().ok()).unwrap_or(42),
                loss_pct: flag_val(rest, "--loss").and_then(|s| s.parse().ok()).unwrap_or(10),
                reorder_pct: flag_val(rest, "--reorder").and_then(|s| s.parse().ok()).unwrap_or(15),
                dup_pct: flag_val(rest, "--dup").and_then(|s| s.parse().ok()).unwrap_or(5),
                base_ms: flag_val(rest, "--base-ms").and_then(|s| s.parse().ok()).unwrap_or(20),
                jitter_ms: flag_val(rest, "--jitter-ms").and_then(|s| s.parse().ok()).unwrap_or(15),
            };
            println!("{}", run_chaos_net(&cfg).to_json());
            Some(Ok(true))
        }
        "context-pack" => Some(match rest.first() {
            Some(q) => {
                let dir = flag_val(rest, "--dir").unwrap_or_else(|| ".".into());
                let budget = flag_val(rest, "--tokens").and_then(|s| s.parse().ok()).unwrap_or(1500);
                let tf = flag_val(rest, "--fn");
                pack_context(Path::new(&dir), q, tf.as_deref(), budget).map(|j| { println!("{}", j.to_json()); true })
            }
            None => Err("usage: fang-blood context-pack <query> [--dir <dir>] [--fn name] [--tokens N]".into()),
        }),
        "sbom" => {
            let out = flag_val(rest, "-o");
            Some(generate_cyclonedx_sbom(out.as_deref().map(Path::new)).map(|j| {
                if let Some(p) = &out {
                    let _ = fs::metadata(p);
                }
                println!("{}", j.to_json());
                true
            }))
        }
        _ => None,
    }
}
