use std::collections::BTreeMap;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::accounting::{DoubleEntryLedger, JournalLeg};
use crate::bin_cfg::scan_bin_cfg;
use crate::chaos_net::{run_chaos_net, ChaosNetConfig};
use crate::context_pack::pack_context;
use crate::decision_table::{DecisionRule, DecisionTable};
use crate::expr_solver::{eval_formula_dag, solve_int_constraints};
use crate::fbg_lang::run_fbg_file;
use crate::sbom::generate_cyclonedx_sbom;
use crate::search_bm25::Bm25Index;
use crate::timeseries::analyze_series;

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

pub fn tools_list_v9() -> Vec<JsonValue> {
    vec![
        tool_def("fb_search", "In-memory inverted-index BM25 full-text search over workspace (search_kernel).", vec![("query", str_prop("Search query")), ("dir", str_prop("Root directory")), ("top_k", int_prop("Max hits"))], &["query"]),
        tool_def("fb_expr_solve", "Evaluate a cycle-checked formula DAG or bounded integer constraint problem (solver_kernel).", vec![("formulas_json", str_prop("JSON object of cell->expr")), ("max_sum", int_prop("Optional max sum for constraint mode"))], &["formulas_json"]),
        tool_def("fb_timeseries", "Compute SMA, P50/P95/P99, z-score anomalies & dark SVG sparkline (timeseries_kernel).", vec![("values_csv", str_prop("Comma-separated floats")), ("window", int_prop("SMA window"))], &["values_csv"]),
        tool_def("fb_accounting", "Post a balanced double-entry journal entry and return Trial Balance (accounting_kernel).", vec![("amount_cents", int_prop("Balanced debit/credit amount")), ("key", str_prop("Idempotency key"))], &["amount_cents"]),
        tool_def("fb_decision_table", "Audit overlaps/gaps and emit Fang code from a decision table (decision_kernel).", vec![("fn_name", str_prop("Generated Fang function name"))], &[]),
        tool_def("fb_bin_cfg", "Offline x86-64 function prolog and string-xref scanner.", vec![("file", str_prop("Path to binary"))], &["file"]),
        tool_def("fb_chaos_net", "Deterministic packet chaos simulator (loss/jitter/reorder/dup + replay token).", vec![("packets", int_prop("Packet count")), ("loss_pct", int_prop("Loss %")), ("seed", int_prop("RNG seed"))], &[]),
        tool_def("fb_context_pack", "Pack BM25 + impact-ranked workspace excerpts into a strict token budget.", vec![("query", str_prop("Topic query")), ("dir", str_prop("Workspace root")), ("token_budget", int_prop("Token cap"))], &["query"]),
        tool_def("fb_sbom", "Generate CycloneDX v1.5 JSON SBOM covering all 37 certified Fang kernels.", vec![("out_path", str_prop("Optional output path"))], &[]),
        tool_def("fb_fbg_v4", "Run a .fbg v4 file with imports, fuzz_prop, and expect_err assertions.", vec![("file", str_prop("Path to .fbg file"))], &["file"]),
    ]
}

pub fn try_dispatch_v9(name: &str, args: &JsonValue) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_search" => Some(match args.get("query").and_then(|v| v.as_str()) {
            Some(q) => {
                let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
                let top_k = match args.get("top_k") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 10 };
                let mut idx = Bm25Index::new();
                idx.index_directory(Path::new(dir));
                Ok(idx.query(q, top_k))
            }
            None => Err("missing query".into()),
        }),
        "fb_expr_solve" => Some(match args.get("formulas_json").and_then(|v| v.as_str()) {
            Some(raw) => parse_json(raw).and_then(|j| {
                if let Some(JsonValue::Int(ms)) = args.get("max_sum") {
                    let doms = vec![("x".into(), 0, 50), ("y".into(), 0, 50)];
                    return Ok(solve_int_constraints(&doms, Some(*ms), None));
                }
                let mut map = BTreeMap::new();
                if let JsonValue::Object(pairs) = j {
                    for (k, v) in pairs {
                        if let Some(s) = v.as_str() { map.insert(k, s.to_string()); }
                    }
                }
                eval_formula_dag(&map)
            }),
            None => Err("missing formulas_json".into()),
        }),
        "fb_timeseries" => Some(match args.get("values_csv").and_then(|v| v.as_str()) {
            Some(csv) => {
                let vals: Vec<f64> = csv.split(',').filter_map(|s| s.trim().parse().ok()).collect();
                let w = match args.get("window") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 3 };
                Ok(analyze_series(&vals, w, 2.0))
            }
            None => Err("missing values_csv".into()),
        }),
        "fb_accounting" => {
            let amt = match args.get("amount_cents") { Some(JsonValue::Int(n)) => *n, _ => 0 };
            let key = args.get("key").and_then(|v| v.as_str()).unwrap_or("tx-1");
            let mut ledger = DoubleEntryLedger::new();
            Some(ledger.post(key, "mcp", vec![
                JournalLeg { account: "cash".into(), debit_cents: amt, credit_cents: 0 },
                JournalLeg { account: "equity".into(), debit_cents: 0, credit_cents: amt },
            ]).map(|_| ledger.trial_balance()))
        }
        "fb_decision_table" => {
            let fn_name = args.get("fn_name").and_then(|v| v.as_str()).unwrap_or("tier");
            let dt = DecisionTable {
                hit_policy: "unique".into(),
                default_output: 0,
                rules: vec![
                    DecisionRule { lo: 0, hi: 49, output: 1, label: "low".into() },
                    DecisionRule { lo: 50, hi: 100, output: 2, label: "high".into() },
                ],
            };
            Some(dt.audit_overlaps_and_gaps(0, 100).map(|aud| JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("audit", aud),
                ("fang_code", JsonValue::Str(dt.compile_to_fang(fn_name))),
            ])))
        }
        "fb_bin_cfg" => Some(match args.get("file").and_then(|v| v.as_str()) {
            Some(f) => scan_bin_cfg(Path::new(f), 32),
            None => Err("missing file".into()),
        }),
        "fb_chaos_net" => {
            let cfg = ChaosNetConfig {
                packets: match args.get("packets") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 100 },
                seed: match args.get("seed") { Some(JsonValue::Int(n)) => *n as u64, _ => 42 },
                loss_pct: match args.get("loss_pct") { Some(JsonValue::Int(n)) if *n >= 0 => *n as u64, _ => 10 },
                reorder_pct: 10,
                dup_pct: 5,
                base_ms: 20,
                jitter_ms: 15,
            };
            Some(Ok(run_chaos_net(&cfg)))
        }
        "fb_context_pack" => Some(match args.get("query").and_then(|v| v.as_str()) {
            Some(q) => {
                let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
                let budget = match args.get("token_budget") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 1500 };
                pack_context(Path::new(dir), q, None, budget)
            }
            None => Err("missing query".into()),
        }),
        "fb_sbom" => {
            let out = args.get("out_path").and_then(|v| v.as_str()).map(Path::new);
            Some(generate_cyclonedx_sbom(out))
        }
        "fb_fbg_v4" => Some(match args.get("file").and_then(|v| v.as_str()) {
            Some(f) => run_fbg_file(Path::new(f)).map(|(_, j)| j),
            None => Err("missing file".into()),
        }),
        _ => None,
    }
}
