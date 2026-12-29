use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fang::ast::{CheckedProgram, ExprKind, Function};
use fang::ast_visit::{walk_block, walk_expr};
use fang::interp::eval_call;
use fang::json::{parse_json, JsonValue};
use fang::proptest::run_prop_tests_with_config;

use crate::incremental::{run_incremental_tests, TestRunConfig};
use crate::workspace::global_cache_dir;

/// Encodes a deterministic `fb1_` replay token compatible with `decode_replay_token`.
pub fn encode_replay_token(seed: u64, cases: usize) -> String {
    format!("fb1_{:016x}_{}", seed, cases)
}

/// Decodes either a `fb1_<hex-seed>_<cases>` replay token or a plain decimal `u64` seed.
pub fn decode_replay_token(raw: &str) -> Option<(u64, usize)> {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix("fb1_") {
        let (hex_seed, cases_s) = rest.split_once('_')?;
        let seed = u64::from_str_radix(hex_seed, 16).ok()?;
        let cases = cases_s.parse::<usize>().ok()?.max(1);
        return Some((seed, cases));
    }
    t.parse::<u64>().ok().map(|s| (s, 200))
}

pub fn parse_duration_ms(raw: &str) -> Option<u64> {
    let t = raw.trim().to_ascii_lowercase();
    if let Some(ms) = t.strip_suffix("ms") {
        ms.trim().parse::<u64>().ok()
    } else if let Some(s) = t.strip_suffix('s') {
        s.trim().parse::<u64>().ok().map(|v| v.saturating_mul(1000))
    } else {
        t.parse::<u64>().ok()
    }
}

pub fn parse_seed_range(raw: &str) -> Option<(u64, u64)> {
    let (a, b) = raw.split_once(':')?;
    let start = a.trim().parse::<u64>().ok()?;
    let end = b.trim().parse::<u64>().ok()?;
    if start <= end {
        Some((start, end.min(start.saturating_add(255))))
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct ExtendedTestConfig {
    pub base: TestRunConfig,
    pub filter_k: Option<String>,
    pub list_target: Option<String>,
    pub only_failed: bool,
    pub show_last: bool,
    pub slowest: Option<usize>,
    pub seed_range: Option<(u64, u64)>,
    pub fuzz_ms: Option<u64>,
    pub trace_fn: Option<String>,
}

fn last_run_path() -> PathBuf {
    global_cache_dir().join("last_run.json")
}

fn save_last_run(payload: &JsonValue) {
    let p = last_run_path();
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(p, payload.to_json());
}

fn load_last_run() -> Option<JsonValue> {
    fs::read_to_string(last_run_path())
        .ok()
        .and_then(|s| parse_json(&s).ok())
}

fn collect_callees(f: &Function) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut visit = |e: &fang::ast::Expr| {
        if let ExprKind::Call { callee, .. } = &e.kind {
            out.insert(callee.clone());
        }
    };
    walk_block(&f.body, &mut visit);
    for req in &f.requires {
        walk_expr(req, &mut visit);
    }
    for ens in &f.ensures {
        walk_expr(ens, &mut visit);
    }
    out
}

fn test_reaches(checked: &CheckedProgram, graph: &HashMap<String, BTreeSet<String>>, root: &str, target: &str) -> bool {
    let _ = checked;
    let mut seen = BTreeSet::new();
    let mut q = VecDeque::new();
    seen.insert(root.to_string());
    q.push_back(root.to_string());
    while let Some(cur) = q.pop_front() {
        if cur == target {
            return true;
        }
        if let Some(nexts) = graph.get(&cur) {
            for n in nexts {
                if seen.insert(n.clone()) {
                    q.push_back(n.clone());
                }
            }
        }
    }
    false
}

/// Runs Blood-style extended test commands: `--list [fn]`, `-k`, `--failed`, `--last`,
/// `--slowest N`, `--seeds A:B`, `--fuzz DUR`, `fb1_` replay tokens, and `--trace FN`.
pub fn run_extended_tests(file: &Path, cfg: &ExtendedTestConfig) -> Result<(bool, JsonValue), String> {
    if cfg.show_last {
        let last = load_last_run().ok_or("no previous test run recorded")?;
        let ok = last.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        return Ok((ok, last));
    }

    let (_files, checked) = fang::check_file(file).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let mut graph: HashMap<String, BTreeSet<String>> = HashMap::new();
    for f in &checked.program.functions {
        graph.insert(f.name.clone(), collect_callees(f));
    }

    if let Some(target) = &cfg.list_target {
        let mut matched = Vec::new();
        for f in checked.program.functions.iter().filter(|f| f.attrs.test || f.attrs.prop_test) {
            if let Some(k) = &cfg.filter_k {
                if !f.name.contains(k.as_str()) {
                    continue;
                }
            }
            if !target.is_empty() && !test_reaches(&checked, &graph, &f.name, target) {
                continue;
            }
            matched.push(JsonValue::obj(vec![
                ("name", JsonValue::Str(f.name.clone())),
                ("kind", JsonValue::Str(if f.attrs.prop_test { "prop_test" } else { "test" }.into())),
                ("line", JsonValue::Int(f.span.line as i64)),
            ]));
        }
        return Ok((
            true,
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("mode", JsonValue::Str("list".into())),
                ("target", JsonValue::Str(target.clone())),
                ("count", JsonValue::Int(matched.len() as i64)),
                ("tests", JsonValue::Array(matched)),
            ]),
        ));
    }

    if let Some(trace_fn) = &cfg.trace_fn {
        let callees: Vec<JsonValue> = graph
            .get(trace_fn)
            .map(|s| s.iter().cloned().map(JsonValue::Str).collect())
            .unwrap_or_default();
        let started = Instant::now();
        let outcome = eval_call(&checked, trace_fn, Vec::new());
        let elapsed_us = started.elapsed().as_micros() as i64;
        return match outcome {
            Ok(val) => Ok((
                true,
                JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("mode", JsonValue::Str("trace".into())),
                    ("function", JsonValue::Str(trace_fn.clone())),
                    ("elapsed_us", JsonValue::Int(elapsed_us)),
                    ("callees", JsonValue::Array(callees)),
                    ("return_value", JsonValue::Str(format!("{:?}", val))),
                ]),
            )),
            Err(err) => Ok((
                false,
                JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(false)),
                    ("mode", JsonValue::Str("trace".into())),
                    ("function", JsonValue::Str(trace_fn.clone())),
                    ("elapsed_us", JsonValue::Int(elapsed_us)),
                    ("callees", JsonValue::Array(callees)),
                    ("error", JsonValue::Str(err)),
                ]),
            )),
        };
    }

    if let Some((start_seed, end_seed)) = cfg.seed_range {
        let mut tested = 0i64;
        for seed in start_seed..=end_seed {
            tested += 1;
            for pr in run_prop_tests_with_config(&checked, cfg.base.cases, seed) {
                if let Some(k) = &cfg.filter_k {
                    if !pr.name.contains(k.as_str()) {
                        continue;
                    }
                }
                if !pr.passed {
                    let token = encode_replay_token(seed, cfg.base.cases);
                    let rep = JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(false)),
                        ("mode", JsonValue::Str("seeds".into())),
                        ("seeds_tested", JsonValue::Int(tested)),
                        ("failing_seed", JsonValue::Str(seed.to_string())),
                        ("replay_token", JsonValue::Str(token.clone())),
                        ("replay_cmd", JsonValue::Str(format!("fang-blood test {} --replay {}", file.display(), token))),
                        ("failure", pr.to_json()),
                    ]);
                    save_last_run(&rep);
                    return Ok((false, rep));
                }
            }
        }
        let rep = JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("mode", JsonValue::Str("seeds".into())),
            ("seeds_tested", JsonValue::Int(tested)),
        ]);
        save_last_run(&rep);
        return Ok((true, rep));
    }

    if let Some(budget_ms) = cfg.fuzz_ms {
        let deadline = Instant::now() + Duration::from_millis(budget_ms.max(20));
        let mut seed = cfg.base.seed;
        let mut seeds_run = 0i64;
        while Instant::now() < deadline && seeds_run < 5000 {
            seeds_run += 1;
            for pr in run_prop_tests_with_config(&checked, cfg.base.cases.min(64), seed) {
                if !pr.passed {
                    let token = encode_replay_token(seed, cfg.base.cases.min(64));
                    let rep = JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(false)),
                        ("mode", JsonValue::Str("fuzz".into())),
                        ("seeds_run", JsonValue::Int(seeds_run)),
                        ("replay_token", JsonValue::Str(token)),
                        ("failure", pr.to_json()),
                    ]);
                    save_last_run(&rep);
                    return Ok((false, rep));
                }
            }
            seed = seed.wrapping_add(1);
        }
        let rep = JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("mode", JsonValue::Str("fuzz".into())),
            ("seeds_run", JsonValue::Int(seeds_run)),
            ("budget_ms", JsonValue::Int(budget_ms as i64)),
        ]);
        save_last_run(&rep);
        return Ok((true, rep));
    }

    // Filtered / timed / --failed mode
    if cfg.filter_k.is_some() || cfg.only_failed || cfg.slowest.is_some() {
        let failed_set: Option<BTreeSet<String>> = if cfg.only_failed {
            let mut s = BTreeSet::new();
            if let Some(prev) = load_last_run() {
                if let Some(JsonValue::Array(arr)) = prev.get("failed_names") {
                    for x in arr {
                        if let Some(name) = x.as_str() {
                            s.insert(name.to_string());
                        }
                    }
                }
            }
            Some(s)
        } else {
            None
        };

        let mut timings: Vec<(String, i64, bool, JsonValue)> = Vec::new();
        let mut all_ok = true;
        let mut failed_names = Vec::new();

        for f in checked.program.functions.iter().filter(|f| f.attrs.test) {
            if let Some(k) = &cfg.filter_k {
                if !f.name.contains(k.as_str()) {
                    continue;
                }
            }
            if let Some(fs) = &failed_set {
                if !fs.contains(&f.name) {
                    continue;
                }
            }
            let st = Instant::now();
            let res = eval_call(&checked, &f.name, Vec::new());
            let dur_us = st.elapsed().as_micros() as i64;
            match res {
                Ok(_) => timings.push((
                    f.name.clone(),
                    dur_us,
                    true,
                    JsonValue::obj(vec![
                        ("name", JsonValue::Str(f.name.clone())),
                        ("kind", JsonValue::Str("test".into())),
                        ("status", JsonValue::Str("passed".into())),
                        ("duration_us", JsonValue::Int(dur_us)),
                    ]),
                )),
                Err(err) => {
                    all_ok = false;
                    failed_names.push(JsonValue::Str(f.name.clone()));
                    timings.push((
                        f.name.clone(),
                        dur_us,
                        false,
                        JsonValue::obj(vec![
                            ("name", JsonValue::Str(f.name.clone())),
                            ("kind", JsonValue::Str("test".into())),
                            ("status", JsonValue::Str("failed".into())),
                            ("duration_us", JsonValue::Int(dur_us)),
                            ("error", JsonValue::Str(err)),
                        ]),
                    ));
                }
            }
        }

        let mut slowest_json = Vec::new();
        if let Some(n) = cfg.slowest {
            let mut sorted = timings.clone();
            sorted.sort_by_key(|a| std::cmp::Reverse(a.1));
            for (name, dur_us, passed, _) in sorted.into_iter().take(n) {
                slowest_json.push(JsonValue::obj(vec![
                    ("name", JsonValue::Str(name)),
                    ("duration_us", JsonValue::Int(dur_us)),
                    ("passed", JsonValue::Bool(passed)),
                ]));
            }
        }

        let results: Vec<JsonValue> = timings.into_iter().map(|(_, _, _, j)| j).collect();
        let rep = JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("tests_run", JsonValue::Int(results.len() as i64)),
            ("failed_names", JsonValue::Array(failed_names)),
            ("replay_token", JsonValue::Str(encode_replay_token(cfg.base.seed, cfg.base.cases))),
            ("slowest", JsonValue::Array(slowest_json)),
            ("results", JsonValue::Array(results)),
        ]);
        save_last_run(&rep);
        return Ok((all_ok, rep));
    }

    let (ok, mut rep) = run_incremental_tests(file, &cfg.base)?;
    if let JsonValue::Object(entries) = &mut rep {
        let mut failed_names = Vec::new();
        if let Some((_, JsonValue::Array(arr))) = entries.iter().find(|(k, _)| k == "results") {
            for item in arr {
                let st = item.get("status").and_then(|v| v.as_str());
                let passed = item.get("passed").and_then(|v| v.as_bool());
                if st == Some("failed") || passed == Some(false) {
                    if let Some(n) = item.get("name").and_then(|v| v.as_str()) {
                        failed_names.push(JsonValue::Str(n.to_string()));
                    }
                }
            }
        }
        entries.push(("failed_names".into(), JsonValue::Array(failed_names)));
        entries.push((
            "replay_token".into(),
            JsonValue::Str(encode_replay_token(cfg.base.seed, cfg.base.cases)),
        ));
    }
    save_last_run(&rep);
    Ok((ok, rep))
}
