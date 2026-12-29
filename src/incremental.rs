use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::Path;

use fang::ast::{CheckedProgram, ExprKind, Function};
use fang::ast_visit::{walk_block, walk_expr};
use fang::cache::verify_program_cached;
use fang::cert::sha256_hex;
use fang::interp::eval_call;
use fang::json::JsonValue;
use fang::proptest::run_prop_tests_with_config;
use fang::prover::SolverMode;

use crate::verified_kernel;

const DEFAULT_SEED: u64 = 0x9E37_79B9_7F4A_7C15;
const DEFAULT_PROP_CASES: usize = 200;

#[derive(Debug, Clone)]
pub struct TestRunConfig {
    pub changed_only: bool,
    pub seed: u64,
    pub cases: usize,
    pub cache_dir: std::path::PathBuf,
}

impl TestRunConfig {
    pub fn for_file(file: &Path) -> Self {
        let base = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self {
            changed_only: false,
            seed: DEFAULT_SEED,
            cases: DEFAULT_PROP_CASES,
            cache_dir: base.join(".fang-blood-cache"),
        }
    }
}

fn collect_callees(f: &Function) -> BTreeSet<String> {
    let mut callees = BTreeSet::new();
    let mut visit = |expr: &fang::ast::Expr| {
        if let ExprKind::Call { callee, .. } = &expr.kind {
            callees.insert(callee.clone());
        }
    };
    for req in &f.requires {
        walk_expr(req, &mut visit);
    }
    for ens in &f.ensures {
        walk_expr(ens, &mut visit);
    }
    walk_block(&f.body, &mut visit);
    callees
}

fn hash_str_u64(s: &str) -> u64 {
    let hex = sha256_hex(s.as_bytes());
    u64::from_str_radix(&hex[..16], 16).unwrap_or(0)
}

fn transitive_fn_hashes(checked: &CheckedProgram) -> HashMap<String, u64> {
    let mut direct_hash: HashMap<String, String> = HashMap::new();
    let mut graph: HashMap<String, BTreeSet<String>> = HashMap::new();
    for f in &checked.program.functions {
        direct_hash.insert(f.name.clone(), sha256_hex(format!("{:?}", f).as_bytes()));
        graph.insert(f.name.clone(), collect_callees(f));
    }

    let mut result = HashMap::new();
    for f in &checked.program.functions {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        seen.insert(f.name.clone());
        queue.push_back(f.name.clone());
        while let Some(cur) = queue.pop_front() {
            if let Some(callees) = graph.get(&cur) {
                for callee in callees {
                    if direct_hash.contains_key(callee) && seen.insert(callee.clone()) {
                        queue.push_back(callee.clone());
                    }
                }
            }
        }
        let mut buf = String::new();
        buf.push_str(env!("CARGO_PKG_VERSION"));
        for name in seen {
            if let Some(dh) = direct_hash.get(&name) {
                buf.push('|');
                buf.push_str(&name);
                buf.push(':');
                buf.push_str(dh);
            }
        }
        result.insert(f.name.clone(), hash_str_u64(&buf));
    }
    result
}

fn load_test_cache(path: &Path) -> HashMap<String, (u64, bool)> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string(path) {
        for line in content.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() == 3 {
                if let Ok(h) = u64::from_str_radix(parts[1], 16) {
                    let passed = parts[2] == "1";
                    map.insert(parts[0].to_string(), (h, passed));
                }
            }
        }
    }
    map
}

fn save_test_cache(path: &Path, map: &HashMap<String, (u64, bool)>) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut lines: Vec<String> = map
        .iter()
        .map(|(name, (h, passed))| format!("{}\t{:016x}\t{}", name, h, if *passed { 1 } else { 0 }))
        .collect();
    lines.sort();
    let _ = fs::write(path, lines.join("\n"));
}

pub fn check_file_json(file: &Path, use_cache: bool) -> Result<(bool, JsonValue), String> {
    let (files, checked) = fang::check_file(file)
        .map_err(|(_, diags)| {
            diags
                .iter()
                .map(|d| d.message.clone())
                .collect::<Vec<_>>()
                .join("; ")
        })?;
    let cache_dir = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(".fang-blood-cache");
    let (report, cache_hits) = if use_cache {
        verify_program_cached(&checked, SolverMode::Builtin, &cache_dir.join("verify.cache"))
    } else {
        (fang::verify_program(&checked, SolverMode::Builtin), 0)
    };
    let ok = report.is_ok();
    let base = fang::json::report_to_json(&files, &report);
    let mut fields = match base {
        JsonValue::Object(entries) => entries,
        _ => Vec::new(),
    };
    fields.push(("cache_hits".into(), JsonValue::Int(cache_hits as i64)));
    Ok((ok, JsonValue::Object(fields)))
}

pub fn run_incremental_tests(file: &Path, cfg: &TestRunConfig) -> Result<(bool, JsonValue), String> {
    let (_files, checked) = fang::check_file(file).map_err(|(_, diags)| {
        diags
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    })?;

    let verify_cache_path = cfg.cache_dir.join("verify.cache");
    let test_cache_path = cfg.cache_dir.join("test.cache");
    let (vreport, verify_cache_hits) =
        verify_program_cached(&checked, SolverMode::Builtin, &verify_cache_path);

    let hashes = transitive_fn_hashes(&checked);
    let mut test_cache = load_test_cache(&test_cache_path);

    let mut tests_run = 0usize;
    let mut tests_skipped = 0usize;
    let mut all_ok = vreport.is_ok();
    let mut items: Vec<JsonValue> = Vec::new();
    let mut failed_prop = false;

    for f in checked.program.functions.iter().filter(|f| f.attrs.test) {
        let cur_hash = hashes.get(&f.name).copied().unwrap_or(0);
        let (cached_hash, cached_passed) = test_cache.get(&f.name).copied().unwrap_or((0, false));
        let skip = verified_kernel::test_can_skip(
            cached_hash,
            cur_hash,
            cached_passed,
            !cfg.changed_only,
        );
        if skip {
            tests_skipped += 1;
            items.push(JsonValue::obj(vec![
                ("name", JsonValue::Str(f.name.clone())),
                ("kind", JsonValue::Str("test".into())),
                ("status", JsonValue::Str("skipped".into())),
                ("hash", JsonValue::Str(format!("{:016x}", cur_hash))),
            ]));
            continue;
        }
        tests_run += 1;
        match eval_call(&checked, &f.name, Vec::new()) {
            Ok(_) => {
                test_cache.insert(f.name.clone(), (cur_hash, true));
                items.push(JsonValue::obj(vec![
                    ("name", JsonValue::Str(f.name.clone())),
                    ("kind", JsonValue::Str("test".into())),
                    ("status", JsonValue::Str("passed".into())),
                    ("hash", JsonValue::Str(format!("{:016x}", cur_hash))),
                ]));
            }
            Err(err) => {
                all_ok = false;
                test_cache.insert(f.name.clone(), (cur_hash, false));
                items.push(JsonValue::obj(vec![
                    ("name", JsonValue::Str(f.name.clone())),
                    ("kind", JsonValue::Str("test".into())),
                    ("status", JsonValue::Str("failed".into())),
                    ("error", JsonValue::Str(err)),
                    ("hash", JsonValue::Str(format!("{:016x}", cur_hash))),
                ]));
            }
        }
    }

    let prop_fns: Vec<&Function> = checked
        .program
        .functions
        .iter()
        .filter(|f| f.attrs.prop_test)
        .collect();
    let total_props = prop_fns.len() as u64;
    let cached_props = prop_fns
        .iter()
        .filter(|f| {
            let cur_hash = hashes.get(&f.name).copied().unwrap_or(0);
            let (cached_hash, cached_passed) =
                test_cache.get(&f.name).copied().unwrap_or((0, false));
            verified_kernel::test_can_skip(
                cached_hash,
                cur_hash,
                cached_passed,
                !cfg.changed_only,
            )
        })
        .count() as u64;

    let run_props = verified_kernel::cache_policy::should_run_prop_batch(
        total_props,
        cached_props,
        cfg.changed_only,
    );
    let prop_batch_skipped = !run_props && total_props > 0;

    if prop_batch_skipped {
        for f in prop_fns {
            let cur_hash = hashes.get(&f.name).copied().unwrap_or(0);
            tests_skipped += 1;
            items.push(JsonValue::obj(vec![
                ("name", JsonValue::Str(f.name.clone())),
                ("kind", JsonValue::Str("prop_test".into())),
                ("status", JsonValue::Str("skipped".into())),
                ("hash", JsonValue::Str(format!("{:016x}", cur_hash))),
            ]));
        }
    } else if run_props {
        let prop_results = run_prop_tests_with_config(&checked, cfg.cases, cfg.seed);
        for pr in prop_results {
            let cur_hash = hashes.get(&pr.name).copied().unwrap_or(0);
            let (cached_hash, cached_passed) =
                test_cache.get(&pr.name).copied().unwrap_or((0, false));
            if cfg.changed_only
                && verified_kernel::test_can_skip(cached_hash, cur_hash, cached_passed, false)
            {
                tests_skipped += 1;
                items.push(JsonValue::obj(vec![
                    ("name", JsonValue::Str(pr.name.clone())),
                    ("kind", JsonValue::Str("prop_test".into())),
                    ("status", JsonValue::Str("skipped".into())),
                    ("hash", JsonValue::Str(format!("{:016x}", cur_hash))),
                ]));
                continue;
            }
            tests_run += 1;
            test_cache.insert(pr.name.clone(), (cur_hash, pr.passed));
            if !pr.passed {
                all_ok = false;
                failed_prop = true;
            }
            items.push(pr.to_json());
        }
    }

    save_test_cache(&test_cache_path, &test_cache);

    let replay_cmd = if failed_prop {
        JsonValue::Str(format!(
            "fang-blood test {} --replay {} --cases {}",
            file.display(),
            cfg.seed,
            cfg.cases
        ))
    } else {
        JsonValue::Null
    };

    let summary = JsonValue::obj(vec![
        ("ok", JsonValue::Bool(all_ok)),
        ("verified", JsonValue::Bool(vreport.is_ok())),
        ("proved_vcs", JsonValue::Int(vreport.proved as i64)),
        ("total_vcs", JsonValue::Int(vreport.total_vcs as i64)),
        ("verify_cache_hits", JsonValue::Int(verify_cache_hits as i64)),
        ("tests_run", JsonValue::Int(tests_run as i64)),
        ("tests_skipped", JsonValue::Int(tests_skipped as i64)),
        ("prop_batch_skipped", JsonValue::Bool(prop_batch_skipped)),
        ("seed", JsonValue::Str(format!("{}", cfg.seed))),
        ("replay_cmd", replay_cmd),
        ("results", JsonValue::Array(items)),
    ]);
    Ok((all_ok, summary))
}
