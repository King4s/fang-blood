use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

use fang::audit::diff_contracts;
use fang::cert::sha256_hex;
use fang::json::JsonValue;
use fang::prover::SolverMode;

use crate::verified_kernel::semver_graph;
use crate::workspace::discover_workspace_files;

fn scan_imports(source: &str) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    for line in source.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("use ") {
            if let Some(mod_name) = rest.split("::").next() {
                let clean = mod_name.trim().trim_end_matches(';').trim();
                if !clean.is_empty() && clean != "std" {
                    deps.insert(clean.to_string());
                }
            }
        } else if let Some(rest) = t.strip_prefix("mod ") {
            let clean = rest.trim().trim_end_matches(';').trim();
            if !clean.is_empty() && !clean.contains('{') {
                deps.insert(clean.to_string());
            }
        }
    }
    deps
}

/// Builds a topological dependency ordering of workspace `.fg` files guarded by
/// the formally verified `semver_graph` kernel (detects cycles and computes hashes).
pub fn analyze_workspace_dag(root: &Path) -> Result<(bool, JsonValue), String> {
    let files = discover_workspace_files(root);
    if files.len() as u64 > semver_graph::MAX_DAG_NODES {
        return Err("workspace exceeds MAX_DAG_NODES".into());
    }

    let mut name_to_path: BTreeMap<String, String> = BTreeMap::new();
    let mut self_hash: BTreeMap<String, String> = BTreeMap::new();
    let mut deps_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for f in &files {
        let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
        let src = fs::read_to_string(f).unwrap_or_default();
        name_to_path.insert(stem.clone(), f.display().to_string().replace('\\', "/"));
        self_hash.insert(stem.clone(), sha256_hex(src.as_bytes())[..16].to_string());
        deps_map.insert(stem, scan_imports(&src));
    }

    let total_nodes = name_to_path.len() as u64;
    let mut indegree: BTreeMap<String, usize> = name_to_path.keys().map(|k| (k.clone(), 0)).collect();
    let mut rev_adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (node, deps) in &deps_map {
        for d in deps {
            if name_to_path.contains_key(d) && d != node {
                *indegree.entry(node.clone()).or_default() += 1;
                rev_adj.entry(d.clone()).or_default().push(node.clone());
            }
        }
    }

    let mut q: VecDeque<String> = indegree
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order: Vec<String> = Vec::new();
    let mut processed: u64 = 0;

    while let Some(node) = q.pop_front() {
        if !semver_graph::dag_can_step(processed, total_nodes) {
            break;
        }
        processed = semver_graph::dag_record_processed(processed, total_nodes);
        order.push(node.clone());
        if let Some(dependents) = rev_adj.get(&node) {
            for dep in dependents {
                if let Some(deg) = indegree.get_mut(dep) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        q.push_back(dep.clone());
                    }
                }
            }
        }
    }

    let has_cycle = semver_graph::dag_has_cycle(processed, total_nodes);
    let _self_valid = semver_graph::cache_entry_valid(1, 1, 1, 1);

    let nodes_json: Vec<JsonValue> = order
        .iter()
        .map(|n| {
            JsonValue::obj(vec![
                ("module", JsonValue::Str(n.clone())),
                ("path", JsonValue::Str(name_to_path.get(n).cloned().unwrap_or_default())),
                ("sha16", JsonValue::Str(self_hash.get(n).cloned().unwrap_or_default())),
            ])
        })
        .collect();

    Ok((
        !has_cycle,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(!has_cycle)),
            ("total_nodes", JsonValue::Int(total_nodes as i64)),
            ("processed_nodes", JsonValue::Int(processed as i64)),
            ("has_cycle", JsonValue::Bool(has_cycle)),
            ("order", JsonValue::Array(nodes_json)),
        ]),
    ))
}

/// Semantically compares public Fang contracts between `old_path` and `new_path`
/// using the SMT prover (`fang::audit::diff_contracts`).
pub fn run_contract_diff(
    old_path: &Path,
    new_path: &Path,
    fail_on_regression: bool,
) -> Result<(bool, JsonValue), String> {
    let (_, old_checked) = fang::check_file(old_path).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let (_, new_checked) = fang::check_file(new_path).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let rep = diff_contracts(&old_checked, &new_checked, SolverMode::Builtin);
    let has_reg = !rep.regressions.is_empty();
    let ok = !fail_on_regression || !has_reg;
    Ok((ok, rep.to_json()))
}
