use std::fs;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::dep_graph::analyze_workspace_dag;
use crate::ratchet_sarif::ratchet_diff;
use crate::re_bridge::verify_embedded_kernels;

const MAX_LINES: usize = 750;

fn scan_source_limits_and_secrets(root: &Path, max_seen: &mut usize, over_files: &mut Vec<String>, secret_hits: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(root) else { return };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".fang-cache" | ".fang-blood-cache") {
                continue;
            }
            scan_source_limits_and_secrets(&p, max_seen, over_files, secret_hits);
        } else {
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(ext, "rs" | "fg") {
                if let Ok(raw) = fs::read_to_string(&p) {
                    let count = raw.lines().count();
                    if count > *max_seen {
                        *max_seen = count;
                    }
                    if count > MAX_LINES {
                        over_files.push(p.display().to_string().replace('\\', "/"));
                    }
                }
            }
            if matches!(ext, "rs" | "fg" | "md" | "toml" | "yml" | "json" | "fbg" | "lua") {
                if let Ok(raw) = fs::read_to_string(&p) {
                    // Build needles dynamically so release_check.rs never triggers itself!
                    let needles = [
                        concat!("AIza", "Sy"),
                        concat!("gh", "p_"),
                        concat!("github_", "pat_"),
                    ];
                    for n in needles {
                        if raw.contains(n) {
                            secret_hits.push(p.display().to_string().replace('\\', "/"));
                        }
                    }
                }
            }
        }
    }
}

/// All-in-one quality gate checking all embedded Fang kernels, DAG acyclicity,
/// ratchet quality (0 lint errors, 0 unproved VCs), max 750 lines/file, and secret scan.
pub fn run_release_check(root: &Path) -> Result<(bool, JsonValue), String> {
    let (certs_ok, kernel_count, total_vcs) = verify_embedded_kernels();
    let (dag_ok, _dag) = analyze_workspace_dag(root)?;
    let (ratchet_ok, ratchet) = ratchet_diff(root, None, None)?;
    let lint_errors = match ratchet.get("lint_errors") { Some(JsonValue::Int(n)) => *n, _ => 0 };
    let unproved_vcs = match ratchet.get("unproved_vcs") { Some(JsonValue::Int(n)) => *n, _ => 0 };

    let mut max_lines = 0usize;
    let mut over_files = Vec::new();
    let mut secret_hits = Vec::new();
    scan_source_limits_and_secrets(root, &mut max_lines, &mut over_files, &mut secret_hits);

    let lines_ok = over_files.is_empty();
    let secrets_ok = secret_hits.is_empty();
    let all_ok = certs_ok && dag_ok && ratchet_ok && lint_errors == 0 && unproved_vcs == 0 && lines_ok && secrets_ok;

    Ok((
        all_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("certs_ok", JsonValue::Bool(certs_ok)),
            ("embedded_kernels", JsonValue::Int(kernel_count as i64)),
            ("embedded_vcs", JsonValue::Int(total_vcs)),
            ("dag_ok", JsonValue::Bool(dag_ok)),
            ("lint_errors", JsonValue::Int(lint_errors)),
            ("unproved_vcs", JsonValue::Int(unproved_vcs)),
            ("max_source_lines", JsonValue::Int(max_lines as i64)),
            ("lines_ok", JsonValue::Bool(lines_ok)),
            ("secrets_ok", JsonValue::Bool(secrets_ok)),
            ("over_limit_files", JsonValue::Array(over_files.into_iter().map(JsonValue::Str).collect())),
            ("secret_hits", JsonValue::Array(secret_hits.into_iter().map(JsonValue::Str).collect())),
        ]),
    ))
}

/// Compares two saved `fang-blood bench` / `profile` JSON files and computes per-benchmark deltas.
pub fn bench_diff(base_json: &Path, head_json: &Path) -> Result<JsonValue, String> {
    let base = parse_json(&fs::read_to_string(base_json).map_err(|e| e.to_string())?)?;
    let head = parse_json(&fs::read_to_string(head_json).map_err(|e| e.to_string())?)?;
    let mut diffs = Vec::new();
    let mut improved = 0i64;
    let mut regressed = 0i64;

    if let (Some(JsonValue::Array(b_arr)), Some(JsonValue::Array(h_arr))) = (base.get("benches"), head.get("benches")) {
        for h in h_arr {
            let name = h.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let h_us = match h.get("avg_us") { Some(JsonValue::Int(n)) => *n, _ => continue };
            if let Some(b) = b_arr.iter().find(|x| x.get("name").and_then(|v| v.as_str()) == Some(name)) {
                let b_us = match b.get("avg_us") { Some(JsonValue::Int(n)) => *n, _ => continue };
                let delta = h_us - b_us;
                if delta < 0 { improved += 1; } else if delta > 0 { regressed += 1; }
                diffs.push(JsonValue::obj(vec![
                    ("name", JsonValue::Str(name.into())),
                    ("base_us", JsonValue::Int(b_us)),
                    ("head_us", JsonValue::Int(h_us)),
                    ("delta_us", JsonValue::Int(delta)),
                ]));
            }
        }
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("improved", JsonValue::Int(improved)),
        ("regressed", JsonValue::Int(regressed)),
        ("benches", JsonValue::Array(diffs)),
    ]))
}
