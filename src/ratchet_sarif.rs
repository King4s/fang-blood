use std::fs;
use std::path::Path;

use fang::json::{parse_json, JsonValue};
use fang::prover::SolverMode;

use crate::code_nav::lint_dead_and_fix;
use crate::workspace::discover_workspace_files;

/// Collects workspace-wide quality counts (lint errors/warnings, dead fns, unproved VCs).
pub fn collect_workspace_quality(root: &Path) -> Result<JsonValue, String> {
    let (_lok, lint) = lint_dead_and_fix(root, true, None, false, false)?;
    let dead_count = match lint.get("dead_count") {
        Some(JsonValue::Int(n)) => *n,
        _ => 0,
    };
    let mut lint_errors = 0i64;
    let mut lint_warnings = 0i64;
    let mut sarif_results = Vec::new();

    if let Some(JsonValue::Array(reports)) = lint.get("reports") {
        for r in reports {
            let file = r.get("file").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(JsonValue::Array(findings)) = r.get("findings") {
                for f in findings {
                    let level = f.get("level").and_then(|v| v.as_str()).unwrap_or("warning");
                    let rule = f.get("rule").and_then(|v| v.as_str()).unwrap_or("FB000");
                    let msg = f.get("message").and_then(|v| v.as_str()).unwrap_or("");
                    if level == "error" {
                        lint_errors += 1;
                    } else {
                        lint_warnings += 1;
                    }
                    sarif_results.push(JsonValue::obj(vec![
                        ("ruleId", JsonValue::Str(rule.into())),
                        ("level", JsonValue::Str(if level == "error" { "error" } else { "warning" }.into())),
                        ("message", JsonValue::obj(vec![("text", JsonValue::Str(msg.into()))])),
                        ("locations", JsonValue::Array(vec![JsonValue::obj(vec![(
                            "physicalLocation",
                            JsonValue::obj(vec![("artifactLocation", JsonValue::obj(vec![("uri", JsonValue::Str(file.into()))]))]),
                        )])])),
                    ]));
                }
            }
        }
    }

    if let Some(JsonValue::Array(dead_arr)) = lint.get("dead") {
        for d in dead_arr {
            let fn_name = d.get("function").and_then(|v| v.as_str()).unwrap_or("");
            let file = d.get("file").and_then(|v| v.as_str()).unwrap_or("");
            sarif_results.push(JsonValue::obj(vec![
                ("ruleId", JsonValue::Str("FB003_DEAD_CODE".into())),
                ("level", JsonValue::Str("note".into())),
                ("message", JsonValue::obj(vec![("text", JsonValue::Str(format!("unreachable function '{}'", fn_name)))])),
                ("locations", JsonValue::Array(vec![JsonValue::obj(vec![(
                    "physicalLocation",
                    JsonValue::obj(vec![("artifactLocation", JsonValue::obj(vec![("uri", JsonValue::Str(file.into()))]))]),
                )])])),
            ]));
        }
    }

    let mut unproved_vcs = 0i64;
    let mut proved_vcs = 0i64;
    for f in discover_workspace_files(root) {
        if let Ok((_fl, checked)) = fang::check_file(&f) {
            let rep = fang::verify_program(&checked, SolverMode::Builtin);
            proved_vcs += rep.proved as i64;
            unproved_vcs += (rep.failed + rep.unknown) as i64;
        }
    }

    Ok(JsonValue::obj(vec![
        ("lint_errors", JsonValue::Int(lint_errors)),
        ("lint_warnings", JsonValue::Int(lint_warnings)),
        ("dead_count", JsonValue::Int(dead_count)),
        ("proved_vcs", JsonValue::Int(proved_vcs)),
        ("unproved_vcs", JsonValue::Int(unproved_vcs)),
        ("sarif_results", JsonValue::Array(sarif_results)),
    ]))
}

/// Blood `ci ratchet-diff`: fails ONLY when lint errors, warnings, dead code,
/// or unproved VCs increase relative to a saved baseline JSON.
pub fn ratchet_diff(
    root: &Path,
    baseline_path: Option<&Path>,
    write_baseline: Option<&Path>,
) -> Result<(bool, JsonValue), String> {
    let cur = collect_workspace_quality(root)?;
    let get_i = |v: &JsonValue, k: &str| match v.get(k) {
        Some(JsonValue::Int(n)) => *n,
        _ => 0,
    };

    if let Some(wp) = write_baseline {
        if let Some(p) = wp.parent() {
            let _ = fs::create_dir_all(p);
        }
        let snap = JsonValue::obj(vec![
            ("lint_errors", JsonValue::Int(get_i(&cur, "lint_errors"))),
            ("lint_warnings", JsonValue::Int(get_i(&cur, "lint_warnings"))),
            ("dead_count", JsonValue::Int(get_i(&cur, "dead_count"))),
            ("unproved_vcs", JsonValue::Int(get_i(&cur, "unproved_vcs"))),
        ]);
        fs::write(wp, snap.to_json()).map_err(|e| format!("failed writing baseline: {}", e))?;
    }

    let mut regressions = Vec::new();
    if let Some(bp) = baseline_path {
        let raw = fs::read_to_string(bp).map_err(|e| format!("failed reading baseline: {}", e))?;
        let base = parse_json(&raw)?;
        for metric in ["lint_errors", "lint_warnings", "dead_count", "unproved_vcs"] {
            let b = get_i(&base, metric);
            let c = get_i(&cur, metric);
            if c > b {
                regressions.push(JsonValue::obj(vec![
                    ("metric", JsonValue::Str(metric.into())),
                    ("baseline", JsonValue::Int(b)),
                    ("current", JsonValue::Int(c)),
                    ("delta", JsonValue::Int(c - b)),
                ]));
            }
        }
    }

    let ok = regressions.is_empty();
    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("lint_errors", JsonValue::Int(get_i(&cur, "lint_errors"))),
            ("lint_warnings", JsonValue::Int(get_i(&cur, "lint_warnings"))),
            ("dead_count", JsonValue::Int(get_i(&cur, "dead_count"))),
            ("proved_vcs", JsonValue::Int(get_i(&cur, "proved_vcs"))),
            ("unproved_vcs", JsonValue::Int(get_i(&cur, "unproved_vcs"))),
            ("regressions", JsonValue::Array(regressions)),
        ]),
    ))
}

/// Exports workspace diagnostics as standard SARIF v2.1.0 JSON (GitHub Code Scanning ready).
pub fn export_sarif(root: &Path, out_path: Option<&Path>) -> Result<JsonValue, String> {
    let quality = collect_workspace_quality(root)?;
    let results = quality
        .get("sarif_results")
        .cloned()
        .unwrap_or_else(|| JsonValue::Array(Vec::new()));
    let sarif = JsonValue::obj(vec![
        ("$schema", JsonValue::Str("https://json.schemastore.org/sarif-2.1.0.json".into())),
        ("version", JsonValue::Str("2.1.0".into())),
        (
            "runs",
            JsonValue::Array(vec![JsonValue::obj(vec![
                (
                    "tool",
                    JsonValue::obj(vec![(
                        "driver",
                        JsonValue::obj(vec![
                            ("name", JsonValue::Str("fang-blood".into())),
                            ("version", JsonValue::Str(env!("CARGO_PKG_VERSION").into())),
                        ]),
                    )]),
                ),
                ("results", results),
            ])]),
        ),
    ]);

    if let Some(op) = out_path {
        if let Some(p) = op.parent() {
            let _ = fs::create_dir_all(p);
        }
        fs::write(op, sarif.to_json()).map_err(|e| format!("failed writing SARIF: {}", e))?;
    }
    Ok(sarif)
}
