use std::fs;
use std::path::Path;

use fang::audit::audit_program;
use fang::json::JsonValue;
use fang::prover::SolverMode;

const MAX_SOURCE_LINES: usize = 750;

/// Deterministic formatter: normalizes CRLF->LF, strips trailing spaces,
/// collapses excessive blank lines (>2 -> 1), and ensures a single trailing `\n`.
pub fn format_fang_source(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut out_lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;

    for line in normalized.lines() {
        let trimmed_end = line.trim_end_matches(&[' ', '\t'][..]);
        if trimmed_end.is_empty() {
            blank_run += 1;
            if blank_run <= 1 {
                out_lines.push(String::new());
            }
        } else {
            blank_run = 0;
            out_lines.push(trimmed_end.replace('\t', "    "));
        }
    }
    while out_lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        out_lines.pop();
    }
    if out_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", out_lines.join("\n"))
    }
}

pub fn fmt_file(path: &Path, check_only: bool) -> Result<(bool, JsonValue), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;
    let formatted = format_fang_source(&raw);
    let changed = formatted != raw;
    if !check_only && changed {
        fs::write(path, &formatted)
            .map_err(|e| format!("failed to write '{}': {}", path.display(), e))?;
    }
    let ok = !check_only || !changed;
    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("file", JsonValue::Str(path.display().to_string().replace('\\', "/"))),
            ("changed", JsonValue::Bool(changed)),
            ("check_only", JsonValue::Bool(check_only)),
        ]),
    ))
}

pub fn lint_file(path: &Path) -> Result<(bool, JsonValue), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;
    let line_count = raw.lines().count();
    let mut findings: Vec<JsonValue> = Vec::new();

    if line_count > MAX_SOURCE_LINES {
        findings.push(JsonValue::obj(vec![
            ("rule", JsonValue::Str("FB001_MAX_LINES".into())),
            ("level", JsonValue::Str("error".into())),
            (
                "message",
                JsonValue::Str(format!(
                    "file has {} lines (hard max {})",
                    line_count, MAX_SOURCE_LINES
                )),
            ),
        ]));
    }
    if raw.contains("\r\n") {
        findings.push(JsonValue::obj(vec![
            ("rule", JsonValue::Str("FB002_CRLF".into())),
            ("level", JsonValue::Str("warning".into())),
            ("message", JsonValue::Str("file contains CRLF line endings; run `fang-blood fmt`".into())),
        ]));
    }

    let (_files, checked) = fang::check_file(path).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let audit = audit_program(&checked, SolverMode::Builtin);
    for fn_name in &audit.missing_ensures {
        findings.push(JsonValue::obj(vec![
            ("rule", JsonValue::Str("FA006_MISSING_ENSURES".into())),
            ("level", JsonValue::Str("warning".into())),
            ("function", JsonValue::Str(fn_name.clone())),
            ("message", JsonValue::Str(format!("pub fn '{}' is missing `ensures`", fn_name))),
        ]));
    }
    for fn_name in &audit.non_total_pub {
        findings.push(JsonValue::obj(vec![
            ("rule", JsonValue::Str("FA007_NON_TOTAL".into())),
            ("level", JsonValue::Str("warning".into())),
            ("function", JsonValue::Str(fn_name.clone())),
            ("message", JsonValue::Str(format!("pub fn '{}' is missing `#[total]`", fn_name))),
        ]));
    }
    for fn_name in &audit.trusted_fns {
        findings.push(JsonValue::obj(vec![
            ("rule", JsonValue::Str("FA001_TRUSTED".into())),
            ("level", JsonValue::Str("error".into())),
            ("function", JsonValue::Str(fn_name.clone())),
            ("message", JsonValue::Str(format!("fn '{}' uses #[trusted] escape hatch", fn_name))),
        ]));
    }
    for site in &audit.assume_sites {
        findings.push(JsonValue::obj(vec![
            ("rule", JsonValue::Str("FA002_ASSUME".into())),
            ("level", JsonValue::Str("error".into())),
            ("function", JsonValue::Str(site.function.clone())),
            ("message", JsonValue::Str(format!("assume site at line {}:{}", site.line, site.col))),
        ]));
    }

    let has_errors = findings
        .iter()
        .any(|f| f.get("level").and_then(|v| v.as_str()) == Some("error"));

    Ok((
        !has_errors,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(!has_errors)),
            ("file", JsonValue::Str(path.display().to_string().replace('\\', "/"))),
            ("line_count", JsonValue::Int(line_count as i64)),
            ("audit_clean", JsonValue::Bool(audit.is_clean())),
            ("audit_strict_ok", JsonValue::Bool(audit.is_strict_clean())),
            ("findings", JsonValue::Array(findings)),
        ]),
    ))
}
