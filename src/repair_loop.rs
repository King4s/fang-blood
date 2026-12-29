use std::fs;
use std::path::Path;

use fang::audit::audit_program;
use fang::json::JsonValue;
use fang::prover::SolverMode;
use fang::repair::repair_source;

/// Automatic SMT proof repair loop wrapping `fang::repair::repair_source` + strict audit.
pub fn repair_file(path: &Path, apply: bool) -> Result<(bool, JsonValue), String> {
    let source = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;
    let res = repair_source(&source, SolverMode::Builtin);
    let ok = res.after_failed == 0 && res.after_unknown == 0;

    if apply && ok && res.patched_source != source {
        fs::write(path, &res.patched_source)
            .map_err(|e| format!("failed to write '{}': {}", path.display(), e))?;
    }

    let audit_strict_ok = fang::check_source(&res.patched_source)
        .map(|checked| audit_program(&checked, SolverMode::Builtin).is_strict_clean())
        .unwrap_or(false);

    let patches_json: Vec<JsonValue> = res
        .patches
        .iter()
        .map(|p| {
            JsonValue::obj(vec![
                ("function", JsonValue::Str(p.function.clone())),
                (
                    "added_requires",
                    JsonValue::Array(p.added_requires.iter().map(|s| JsonValue::Str(s.clone())).collect()),
                ),
            ])
        })
        .collect();

    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("repaired", JsonValue::Bool(res.repaired)),
            ("already_verified", JsonValue::Bool(res.already_verified)),
            ("before_failed", JsonValue::Int(res.before_failed as i64)),
            ("before_unknown", JsonValue::Int(res.before_unknown as i64)),
            ("after_proved", JsonValue::Int(res.after_proved as i64)),
            ("after_failed", JsonValue::Int(res.after_failed as i64)),
            ("after_unknown", JsonValue::Int(res.after_unknown as i64)),
            ("audit_strict_ok", JsonValue::Bool(audit_strict_ok)),
            ("applied", JsonValue::Bool(apply && ok && res.patched_source != source)),
            ("patches", JsonValue::Array(patches_json)),
            ("patched_source", JsonValue::Str(res.patched_source)),
        ]),
    ))
}
