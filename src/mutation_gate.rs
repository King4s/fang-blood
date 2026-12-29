use std::fs;
use std::path::Path;

use fang::audit_extra::{check_uniqueness, run_contract_mutations, scan_trojan_source};
use fang::json::JsonValue;
use fang::prover::SolverMode;

/// Strict spec-strength & security gate combining contract mutation testing,
/// Couplet uniqueness checks, and Trojan Source (bidi/invisible Unicode) scanning.
pub fn run_mutation_gate(path: &Path) -> Result<(bool, JsonValue), String> {
    let (files, checked) = fang::check_file(path).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let mut_rep = run_contract_mutations(&checked, SolverMode::Builtin);
    let uniq = check_uniqueness(&checked, SolverMode::Builtin);
    let trojan = scan_trojan_source(&files);

    let ok = mut_rep.survived.is_empty() && trojan.is_empty();
    let survived_json: Vec<JsonValue> = mut_rep
        .survived
        .iter()
        .map(|s| {
            JsonValue::obj(vec![
                ("function", JsonValue::Str(s.function.clone())),
                ("mutation", JsonValue::Str(format!("{:?}", s))),
            ])
        })
        .collect();

    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("file", JsonValue::Str(path.display().to_string().replace('\\', "/"))),
            ("functions_tested", JsonValue::Int(mut_rep.functions_tested as i64)),
            ("total_mutants", JsonValue::Int(mut_rep.total_mutants as i64)),
            ("killed", JsonValue::Int(mut_rep.killed as i64)),
            ("equivalent_skipped", JsonValue::Int(mut_rep.equivalent_skipped as i64)),
            ("survived_count", JsonValue::Int(mut_rep.survived.len() as i64)),
            ("survived", JsonValue::Array(survived_json)),
            ("uniqueness_findings", JsonValue::Int(uniq.len() as i64)),
            ("trojan_findings", JsonValue::Int(trojan.len() as i64)),
        ]),
    ))
}

/// Golden snapshot verification helper: compares `actual` against `snap_path`
/// (normalizing CRLF -> LF) or writes/updates the snapshot when `update == true`.
pub fn verify_snapshot(
    snap_path: &Path,
    actual: &str,
    update: bool,
) -> Result<(bool, JsonValue), String> {
    let norm_actual = actual.replace("\r\n", "\n");
    if update {
        if let Some(parent) = snap_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(snap_path, &norm_actual)
            .map_err(|e| format!("failed writing snapshot '{}': {}", snap_path.display(), e))?;
        return Ok((
            true,
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("updated", JsonValue::Bool(true)),
                ("snapshot", JsonValue::Str(snap_path.display().to_string().replace('\\', "/"))),
            ]),
        ));
    }

    let expected = fs::read_to_string(snap_path)
        .map_err(|e| format!("snapshot '{}' missing or unreadable: {}", snap_path.display(), e))?
        .replace("\r\n", "\n");
    let matches = expected == norm_actual;
    Ok((
        matches,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(matches)),
            ("updated", JsonValue::Bool(false)),
            ("snapshot", JsonValue::Str(snap_path.display().to_string().replace('\\', "/"))),
            ("matches", JsonValue::Bool(matches)),
        ]),
    ))
}
