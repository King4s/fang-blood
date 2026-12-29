use std::path::Path;

use fang::audit::diff_contracts;
use fang::json::JsonValue;
use fang::prover::SolverMode;

use crate::verified_kernel::contract_advisor_kernel;

/// Analyzes every `pub fn` in a Fang file, scores contract strength (0..=100) via
/// `contract_advisor_kernel`, and recommends concrete `#[pure]`/`#[total]`/`requires`/`ensures` upgrades.
pub fn advise_file(file: &Path) -> Result<JsonValue, String> {
    let (_files, checked) = fang::check_file(file).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let mut items = Vec::new();
    let mut sum_score = 0u64;
    let mut count = 0u64;

    for f in checked.program.functions.iter().filter(|f| f.is_pub) {
        let has_pure = f.attrs.pure;
        let has_total = f.attrs.total;
        let has_req = !f.requires.is_empty();
        let has_ens = !f.ensures.is_empty();
        let score = contract_advisor_kernel::contract_score(has_pure, has_total, has_req, has_ens);
        sum_score += score;
        count += 1;

        let mut suggestions = Vec::new();
        if !has_pure {
            suggestions.push("Add `#[pure]` if function has no side effects.".to_string());
        }
        if !has_total {
            suggestions.push("Add `#[total]` to guarantee termination.".to_string());
        }
        if !has_req && !f.params.is_empty() {
            suggestions.push("Consider `requires { ... }` bounds on parameters to avoid overflow/div-by-zero.".to_string());
        }
        if !has_ens {
            suggestions.push("Add `ensures { result ... }` postcondition to lock down behavior.".to_string());
        }

        items.push(JsonValue::obj(vec![
            ("function", JsonValue::Str(f.name.clone())),
            ("score", JsonValue::Int(score as i64)),
            ("pure", JsonValue::Bool(has_pure)),
            ("total", JsonValue::Bool(has_total)),
            ("has_requires", JsonValue::Bool(has_req)),
            ("has_ensures", JsonValue::Bool(has_ens)),
            ("suggestions", JsonValue::Array(suggestions.into_iter().map(JsonValue::Str).collect())),
        ]));
    }

    let avg = sum_score.checked_div(count).unwrap_or(100);
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("file", JsonValue::Str(file.display().to_string().replace('\\', "/"))),
        ("pub_functions", JsonValue::Int(count as i64)),
        ("average_score", JsonValue::Int(avg as i64)),
        ("functions", JsonValue::Array(items)),
    ]))
}

/// Checks Liskov substitution compatibility between two versions of a Fang API
/// using `fang::audit::diff_contracts` + `contract_advisor_kernel::liskov_ok`.
pub fn check_liskov(old_file: &Path, new_file: &Path) -> Result<(bool, JsonValue), String> {
    let (_fo, old_checked) = fang::check_file(old_file).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let (_fn, new_checked) = fang::check_file(new_file).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let diff = diff_contracts(&old_checked, &new_checked, SolverMode::Builtin);
    let mut entries = Vec::new();
    for reg in &diff.regressions {
        let req_ok = !reg.kind.contains("requires") && !reg.kind.contains("param");
        let ens_ok = !reg.kind.contains("ensures") && !reg.kind.contains("post");
        let ok = contract_advisor_kernel::liskov_ok(req_ok, ens_ok);
        entries.push(JsonValue::obj(vec![
            ("function", JsonValue::Str(reg.function.clone())),
            ("liskov_compatible", JsonValue::Bool(ok)),
            ("kind", JsonValue::Str(reg.kind.clone())),
            ("detail", JsonValue::Str(reg.detail.clone())),
        ]));
    }
    let improvements: Vec<JsonValue> = diff
        .improvements
        .iter()
        .cloned()
        .map(JsonValue::Str)
        .collect();
    let req_clean = !diff
        .regressions
        .iter()
        .any(|r| r.kind.contains("requires") || r.kind.contains("param"));
    let ens_clean = !diff
        .regressions
        .iter()
        .any(|r| r.kind.contains("ensures") || r.kind.contains("post"));
    let final_ok = contract_advisor_kernel::liskov_ok(req_clean, ens_clean) && !diff.has_regressions();
    Ok((
        final_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(final_ok)),
            ("liskov_compatible", JsonValue::Bool(final_ok)),
            ("checked_pub_fns", JsonValue::Int(diff.checked_pub_fns as i64)),
            ("regressions", JsonValue::Array(entries)),
            ("improvements", JsonValue::Array(improvements)),
        ]),
    ))
}
