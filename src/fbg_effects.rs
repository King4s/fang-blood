use std::collections::BTreeSet;

use fang::json::JsonValue;

use crate::verified_kernel::effect_kernel;

/// Extracts declared `effect <Name> { ... }` blocks and strips them before Fang parsing.
pub fn strip_effect_blocks(source: &str) -> (Vec<String>, String) {
    let mut effects = Vec::new();
    let mut out = String::new();
    let mut skip_depth = 0i32;
    let mut skipping = false;

    for line in source.lines() {
        let t = line.trim();
        if skipping {
            for ch in t.chars() {
                if ch == '{' { skip_depth += 1; } else if ch == '}' { skip_depth -= 1; }
            }
            if skip_depth <= 0 {
                skipping = false;
                skip_depth = 0;
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("effect ") {
            if let Some(name) = rest.split(&['{', ' '][..]).next().map(str::trim).filter(|s| !s.is_empty()) {
                effects.push(name.to_string());
            }
            for ch in t.chars() {
                if ch == '{' { skip_depth += 1; } else if ch == '}' { skip_depth -= 1; }
            }
            if skip_depth > 0 {
                skipping = true;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    (effects, out)
}

/// Static algebraic effect checker for `.fbg` files governed by `effect_kernel`.
/// Detects:
/// 1. `#[pure]` functions declaring or invoking `with [Effect]` (effect leak).
/// 2. Effects invoked/required inside `provide_test` without a matching `provide { ... }` or `handle` clause.
pub fn check_fbg_effects(source: &str) -> Result<(bool, JsonValue), String> {
    let (declared_effects, _) = strip_effect_blocks(source);
    let mut provided_items: BTreeSet<String> = BTreeSet::new();
    let mut handled_effects: BTreeSet<String> = BTreeSet::new();
    let mut required_effects: Vec<String> = Vec::new();
    let mut diagnostics: Vec<JsonValue> = Vec::new();

    let mut prev_was_pure = false;
    for (idx, line) in source.lines().enumerate() {
        let t = line.trim();
        let line_no = (idx + 1) as i64;
        if t == "#[pure]" {
            prev_was_pure = true;
            continue;
        }
        if let Some(pos) = t.find("with [") {
            let after = &t[pos + 6..];
            if let Some(end) = after.find(']') {
                let effs: Vec<String> = after[..end]
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !effect_kernel::pure_leak_rejected(prev_was_pure, effs.len() as u64) {
                    diagnostics.push(JsonValue::obj(vec![
                        ("line", JsonValue::Int(line_no)),
                        ("kind", JsonValue::Str("pure_effect_leak".into())),
                        ("message", JsonValue::Str(format!("#[pure] function cannot require effects [{}]", effs.join(", ")))),
                    ]));
                }
                required_effects.extend(effs);
            }
        }
        if let Some(pos) = t.find("provide {") {
            let after = &t[pos + 9..];
            if let Some(end) = after.find('}') {
                for item in after[..end].split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    provided_items.insert(item.to_string());
                    if let Some((base, _)) = item.split_once('.') {
                        provided_items.insert(base.to_string());
                    }
                }
            }
        }
        if t.starts_with("handle ") {
            if let Some(wpos) = t.find("with {") {
                let after = &t[wpos + 6..];
                if let Some(end) = after.find("=>") {
                    let eff_op = after[..end].trim();
                    let eff = eff_op.split('.').next().unwrap_or(eff_op).trim();
                    if !eff.is_empty() {
                        handled_effects.insert(eff.to_string());
                    }
                }
            }
        }
        if !t.is_empty() && !t.starts_with("#[") {
            prev_was_pure = false;
        }
    }

    let mut unhandled = Vec::new();
    for req in &required_effects {
        if !provided_items.contains(req) && !handled_effects.contains(req) {
            unhandled.push(req.clone());
            diagnostics.push(JsonValue::obj(vec![
                ("line", JsonValue::Int(0)),
                ("kind", JsonValue::Str("unhandled_effect".into())),
                ("message", JsonValue::Str(format!("effect '{}' is neither provided nor handled", req))),
            ]));
        }
    }

    let depth_ok = effect_kernel::handler_depth_ok(handled_effects.len() as u64);
    let all_handled = effect_kernel::effect_all_handled(unhandled.len() as u64);
    let ok = diagnostics.is_empty() && depth_ok && all_handled;

    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("declared_effects", JsonValue::Array(declared_effects.into_iter().map(JsonValue::Str).collect())),
            ("required_effects", JsonValue::Array(required_effects.into_iter().map(JsonValue::Str).collect())),
            ("handled_effects", JsonValue::Array(handled_effects.into_iter().map(JsonValue::Str).collect())),
            ("unhandled_effects", JsonValue::Array(unhandled.into_iter().map(JsonValue::Str).collect())),
            ("diagnostics", JsonValue::Array(diagnostics)),
        ]),
    ))
}

/// Executes a resumable `handle <expr> with { Eff.op => resume(<val>) }` statement inside `.fbg`.
pub fn try_exec_handle_stmt(stmt: &str, resume_count: &mut u64) -> Result<Option<String>, String> {
    let t = stmt.trim();
    if !t.starts_with("handle ") {
        return Ok(None);
    }
    if !effect_kernel::resume_budget_ok(*resume_count) || *resume_count >= effect_kernel::MAX_RESUMES {
        return Err("effect resume budget exceeded (effect_kernel)".into());
    }
    let Some(rpos) = t.find("resume(") else {
        return Err(format!("handle block missing resume(...): '{}'", t));
    };
    let after = &t[rpos + 7..];
    let Some(end) = after.find(')') else {
        return Err("unclosed resume(...) in handle block".into());
    };
    let resumed = after[..end].trim().trim_matches('"').to_string();
    *resume_count = effect_kernel::next_resume_count(*resume_count);
    Ok(Some(resumed))
}
