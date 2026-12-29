use fang::json::JsonValue;
use fang::prover::SolverMode;
use fang::repair::repair_source;

use crate::fbg_effects::check_fbg_effects;
use crate::verified_kernel::contract_advisor_kernel;

fn word_at(source: &str, line_0: usize, col_0: usize) -> Option<String> {
    let line = source.lines().nth(line_0)?;
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return None;
    }
    let c = col_0.min(chars.len() - 1);
    let is_id = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    if !is_id(chars[c]) {
        return None;
    }
    let mut start = c;
    while start > 0 && is_id(chars[start - 1]) {
        start -= 1;
    }
    let mut end = c;
    while end + 1 < chars.len() && is_id(chars[end + 1]) {
        end += 1;
    }
    Some(chars[start..=end].iter().collect())
}

/// Rich LSP hover showing Fang signature, `requires`/`ensures` contracts & contract score.
pub fn build_rich_hover(source: &str, line_0: usize, col_0: usize, fallback: &str) -> String {
    let Some(word) = word_at(source, line_0, col_0) else {
        return fallback.to_string();
    };
    if let Ok(checked) = fang::check_source(source) {
        if let Some(f) = checked.program.functions.iter().find(|f| f.name == word) {
            let score = contract_advisor_kernel::contract_score(
                f.attrs.pure,
                f.attrs.total,
                !f.requires.is_empty(),
                !f.ensures.is_empty(),
            );
            let params: Vec<String> = f.params.iter().map(|p| format!("{}: {:?}", p.name, p.ty)).collect();
            return format!(
                "**`fn {}({})`**\n- Pure: `{}` | Total: `{}`\n- Requires clauses: `{}` | Ensures clauses: `{}`\n- Contract score: **`{}/100`**",
                f.name,
                params.join(", "),
                f.attrs.pure,
                f.attrs.total,
                f.requires.len(),
                f.ensures.len(),
                score
            );
        }
    }
    fallback.to_string()
}

/// LSP `textDocument/definition` resolving `fn`, `struct`, `const`, `service`, `layer`, and `effect`.
pub fn build_definition(uri: &str, source: &str, line_0: usize, col_0: usize) -> JsonValue {
    let Some(word) = word_at(source, line_0, col_0) else {
        return JsonValue::Null;
    };
    let prefixes = [
        format!("pub fn {}(", word),
        format!("fn {}(", word),
        format!("pub struct {}", word),
        format!("struct {}", word),
        format!("pub const {}:", word),
        format!("const {}:", word),
        format!("service {}", word),
        format!("layer {}", word),
        format!("effect {}", word),
    ];
    for (idx, line) in source.lines().enumerate() {
        let t = line.trim();
        if prefixes.iter().any(|p| t.starts_with(p)) {
            return JsonValue::obj(vec![
                ("uri", JsonValue::Str(uri.to_string())),
                ("range", JsonValue::obj(vec![
                    ("start", JsonValue::obj(vec![("line", JsonValue::Int(idx as i64)), ("character", JsonValue::Int(0))])),
                    ("end", JsonValue::obj(vec![("line", JsonValue::Int(idx as i64)), ("character", JsonValue::Int(line.len() as i64))])),
                ])),
            ]);
        }
    }
    JsonValue::Null
}

/// LSP `textDocument/codeAction` proposing `fang repair` quick-fix when verification fails.
pub fn build_code_actions(uri: &str, source: &str) -> JsonValue {
    let rep = repair_source(source, SolverMode::Builtin);
    if rep.patched_source == source {
        return JsonValue::Array(Vec::new());
    }
    let last_line = source.lines().count() as i64;
    let edit = JsonValue::obj(vec![
        ("changes", JsonValue::Object(vec![(
            uri.to_string(),
            JsonValue::Array(vec![JsonValue::obj(vec![
                ("range", JsonValue::obj(vec![
                    ("start", JsonValue::obj(vec![("line", JsonValue::Int(0)), ("character", JsonValue::Int(0))])),
                    ("end", JsonValue::obj(vec![("line", JsonValue::Int(last_line + 1)), ("character", JsonValue::Int(0))])),
                ])),
                ("newText", JsonValue::Str(rep.patched_source)),
            ])]),
        )])),
    ]);
    JsonValue::Array(vec![JsonValue::obj(vec![
        ("title", JsonValue::Str("fang-blood: auto-repair contracts".into())),
        ("kind", JsonValue::Str("quickfix".into())),
        ("edit", edit),
    ])])
}

/// Builds live LSP diagnostics for `.fbg` files combining static algebraic effect checks.
pub fn build_fbg_diagnostics(source: &str) -> JsonValue {
    let mut diags = Vec::new();
    if let Ok((false, rep)) = check_fbg_effects(source) {
        if let Some(JsonValue::Array(arr)) = rep.get("diagnostics") {
            for d in arr {
                let line = match d.get("line") { Some(JsonValue::Int(n)) => (*n - 1).max(0), _ => 0 };
                let msg = d.get("message").and_then(|v| v.as_str()).unwrap_or("effect error").to_string();
                diags.push(JsonValue::obj(vec![
                    ("range", JsonValue::obj(vec![
                        ("start", JsonValue::obj(vec![("line", JsonValue::Int(line)), ("character", JsonValue::Int(0))])),
                        ("end", JsonValue::obj(vec![("line", JsonValue::Int(line)), ("character", JsonValue::Int(80))])),
                    ])),
                    ("severity", JsonValue::Int(1)),
                    ("source", JsonValue::Str("fang-blood-effects".into())),
                    ("message", JsonValue::Str(msg)),
                ]));
            }
        }
    }
    JsonValue::Array(diags)
}
