use fang::json::JsonValue;

use crate::verified_kernel::merge_kernel;

/// Deterministic line-wise 3-way text merge (`base`, `ours`, `theirs`) with
/// conflict policy `"ours" | "theirs" | "fail"` governed by `merge_kernel`.
pub fn merge_three_way(base: &str, ours: &str, theirs: &str, policy: &str) -> Result<JsonValue, String> {
    let b_lines: Vec<&str> = base.lines().collect();
    let o_lines: Vec<&str> = ours.lines().collect();
    let t_lines: Vec<&str> = theirs.lines().collect();
    let max_len = b_lines.len().max(o_lines.len()).max(t_lines.len());
    if !merge_kernel::merge_lines_ok(max_len as u64) {
        return Err("input exceeds MAX_MERGE_LINES (65536)".into());
    }

    let mut merged: Vec<String> = Vec::with_capacity(max_len);
    let mut conflicts: Vec<JsonValue> = Vec::new();
    for i in 0..max_len {
        let b = b_lines.get(i).copied().unwrap_or("");
        let o = o_lines.get(i).copied().unwrap_or("");
        let t = t_lines.get(i).copied().unwrap_or("");
        let ours_chg = o != b;
        let theirs_chg = t != b;
        let same_edit = o == t;
        if merge_kernel::merge_has_conflict(ours_chg, theirs_chg, same_edit) {
            conflicts.push(JsonValue::obj(vec![
                ("line", JsonValue::Int((i + 1) as i64)),
                ("base", JsonValue::Str(b.into())),
                ("ours", JsonValue::Str(o.into())),
                ("theirs", JsonValue::Str(t.into())),
            ]));
            match policy {
                "ours" => merged.push(o.to_string()),
                "theirs" => merged.push(t.to_string()),
                _ => merged.push(format!("<<<<<<< ours\n{}\n=======\n{}\n>>>>>>> theirs", o, t)),
            }
        } else if ours_chg {
            merged.push(o.to_string());
        } else if theirs_chg {
            merged.push(t.to_string());
        } else {
            merged.push(b.to_string());
        }
    }

    let clean = conflicts.is_empty() || policy == "ours" || policy == "theirs";
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(clean)),
        ("policy", JsonValue::Str(policy.into())),
        ("conflict_count", JsonValue::Int(conflicts.len() as i64)),
        ("conflicts", JsonValue::Array(conflicts)),
        ("merged", JsonValue::Str(merged.join("\n"))),
    ]))
}
