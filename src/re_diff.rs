use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use fang::json::JsonValue;

use crate::binfmt::inspect_binary_offline;
use crate::re_bridge::{re_inspect_pooled, ReConfig};
use crate::re_session::PersistentRePool;

fn section_map(info: &JsonValue) -> BTreeMap<String, (String, i64, i64)> {
    let mut map = BTreeMap::new();
    if let Some(JsonValue::Array(arr)) = info.get("sections") {
        for s in arr {
            let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let sha = s.get("sha256").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let sz = match s.get("size") { Some(JsonValue::Int(n)) => *n, _ => 0 };
            let ent = match s.get("entropy_x100") { Some(JsonValue::Int(n)) => *n, _ => 0 };
            if !name.is_empty() {
                map.insert(name, (sha, sz, ent));
            }
        }
    }
    map
}

fn fn_names_from_zword(info: &JsonValue) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(JsonValue::Array(arr)) = info.get("functions").and_then(|v| v.get("functions")) {
        for f in arr {
            if let Some(name) = f.get("name").or_else(|| f.get("address")).and_then(|v| v.as_str()) {
                set.insert(name.to_string());
            }
        }
    }
    set
}

/// Compares two binaries offline via `binfmt` section SHA-256 + entropy delta,
/// and optionally diffs Zword function lists when `use_zword == true`.
pub fn diff_binaries(
    old_bin: &Path,
    new_bin: &Path,
    use_zword: bool,
    re_cfg: &ReConfig,
) -> Result<JsonValue, String> {
    let old_info = inspect_binary_offline(old_bin)?;
    let new_info = inspect_binary_offline(new_bin)?;

    let old_secs = section_map(&old_info);
    let new_secs = section_map(&new_info);
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for (name, (n_sha, n_sz, n_ent)) in &new_secs {
        match old_secs.get(name) {
            None => added.push(JsonValue::Str(name.clone())),
            Some((o_sha, o_sz, o_ent)) if o_sha != n_sha => {
                changed.push(JsonValue::obj(vec![
                    ("name", JsonValue::Str(name.clone())),
                    ("size_delta", JsonValue::Int(n_sz - o_sz)),
                    ("entropy_delta_x100", JsonValue::Int(n_ent - o_ent)),
                ]));
            }
            _ => {}
        }
    }
    for name in old_secs.keys() {
        if !new_secs.contains_key(name) {
            removed.push(JsonValue::Str(name.clone()));
        }
    }

    let old_sz = match old_info.get("size_bytes") { Some(JsonValue::Int(n)) => *n, _ => 0 };
    let new_sz = match new_info.get("size_bytes") { Some(JsonValue::Int(n)) => *n, _ => 0 };
    let old_ent = match old_info.get("entropy_x100") { Some(JsonValue::Int(n)) => *n, _ => 0 };
    let new_ent = match new_info.get("entropy_x100") { Some(JsonValue::Int(n)) => *n, _ => 0 };

    let fn_diff = if use_zword {
        let mut pool = PersistentRePool::new();
        let o_z = re_inspect_pooled(&mut pool, re_cfg, old_bin)?;
        let n_z = re_inspect_pooled(&mut pool, re_cfg, new_bin)?;
        let o_set = fn_names_from_zword(&o_z);
        let n_set = fn_names_from_zword(&n_z);
        let fn_added: Vec<JsonValue> = n_set.difference(&o_set).cloned().map(JsonValue::Str).collect();
        let fn_removed: Vec<JsonValue> = o_set.difference(&n_set).cloned().map(JsonValue::Str).collect();
        JsonValue::obj(vec![
            ("added_functions", JsonValue::Array(fn_added)),
            ("removed_functions", JsonValue::Array(fn_removed)),
        ])
    } else {
        JsonValue::Null
    };

    let identical = old_info.get("sha256") == new_info.get("sha256");
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("identical", JsonValue::Bool(identical)),
        ("size_delta", JsonValue::Int(new_sz - old_sz)),
        ("entropy_delta_x100", JsonValue::Int(new_ent - old_ent)),
        ("added_sections", JsonValue::Array(added)),
        ("removed_sections", JsonValue::Array(removed)),
        ("changed_sections", JsonValue::Array(changed)),
        ("zword_function_diff", fn_diff),
    ]))
}
