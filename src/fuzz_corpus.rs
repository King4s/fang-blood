use std::fs;
use std::path::{Path, PathBuf};

use fang::cert::sha256_hex;
use fang::interp::{eval_call, Value};
use fang::json::JsonValue;

use crate::workspace::global_cache_dir;

fn corpus_dir(module_key: &str) -> PathBuf {
    let safe = sha256_hex(module_key.as_bytes());
    global_cache_dir().join("corpus").join(&safe[..16])
}

/// Adds a deduplicated SHA-256-keyed fuzz input into the persistent corpus.
pub fn corpus_add(module_key: &str, input_json: &str) -> Result<JsonValue, String> {
    let dir = corpus_dir(module_key);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let hash = sha256_hex(input_json.as_bytes());
    let file = dir.join(format!("{}.json", &hash[..20]));
    let already = file.is_file();
    if !already {
        fs::write(&file, input_json).map_err(|e| e.to_string())?;
    }
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("module_key", JsonValue::Str(module_key.into())),
        ("hash", JsonValue::Str(hash[..20].to_string())),
        ("deduplicated", JsonValue::Bool(already)),
        ("path", JsonValue::Str(file.display().to_string().replace('\\', "/"))),
    ]))
}

/// Lists all saved inputs in a module's persistent fuzz corpus.
pub fn corpus_list(module_key: &str) -> JsonValue {
    let dir = corpus_dir(module_key);
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(content) = fs::read_to_string(&p) {
                    entries.push(JsonValue::obj(vec![
                        ("id", JsonValue::Str(p.file_stem().and_then(|s| s.to_str()).unwrap_or("").into())),
                        ("input", JsonValue::Str(content)),
                    ]));
                }
            }
        }
    }
    entries.sort_by(|a, b| a.get("id").and_then(|v| v.as_str()).cmp(&b.get("id").and_then(|v| v.as_str())));
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("module_key", JsonValue::Str(module_key.into())),
        ("count", JsonValue::Int(entries.len() as i64)),
        ("entries", JsonValue::Array(entries)),
    ])
}

fn is_failing_call(checked: &fang::ast::CheckedProgram, fn_name: &str, args: &[i128]) -> bool {
    let vals: Vec<Value> = args.iter().map(|&n| Value::Int(n)).collect();
    matches!(eval_call(checked, fn_name, vals), Ok(Value::Bool(false)) | Err(_))
}

/// Shrinks a failing integer argument vector toward zero and emits a standalone Fang regression `#[test]`.
pub fn shrink_and_export(fg_path: &Path, fn_name: &str, failing_args: &[i128]) -> Result<JsonValue, String> {
    let (_files, checked) = fang::check_file(fg_path).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let initial_fails = is_failing_call(&checked, fn_name, failing_args);
    let mut cur = failing_args.to_vec();
    if initial_fails {
        for idx in 0..cur.len() {
            let mut best = cur[idx];
            if best == 0 {
                continue;
            }
            let mut cand = 0i128;
            let mut trial = cur.clone();
            trial[idx] = cand;
            if is_failing_call(&checked, fn_name, &trial) {
                cur[idx] = 0;
                continue;
            }
            // Binary delta shrink toward 0.
            let mut lo = cand;
            let mut hi = best;
            for _ in 0..32 {
                if (hi - lo).abs() <= 1 {
                    break;
                }
                let mid = lo + (hi - lo) / 2;
                trial[idx] = mid;
                if is_failing_call(&checked, fn_name, &trial) {
                    hi = mid;
                    best = mid;
                } else {
                    lo = mid;
                }
                cand = lo;
            }
            let _ = cand;
            cur[idx] = best;
        }
    }
    let args_str = cur.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
    let reg_test = format!(
        "#[test]\nfn test_regression_{}() {{\n    assert!(!{}({}));\n}}\n",
        fn_name, fn_name, args_str
    );
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("reproduced", JsonValue::Bool(initial_fails)),
        ("original_args", JsonValue::Array(failing_args.iter().map(|n| JsonValue::Int(*n as i64)).collect())),
        ("shrunk_args", JsonValue::Array(cur.iter().map(|n| JsonValue::Int(*n as i64)).collect())),
        ("regression_test_fg", JsonValue::Str(reg_test)),
    ]))
}
