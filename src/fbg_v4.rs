use std::fs;
use std::path::Path;

use fang::ast::CheckedProgram;
use fang::interp::{eval_call, Value};

use crate::batteries::TapeRng;

/// Expands `import "rel/path.fg"` lines at the top of a `.fbg` file relative to `base_dir`.
pub fn expand_fbg_imports(raw: &str, base_dir: &Path) -> Result<String, String> {
    let mut out = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("import ") {
            let rel = rest.trim().trim_end_matches(';').trim().trim_matches('"');
            let target = base_dir.join(rel);
            let imported = fs::read_to_string(&target)
                .map_err(|e| format!("fbg import '{}' failed: {}", target.display(), e))?;
            out.push_str(&format!("// imported: {}\n{}\n", rel, imported));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

/// Handles `.fbg` v4 statements `fuzz_prop(fn_name, cases, seed)` and `expect_err(...)`.
pub fn try_exec_v4_stmt(checked: &CheckedProgram, stmt: &str) -> Result<bool, String> {
    if let Some(inner) = stmt.strip_prefix("fuzz_prop(").and_then(|s| s.strip_suffix(')')) {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 3 {
            return Err(format!("fuzz_prop expects (fn_name, cases, seed) in '{}'", stmt));
        }
        let fn_name = parts[0].trim_matches('"');
        let cases: usize = parts[1].parse().map_err(|_| "invalid fuzz_prop cases")?;
        let seed: u64 = parts[2].parse().map_err(|_| "invalid fuzz_prop seed")?;
        let mut rng = TapeRng::from_seed(seed);
        for _ in 0..cases.clamp(1, 500) {
            let x = rng.pick(200) as i128;
            match eval_call(checked, fn_name, vec![Value::Int(x)]) {
                Ok(Value::Bool(true)) | Ok(Value::Int(_)) => {}
                Ok(Value::Bool(false)) => {
                    return Err(format!("fuzz_prop '{}' returned false for input {}", fn_name, x));
                }
                Ok(other) => {
                    return Err(format!("fuzz_prop '{}' unexpected value {:?}", fn_name, other));
                }
                Err(e) => {
                    return Err(format!("fuzz_prop '{}' errored on input {}: {}", fn_name, x, e));
                }
            }
        }
        return Ok(true);
    }
    if let Some(inner) = stmt.strip_prefix("expect_err(").and_then(|s| s.strip_suffix(')')) {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 2 {
            return Err(format!("expect_err expects (fn_name, int_arg) in '{}'", stmt));
        }
        let fn_name = parts[0].trim_matches('"');
        let arg: i128 = parts[1].parse().map_err(|_| "invalid expect_err arg")?;
        match eval_call(checked, fn_name, vec![Value::Int(arg)]) {
            Err(_) | Ok(Value::Bool(false)) => return Ok(true),
            Ok(other) => {
                return Err(format!(
                    "expect_err expected failure from {}({}) but got {:?}",
                    fn_name, arg, other
                ));
            }
        }
    }
    Ok(false)
}
