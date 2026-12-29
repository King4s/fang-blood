use std::path::Path;
use std::time::Instant;

use fang::interp::{eval_call, Value};
use fang::json::JsonValue;

use crate::cert_bundle::generate_cert_bundle;
use crate::incremental::check_file_json;
use crate::mutation_gate::run_mutation_gate;
use crate::ratchet_sarif::ratchet_diff;
use crate::re_bridge::{re_extract_pooled, re_parity_pooled, ReConfig};
use crate::re_session::PersistentRePool;
use crate::repair_loop::repair_file;
use crate::sql_engine::run_sql_script;

fn parse_call_expr(expr: &str) -> Result<(String, Vec<Value>), String> {
    let t = expr.trim();
    let (fn_name, rest) = t
        .split_once('(')
        .ok_or_else(|| format!("expected `fn_name(args...)`, got '{}'", expr))?;
    let args_raw = rest
        .strip_suffix(')')
        .ok_or_else(|| format!("missing closing ')' in '{}'", expr))?
        .trim();
    let mut vals = Vec::new();
    if !args_raw.is_empty() {
        let mut cur = String::new();
        let mut in_q = false;
        let mut parts = Vec::new();
        for ch in args_raw.chars() {
            if ch == '"' {
                in_q = !in_q;
                cur.push(ch);
            } else if ch == ',' && !in_q {
                parts.push(cur.trim().to_string());
                cur.clear();
            } else {
                cur.push(ch);
            }
        }
        if !cur.trim().is_empty() {
            parts.push(cur.trim().to_string());
        }
        for p in parts {
            if let Ok(n) = p.parse::<i128>() {
                vals.push(Value::Int(n));
            } else if p == "true" || p == "false" {
                vals.push(Value::Bool(p == "true"));
            } else if let Some(s) = p.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
                vals.push(Value::Str(s.to_string()));
            } else {
                return Err(format!("unsupported eval arg '{}'", p));
            }
        }
    }
    Ok((fn_name.trim().to_string(), vals))
}

fn value_to_json(v: &Value) -> JsonValue {
    match v {
        Value::Int(n) => JsonValue::Int(*n as i64),
        Value::Bool(b) => JsonValue::Bool(*b),
        Value::Str(s) => JsonValue::Str(s.clone()),
        Value::Unit => JsonValue::Null,
        other => JsonValue::Str(format!("{:?}", other)),
    }
}

/// Evaluates a single call expression (e.g. `clamp_page_size(999)`) directly inside a Fang `.fg` file.
pub fn eval_expr_in_file(file: &Path, call_expr: &str) -> Result<JsonValue, String> {
    let (_files, checked) = fang::check_file(file).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let (fn_name, args) = parse_call_expr(call_expr)?;
    let t0 = Instant::now();
    let val = eval_call(&checked, &fn_name, args)?;
    let elapsed_us = t0.elapsed().as_micros() as i64;
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("file", JsonValue::Str(file.display().to_string().replace('\\', "/"))),
        ("function", JsonValue::Str(fn_name)),
        ("result", value_to_json(&val)),
        ("elapsed_us", JsonValue::Int(elapsed_us)),
    ]))
}

/// Declarative multi-stage pipeline orchestrator (`fb_pipeline`) running multiple
/// verification/RE steps in one atomic MCP call.
pub fn run_pipeline(
    pool: &mut PersistentRePool,
    re_cfg: &ReConfig,
    steps: &[JsonValue],
) -> Result<(bool, JsonValue), String> {
    let started = Instant::now();
    let mut results = Vec::new();
    let mut all_ok = true;

    for (idx, step) in steps.iter().enumerate() {
        let op = step.get("op").and_then(|v| v.as_str()).unwrap_or("");
        let cont = step.get("continue_on_error").and_then(|v| v.as_bool()).unwrap_or(false);
        let outcome: Result<(bool, JsonValue), String> = match op {
            "check" => {
                let file = step.get("file").and_then(|v| v.as_str()).ok_or("check step needs file")?;
                check_file_json(Path::new(file), true)
            }
            "repair" => {
                let file = step.get("file").and_then(|v| v.as_str()).ok_or("repair step needs file")?;
                let apply = step.get("apply").and_then(|v| v.as_bool()).unwrap_or(false);
                repair_file(Path::new(file), apply)
            }
            "mutate" => {
                let file = step.get("file").and_then(|v| v.as_str()).ok_or("mutate step needs file")?;
                run_mutation_gate(Path::new(file))
            }
            "sql" => {
                let script = step.get("script").and_then(|v| v.as_str()).ok_or("sql step needs script")?;
                run_sql_script(script).map(|j| (true, j))
            }
            "eval" => {
                let file = step.get("file").and_then(|v| v.as_str()).ok_or("eval step needs file")?;
                let expr = step.get("expr").and_then(|v| v.as_str()).ok_or("eval step needs expr")?;
                eval_expr_in_file(Path::new(file), expr).map(|j| (true, j))
            }
            "ratchet" => {
                let dir = step.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
                let base = step.get("baseline").and_then(|v| v.as_str()).map(Path::new);
                ratchet_diff(Path::new(dir), base, None)
            }
            "cert_bundle" => {
                let dir = step.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
                let out = step.get("out_path").and_then(|v| v.as_str()).ok_or("cert_bundle step needs out_path")?;
                generate_cert_bundle(Path::new(dir), Path::new(out))
            }
            "extract" => {
                let bin = step.get("binary").and_then(|v| v.as_str()).ok_or("extract needs binary")?;
                let target = step.get("target").and_then(|v| v.as_str()).ok_or("extract needs target")?;
                let out_fg = step.get("out_fg").and_then(|v| v.as_str()).map(Path::new);
                re_extract_pooled(pool, re_cfg, Path::new(bin), target, out_fg).map(|j| (true, j))
            }
            "parity" => {
                let bin = step.get("binary").and_then(|v| v.as_str()).ok_or("parity needs binary")?;
                let target = step.get("target").and_then(|v| v.as_str()).ok_or("parity needs target")?;
                let file = step.get("file").and_then(|v| v.as_str()).ok_or("parity needs file")?;
                let fn_name = step.get("function").and_then(|v| v.as_str()).ok_or("parity needs function")?;
                let emu = step.get("emulate").and_then(|v| v.as_bool()).unwrap_or(false);
                re_parity_pooled(pool, re_cfg, Path::new(bin), target, Path::new(file), fn_name, None, emu, 4)
            }
            other => Err(format!("unknown pipeline step op '{}'", other)),
        };

        match outcome {
            Ok((ok, payload)) => {
                results.push(JsonValue::obj(vec![
                    ("step", JsonValue::Int(idx as i64)),
                    ("op", JsonValue::Str(op.into())),
                    ("ok", JsonValue::Bool(ok)),
                    ("output", payload),
                ]));
                if !ok {
                    all_ok = false;
                    if !cont {
                        break;
                    }
                }
            }
            Err(e) => {
                all_ok = false;
                results.push(JsonValue::obj(vec![
                    ("step", JsonValue::Int(idx as i64)),
                    ("op", JsonValue::Str(op.into())),
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(e)),
                ]));
                if !cont {
                    break;
                }
            }
        }
    }

    Ok((
        all_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("steps_executed", JsonValue::Int(results.len() as i64)),
            ("elapsed_ms", JsonValue::Int(started.elapsed().as_millis() as i64)),
            ("results", JsonValue::Array(results)),
        ]),
    ))
}
