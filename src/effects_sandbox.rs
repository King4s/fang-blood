use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use fang::ast::CheckedProgram;
use fang::interp::{eval_call, Value};
use fang::json::{parse_json, JsonValue};

use crate::batteries::{LoopbackHttp, MemKv, TapeRng};
use crate::sql_engine::MemSql;
use crate::verified_kernel;

#[derive(Debug, Clone)]
pub struct MemFs {
    files: BTreeMap<String, Vec<u8>>,
    total_bytes: u64,
    max_bytes: u64,
    pub log: Vec<String>,
}

impl MemFs {
    pub fn new(max_bytes: u64) -> Self {
        Self {
            files: BTreeMap::new(),
            total_bytes: 0,
            max_bytes: max_bytes.clamp(1, verified_kernel::MAX_MEMFS_BYTES),
            log: Vec::new(),
        }
    }

    pub fn write_text(&mut self, path: &str, content: &str) -> Result<(), String> {
        let bytes = content.as_bytes();
        let new_len = bytes.len() as u64;
        if new_len > verified_kernel::MAX_MEMFS_BYTES {
            return Err(format!("MemFs write exceeds global cap for '{}'", path));
        }
        let old_len = self.files.get(path).map(|v| v.len() as u64).unwrap_or(0);
        if !verified_kernel::memfs_can_write(self.total_bytes, old_len, new_len, self.max_bytes) {
            return Err(format!("MemFs quota exceeded writing '{}' ({} bytes)", path, new_len));
        }
        self.total_bytes =
            verified_kernel::memfs_after_write(self.total_bytes, old_len, new_len, self.max_bytes);
        self.files.insert(path.to_string(), bytes.to_vec());
        self.log.push(format!("write {} ({}B)", path, new_len));
        Ok(())
    }

    pub fn read_text(&mut self, path: &str) -> Option<String> {
        self.log.push(format!("read {}", path));
        self.files
            .get(path)
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }

    pub fn delete(&mut self, path: &str) -> bool {
        if let Some(prev) = self.files.remove(path) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.len() as u64);
            self.log.push(format!("delete {}", path));
            true
        } else {
            false
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn exists(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }

    pub fn list(&self) -> Vec<String> {
        self.files.keys().cloned().collect()
    }
}

fn json_int(v: &JsonValue, key: &str) -> Option<u64> {
    match v.get(key) {
        Some(JsonValue::Int(n)) if *n >= 0 => Some(*n as u64),
        Some(JsonValue::Float(f)) if *f >= 0.0 => Some(*f as u64),
        _ => None,
    }
}

fn json_to_fang_value(v: &JsonValue) -> Result<Value, String> {
    match v {
        JsonValue::Int(n) => Ok(Value::Int(*n as i128)),
        JsonValue::Bool(b) => Ok(Value::Bool(*b)),
        JsonValue::Str(s) => Ok(Value::Str(s.clone())),
        JsonValue::Float(f) => Ok(Value::Float(*f)),
        other => Err(format!("unsupported fang_call argument: {:?}", other)),
    }
}

fn fang_value_matches_json(val: &Value, expected: &JsonValue) -> bool {
    match (val, expected) {
        (Value::Int(a), JsonValue::Int(b)) => *a == *b as i128,
        (Value::Bool(a), JsonValue::Bool(b)) => *a == *b,
        (Value::Str(a), JsonValue::Str(b)) => a == b,
        _ => false,
    }
}

fn run_race(step: &JsonValue, now_ms: &mut u64) -> Result<(bool, JsonValue), String> {
    let tasks = match step.get("tasks") {
        Some(JsonValue::Array(arr)) if !arr.is_empty() => arr,
        _ => return Err("race step requires non-empty 'tasks' array".into()),
    };
    let mut best_idx = 0usize;
    let mut best_ms = json_int(&tasks[0], "duration_ms").unwrap_or(0);
    for (idx, task) in tasks.iter().enumerate().skip(1) {
        let d_ms = json_int(task, "duration_ms").unwrap_or(0);
        if verified_kernel::race_winner_index(best_ms, d_ms) == 1 {
            best_idx = idx;
            best_ms = d_ms;
        }
    }
    *now_ms = verified_kernel::clock_advance(*now_ms, best_ms);
    let winner_name = tasks[best_idx]
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let cancelled: Vec<JsonValue> = tasks
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != best_idx)
        .map(|(_, t)| JsonValue::Str(t.get("name").and_then(|v| v.as_str()).unwrap_or("?").into()))
        .collect();
    let passed = step
        .get("expect_winner")
        .and_then(|v| v.as_str())
        .map(|exp| exp == winner_name)
        .unwrap_or(true);
    Ok((
        passed,
        JsonValue::obj(vec![
            ("op", JsonValue::Str("race".into())),
            ("winner", JsonValue::Str(winner_name.into())),
            ("duration_ms", JsonValue::Int(best_ms as i64)),
            ("cancelled", JsonValue::Array(cancelled)),
            ("ok", JsonValue::Bool(passed)),
        ]),
    ))
}

pub fn run_scenario_file(
    scenario_path: &Path,
    fg_path: Option<&Path>,
) -> Result<(bool, JsonValue), String> {
    let raw = fs::read_to_string(scenario_path)
        .map_err(|e| format!("failed to read scenario '{}': {}", scenario_path.display(), e))?;
    let parsed = parse_json(&raw)?;
    let checked = match fg_path {
        Some(p) => Some(
            fang::check_file(p)
                .map_err(|(_, diags)| diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; "))?
                .1,
        ),
        None => None,
    };
    run_scenario_json(&parsed, checked.as_ref())
}

pub fn run_scenario_json(
    scenario: &JsonValue,
    checked: Option<&CheckedProgram>,
) -> Result<(bool, JsonValue), String> {
    let max_memfs = json_int(scenario, "max_memfs_bytes").unwrap_or(verified_kernel::MAX_MEMFS_BYTES);
    let mut memfs = MemFs::new(max_memfs);
    let mut memkv = MemKv::new();
    let mut memsql = MemSql::new();
    let mut http = LoopbackHttp::new();
    let mut tape = TapeRng::from_seed(json_int(scenario, "seed").unwrap_or(42));
    let mut now_ms: u64 = 0;
    let mut events: Vec<JsonValue> = Vec::new();
    let mut all_ok = true;

    let steps = match scenario.get("steps") {
        Some(JsonValue::Array(arr)) => arr,
        _ => return Err("scenario JSON requires 'steps' array".into()),
    };

    for step in steps {
        let op = step.get("op").and_then(|v| v.as_str()).unwrap_or("");
        match op {
            "fs_write" => {
                let p = step.get("path").and_then(|v| v.as_str()).ok_or("fs_write needs path")?;
                let c = step.get("content").and_then(|v| v.as_str()).unwrap_or("");
                memfs.write_text(p, c)?;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("fs_write".into())), ("ok", JsonValue::Bool(true))]));
            }
            "fs_delete" => {
                let p = step.get("path").and_then(|v| v.as_str()).ok_or("fs_delete needs path")?;
                let removed = memfs.delete(p);
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("fs_delete".into())), ("removed", JsonValue::Bool(removed)), ("ok", JsonValue::Bool(true))]));
            }
            "fs_assert" => {
                let p = step.get("path").and_then(|v| v.as_str()).ok_or("fs_assert needs path")?;
                let exp = step.get("equals").and_then(|v| v.as_str()).unwrap_or("");
                let got = memfs.read_text(p).unwrap_or_default();
                let ok = got == exp;
                all_ok &= ok;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("fs_assert".into())), ("expected", JsonValue::Str(exp.into())), ("actual", JsonValue::Str(got)), ("ok", JsonValue::Bool(ok))]));
            }
            "kv_put" => {
                let k = step.get("key").and_then(|v| v.as_str()).ok_or("kv_put needs key")?;
                let v = step.get("value").and_then(|v| v.as_str()).unwrap_or("");
                memkv.put(k, v);
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("kv_put".into())), ("ok", JsonValue::Bool(true))]));
            }
            "kv_get_assert" => {
                let k = step.get("key").and_then(|v| v.as_str()).ok_or("kv_get_assert needs key")?;
                let exp = step.get("equals").and_then(|v| v.as_str()).unwrap_or("");
                let got = memkv.get(k).unwrap_or_default();
                let ok = got == exp;
                all_ok &= ok;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("kv_get_assert".into())), ("expected", JsonValue::Str(exp.into())), ("actual", JsonValue::Str(got)), ("ok", JsonValue::Bool(ok))]));
            }
            "table_insert" => {
                let table = step.get("table").and_then(|v| v.as_str()).ok_or("table_insert needs table")?;
                let mut row = BTreeMap::new();
                if let Some(JsonValue::Object(entries)) = step.get("row") {
                    for (k, v) in entries {
                        let s = match v {
                            JsonValue::Str(s) => s.clone(),
                            JsonValue::Int(n) => n.to_string(),
                            JsonValue::Bool(b) => b.to_string(),
                            _ => String::new(),
                        };
                        row.insert(k.clone(), s);
                    }
                }
                memkv.insert_row(table, row);
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("table_insert".into())), ("ok", JsonValue::Bool(true))]));
            }
            "table_query_count" => {
                let table = step.get("table").and_then(|v| v.as_str()).ok_or("table_query_count needs table")?;
                let col = step.get("col").and_then(|v| v.as_str()).ok_or("table_query_count needs col")?;
                let rows = if let Some(JsonValue::Int(min)) = step.get("gt") {
                    memkv.query_gt_i64(table, col, *min)
                } else {
                    let eq = step.get("eq").and_then(|v| v.as_str()).unwrap_or("");
                    memkv.query_eq(table, col, eq)
                };
                let count = rows.len() as i64;
                let ok = match step.get("expect_count") {
                    Some(JsonValue::Int(exp)) => count == *exp,
                    _ => true,
                };
                all_ok &= ok;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("table_query_count".into())), ("count", JsonValue::Int(count)), ("ok", JsonValue::Bool(ok))]));
            }
            "sql_exec" => {
                let query = step.get("sql").and_then(|v| v.as_str()).ok_or("sql_exec needs sql")?;
                let res = memsql.exec(query, &[])?;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("sql_exec".into())), ("rows_affected", JsonValue::Int(res.rows_affected as i64)), ("ok", JsonValue::Bool(true))]));
            }
            "sql_assert" => {
                let query = step.get("sql").and_then(|v| v.as_str()).ok_or("sql_assert needs sql")?;
                let res = memsql.exec(query, &[])?;
                let count_ok = step.get("expect_count").and_then(|v| match v { JsonValue::Int(n) => Some(*n), _ => None }).map(|e| res.rows.len() as i64 == e).unwrap_or(true);
                let val_ok = step.get("expect_val").and_then(|v| v.as_str()).map(|e| res.rows.first().and_then(|r| r.first()).map(|c| c.as_display()) == Some(e.to_string())).unwrap_or(true);
                let ok = count_ok && val_ok;
                all_ok &= ok;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("sql_assert".into())), ("row_count", JsonValue::Int(res.rows.len() as i64)), ("ok", JsonValue::Bool(ok))]));
            }
            "http_route" => {
                let method = step.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
                let path = step.get("path").and_then(|v| v.as_str()).ok_or("http_route needs path")?;
                let status = json_int(step, "status").unwrap_or(200) as u16;
                let body = step.get("body").and_then(|v| v.as_str()).unwrap_or("");
                http.route(method, path, status, body);
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("http_route".into())), ("ok", JsonValue::Bool(true))]));
            }
            "http_call_assert" => {
                let method = step.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
                let path = step.get("path").and_then(|v| v.as_str()).ok_or("http_call_assert needs path")?;
                let body = step.get("body").and_then(|v| v.as_str()).unwrap_or("");
                let resp = http.request(method, path, body);
                let status_ok = json_int(step, "expect_status").map(|s| resp.status == s as u16).unwrap_or(true);
                let body_ok = step.get("expect_body").and_then(|v| v.as_str()).map(|b| resp.body == b).unwrap_or(true);
                let ok = status_ok && body_ok;
                all_ok &= ok;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("http_call_assert".into())), ("status", JsonValue::Int(resp.status as i64)), ("body", JsonValue::Str(resp.body)), ("ok", JsonValue::Bool(ok))]));
            }
            "tape_init" => {
                let seed = json_int(step, "seed").unwrap_or(0);
                tape = TapeRng::from_seed(seed);
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("tape_init".into())), ("replay_token", JsonValue::Str(tape.replay_token())), ("ok", JsonValue::Bool(true))]));
            }
            "tape_pick_assert" => {
                let max = json_int(step, "max").unwrap_or(100);
                let val = tape.pick(max);
                let ok = json_int(step, "expect").map(|e| val == e).unwrap_or(val <= max);
                all_ok &= ok;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("tape_pick_assert".into())), ("value", JsonValue::Int(val as i64)), ("replay_token", JsonValue::Str(tape.replay_token())), ("ok", JsonValue::Bool(ok))]));
            }
            "race" => {
                let (ok, ev) = run_race(step, &mut now_ms)?;
                all_ok &= ok;
                events.push(ev);
            }
            "timeout" => {
                let task_ms = json_int(step, "task_ms").unwrap_or(0);
                let timeout_ms = json_int(step, "timeout_ms").unwrap_or(0);
                let completed = verified_kernel::race_with_timeout(task_ms, timeout_ms);
                let elapsed = if completed { task_ms } else { timeout_ms };
                now_ms = verified_kernel::clock_advance(now_ms, elapsed);
                let ok = step.get("expect_ok").and_then(|v| v.as_bool()).map(|exp| exp == completed).unwrap_or(true);
                all_ok &= ok;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("timeout".into())), ("completed", JsonValue::Bool(completed)), ("elapsed_ms", JsonValue::Int(elapsed as i64)), ("ok", JsonValue::Bool(ok))]));
            }
            "fang_call" => {
                let prog = checked.ok_or("fang_call requires --fg <file.fg>")?;
                let fn_name = step.get("fn").and_then(|v| v.as_str()).ok_or("fang_call needs fn")?;
                let mut args = Vec::new();
                if let Some(JsonValue::Array(arr)) = step.get("args") {
                    for a in arr {
                        args.push(json_to_fang_value(a)?);
                    }
                }
                let got = eval_call(prog, fn_name, args)?;
                let ok = step.get("expect").map(|exp| fang_value_matches_json(&got, exp)).unwrap_or(true);
                all_ok &= ok;
                events.push(JsonValue::obj(vec![("op", JsonValue::Str("fang_call".into())), ("fn", JsonValue::Str(fn_name.into())), ("ok", JsonValue::Bool(ok))]));
            }
            other => return Err(format!("unknown sandbox step op: '{}'", other)),
        }
    }

    let memfs_bytes = memfs.total_bytes() as i64;
    Ok((
        all_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("final_clock_ms", JsonValue::Int(now_ms as i64)),
            ("memfs_bytes", JsonValue::Int(memfs_bytes)),
            ("tape_replay_token", JsonValue::Str(tape.replay_token())),
            ("fs_log", JsonValue::Array(memfs.log.into_iter().map(JsonValue::Str).collect())),
            ("kv_log", JsonValue::Array(memkv.log.into_iter().map(JsonValue::Str).collect())),
            ("sql_log", JsonValue::Array(memsql.log.into_iter().map(JsonValue::Str).collect())),
            ("http_log", JsonValue::Array(http.log.into_iter().map(JsonValue::Str).collect())),
            ("events", JsonValue::Array(events)),
        ]),
    ))
}
