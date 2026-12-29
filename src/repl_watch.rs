use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use fang::cert::sha256_hex;
use fang::json::JsonValue;

use crate::eval_pipeline::eval_expr_in_file;
use crate::fbg_lang::run_fbg_file;
use crate::incremental::check_file_json;
use crate::sql_engine::MemSql;
use crate::workspace::{discover_workspace_files, run_workspace};

/// Interactive session state for `fang-blood repl`.
#[derive(Debug, Default)]
pub struct ReplState {
    pub loaded_file: Option<PathBuf>,
    pub sql: MemSql,
    pub vars: BTreeMap<String, String>,
}

/// Evaluates a single REPL line (`:load`, `:check`, `:eval`, `:sql`, `:vars`, `:help`, `:quit`).
/// Returns `Ok(None)` on `:quit`.
pub fn run_repl_line(state: &mut ReplState, raw: &str) -> Result<Option<JsonValue>, String> {
    let line = raw.trim();
    if line.is_empty() {
        return Ok(Some(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("noop", JsonValue::Bool(true))])));
    }
    if line == ":quit" || line == ":q" {
        return Ok(None);
    }
    if line == ":help" {
        return Ok(Some(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("commands", JsonValue::Str(":load <file.fg> | :check | :eval <fn(args)> | :sql <stmt> | :vars | :quit".into())),
        ])));
    }
    if let Some(fp) = line.strip_prefix(":load ") {
        let p = PathBuf::from(fp.trim());
        if !p.is_file() {
            return Err(format!("file not found '{}'", p.display()));
        }
        state.loaded_file = Some(p.clone());
        return Ok(Some(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("loaded", JsonValue::Str(p.display().to_string().replace('\\', "/"))),
        ])));
    }
    if line == ":check" {
        let p = state.loaded_file.as_deref().ok_or("no file loaded; run :load <file.fg>")?;
        let (ok, rep) = check_file_json(p, true)?;
        let _ = ok;
        return Ok(Some(rep));
    }
    if let Some(expr) = line.strip_prefix(":eval ") {
        let p = state.loaded_file.as_deref().ok_or("no file loaded; run :load <file.fg>")?;
        let rep = eval_expr_in_file(p, expr.trim())?;
        if let Some(r) = rep.get("result") {
            state.vars.insert("_".into(), r.to_json());
        }
        return Ok(Some(rep));
    }
    if let Some(stmt) = line.strip_prefix(":sql ") {
        let res = state.sql.exec(stmt.trim(), &[])?;
        return Ok(Some(res.to_json()));
    }
    if line == ":vars" {
        let pairs = state.vars.iter().map(|(k, v)| (k.clone(), JsonValue::Str(v.clone()))).collect();
        return Ok(Some(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("vars", JsonValue::Object(pairs))])));
    }
    Err(format!("unknown REPL command '{}'; try :help", line))
}

pub fn run_repl_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut state = ReplState::default();
    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| e.to_string())?;
        match run_repl_line(&mut state, &line) {
            Ok(Some(json)) => {
                writeln!(out, "{}", json.to_json()).map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
            }
            Ok(None) => break,
            Err(err) => {
                let obj = JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str(err))]);
                writeln!(out, "{}", obj.to_json()).map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

fn collect_fbg_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".fang-cache" | ".fang-blood-cache") {
                continue;
            }
            collect_fbg_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("fbg") {
            out.push(p);
        }
    }
}

fn snapshot_fg_and_fbg(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut map = BTreeMap::new();
    for f in discover_workspace_files(root) {
        if let Ok(b) = fs::read(&f) {
            map.insert(f, sha256_hex(&b));
        }
    }
    let mut fbgs = Vec::new();
    collect_fbg_files(root, &mut fbgs);
    for f in fbgs {
        if let Ok(b) = fs::read(&f) {
            map.insert(f, sha256_hex(&b));
        }
    }
    map
}

/// Watches both `.fg` and `.fbg` files, running workspace tests and `.fbg` provide_tests on change.
pub fn watch_fbg_and_fg(root: &Path, poll_ms: u64, max_ticks: usize) -> Result<JsonValue, String> {
    let mut prev = snapshot_fg_and_fbg(root);
    let mut ticks = 0usize;
    let mut runs = Vec::new();
    let (ok0, _ws0) = run_workspace(root, true, true, 0x9E37_79B9_7F4A_7C15, 100)?;
    let mut fbgs = Vec::new();
    collect_fbg_files(root, &mut fbgs);
    let mut fbg_ok = true;
    for f in &fbgs {
        fbg_ok &= run_fbg_file(f)?.0;
    }
    runs.push(JsonValue::obj(vec![
        ("tick", JsonValue::Int(0)),
        ("fg_ok", JsonValue::Bool(ok0)),
        ("fbg_ok", JsonValue::Bool(fbg_ok)),
        ("fbg_files", JsonValue::Int(fbgs.len() as i64)),
    ]));

    loop {
        ticks += 1;
        if max_ticks > 0 && ticks >= max_ticks {
            break;
        }
        thread::sleep(Duration::from_millis(poll_ms.max(20)));
        let cur = snapshot_fg_and_fbg(root);
        if cur != prev {
            prev = cur;
            let (ok_fg, _) = run_workspace(root, true, true, 0x9E37_79B9_7F4A_7C15, 100)?;
            let mut cur_fbgs = Vec::new();
            collect_fbg_files(root, &mut cur_fbgs);
            let mut cur_fbg_ok = true;
            for f in &cur_fbgs {
                cur_fbg_ok &= run_fbg_file(f)?.0;
            }
            runs.push(JsonValue::obj(vec![
                ("tick", JsonValue::Int(ticks as i64)),
                ("fg_ok", JsonValue::Bool(ok_fg)),
                ("fbg_ok", JsonValue::Bool(cur_fbg_ok)),
            ]));
        }
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("ticks", JsonValue::Int(ticks as i64)),
        ("runs", JsonValue::Array(runs)),
    ]))
}
