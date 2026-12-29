use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use fang::backend::{Backend, CodegenOptions, RustNativeBackend, TargetSpec};
use fang::cert::sha256_hex;
use fang::interp::eval_call;
use fang::json::{parse_json, JsonValue};
use fang::prover::SolverMode;

use crate::workspace::global_cache_dir;

/// Blood-style `run`: SMT-verifies `file`, compiles a cached standalone native
/// binary via `RustNativeBackend`, executes it with optional arguments, and returns structured JSON.
pub fn run_native_with_args(
    file: &Path,
    release: bool,
    extra_args: &[String],
) -> Result<(bool, JsonValue), String> {
    let (files, checked) = fang::check_file(file).map_err(|(_, diags)| {
        diags
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    if !checked.fn_map.contains_key("main") {
        return Err(format!(
            "'{}' has no `main()` function; add `pub fn main()` to use `fang-blood run`",
            file.display()
        ));
    }

    let report = fang::verify_program(&checked, SolverMode::Builtin);
    if !report.is_ok() {
        return Ok((
            false,
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(false)),
                ("error", JsonValue::Str("verification failed; refusing to compile".into())),
                ("proved_vcs", JsonValue::Int(report.proved as i64)),
                ("failed_vcs", JsonValue::Int(report.failed as i64)),
                ("unknown_vcs", JsonValue::Int(report.unknown as i64)),
            ]),
        ));
    }

    let mut hash_buf = String::new();
    hash_buf.push_str(if release { "release|" } else { "debug|" });
    for (p, content) in &files {
        hash_buf.push_str(p);
        hash_buf.push(':');
        hash_buf.push_str(content);
    }
    let key = &sha256_hex(hash_buf.as_bytes())[..16];
    let bin_dir = global_cache_dir().join("bins");
    let _ = fs::create_dir_all(&bin_dir);
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let bin_path = bin_dir.join(format!("fb_{}{}", key, ext));

    let compile_start = Instant::now();
    let cache_hit = bin_path.is_file();
    if !cache_hit {
        let opts = CodegenOptions {
            target: TargetSpec::Native,
            release,
            verified: true,
            emit_rs: None,
            output_path: bin_path.clone(),
        };
        let backend = RustNativeBackend;
        backend.build(&checked, &opts)?;
    }
    let compile_ms = compile_start.elapsed().as_millis() as i64;

    let run_start = Instant::now();
    let output = Command::new(&bin_path)
        .args(extra_args)
        .output()
        .map_err(|e| format!("failed to execute '{}': {}", bin_path.display(), e))?;
    let run_ms = run_start.elapsed().as_millis() as i64;
    let exit_code = output.status.code().unwrap_or(-1);
    let ok = exit_code == 0;

    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("proved_vcs", JsonValue::Int(report.proved as i64)),
            ("cache_hit", JsonValue::Bool(cache_hit)),
            ("release", JsonValue::Bool(release)),
            ("binary", JsonValue::Str(bin_path.display().to_string().replace('\\', "/"))),
            ("compile_ms", JsonValue::Int(compile_ms)),
            ("run_ms", JsonValue::Int(run_ms)),
            ("exit_code", JsonValue::Int(exit_code as i64)),
            ("stdout", JsonValue::Str(String::from_utf8_lossy(&output.stdout).into_owned())),
            ("stderr", JsonValue::Str(String::from_utf8_lossy(&output.stderr).into_owned())),
        ]),
    ))
}

pub fn run_native(file: &Path, release: bool) -> Result<(bool, JsonValue), String> {
    run_native_with_args(file, release, &[])
}

/// Measures parse/typecheck, SMT verification, and interpreter runtime of each
/// zero-arg `#[test]` function, with optional baseline write & regression diff.
pub fn bench_file(
    file: &Path,
    iters: usize,
    baseline: Option<&Path>,
    write_baseline: Option<&Path>,
) -> Result<(bool, JsonValue), String> {
    let iters = iters.max(1);
    let t_check = Instant::now();
    let (_files, checked) = fang::check_file(file).map_err(|(_, diags)| {
        diags
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    let check_ms = t_check.elapsed().as_millis() as i64;

    let t_verify = Instant::now();
    let report = fang::verify_program(&checked, SolverMode::Builtin);
    let verify_ms = t_verify.elapsed().as_millis() as i64;

    let mut benches = Vec::new();
    for f in checked.program.functions.iter().filter(|f| f.attrs.test && f.params.is_empty()) {
        let start = Instant::now();
        for _ in 0..iters {
            let _ = eval_call(&checked, &f.name, Vec::new());
        }
        let total_us = start.elapsed().as_micros() as u64;
        let avg_us = total_us / (iters as u64);
        benches.push((f.name.clone(), avg_us));
    }

    let mut regressions = Vec::new();
    if let Some(base_path) = baseline {
        if let Ok(raw) = fs::read_to_string(base_path) {
            if let Ok(parsed) = parse_json(&raw) {
                if let Some(JsonValue::Array(arr)) = parsed.get("benches") {
                    for (name, cur_us) in &benches {
                        if let Some(prev) = arr
                            .iter()
                            .find(|e| e.get("name").and_then(|v| v.as_str()) == Some(name.as_str()))
                            .and_then(|e| e.get("avg_us"))
                            .and_then(|v| match v {
                                JsonValue::Int(n) => Some(*n as u64),
                                _ => None,
                            })
                        {
                            if prev >= 250 && *cur_us > prev + (prev / 2) {
                                regressions.push(JsonValue::obj(vec![
                                    ("name", JsonValue::Str(name.clone())),
                                    ("baseline_us", JsonValue::Int(prev as i64)),
                                    ("current_us", JsonValue::Int(*cur_us as i64)),
                                ]));
                            }
                        }
                    }
                }
            }
        }
    }

    let bench_json = JsonValue::Array(
        benches
            .iter()
            .map(|(n, us)| {
                JsonValue::obj(vec![
                    ("name", JsonValue::Str(n.clone())),
                    ("avg_us", JsonValue::Int(*us as i64)),
                    ("iters", JsonValue::Int(iters as i64)),
                ])
            })
            .collect(),
    );

    let ok = report.is_ok() && regressions.is_empty();
    let payload = JsonValue::obj(vec![
        ("ok", JsonValue::Bool(ok)),
        ("check_ms", JsonValue::Int(check_ms)),
        ("verify_ms", JsonValue::Int(verify_ms)),
        ("proved_vcs", JsonValue::Int(report.proved as i64)),
        ("total_vcs", JsonValue::Int(report.total_vcs as i64)),
        ("benches", bench_json),
        ("regressions", JsonValue::Array(regressions)),
    ]);

    if let Some(out_path) = write_baseline {
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(out_path, payload.to_json())
            .map_err(|e| format!("failed to write baseline '{}': {}", out_path.display(), e))?;
    }

    Ok((ok, payload))
}
