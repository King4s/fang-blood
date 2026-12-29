use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use fang::interp::eval_call;
use fang::json::{parse_json, JsonValue};
use fang::prover::SolverMode;

use crate::verified_kernel::cache_pruner;
use crate::workspace::global_cache_dir;

struct CacheFileEntry {
    path: PathBuf,
    bytes: u64,
    mtime: SystemTime,
}

fn collect_cache_files(dir: &Path, out: &mut Vec<CacheFileEntry>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_cache_files(&p, out);
        } else if let Ok(meta) = fs::metadata(&p) {
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            out.push(CacheFileEntry {
                path: p,
                bytes: meta.len(),
                mtime,
            });
        }
    }
}

/// Reports global out-of-tree cache size, file count, and subdir breakdown.
pub fn cache_status() -> JsonValue {
    let root = global_cache_dir();
    let mut files = Vec::new();
    collect_cache_files(&root, &mut files);
    let mut total_bytes = 0u64;
    let mut modules_bytes = 0u64;
    let mut bins_bytes = 0u64;
    let mut other_bytes = 0u64;

    for f in &files {
        total_bytes = total_bytes.saturating_add(f.bytes);
        let rel = f
            .path
            .strip_prefix(&root)
            .unwrap_or(&f.path)
            .display()
            .to_string()
            .replace('\\', "/");
        if rel.starts_with("modules/") {
            modules_bytes = modules_bytes.saturating_add(f.bytes);
        } else if rel.starts_with("native_bins/") {
            bins_bytes = bins_bytes.saturating_add(f.bytes);
        } else {
            other_bytes = other_bytes.saturating_add(f.bytes);
        }
    }

    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("cache_dir", JsonValue::Str(root.display().to_string().replace('\\', "/"))),
        ("file_count", JsonValue::Int(files.len() as i64)),
        ("total_bytes", JsonValue::Int(total_bytes as i64)),
        ("modules_bytes", JsonValue::Int(modules_bytes as i64)),
        ("native_bins_bytes", JsonValue::Int(bins_bytes as i64)),
        ("other_bytes", JsonValue::Int(other_bytes as i64)),
    ])
}

/// Blood `blood cache prune [--max-gb N] [--dry-run]`-style LRU cache eviction
/// governed by the formally verified `cache_pruner` Fang kernel (85% high-water target).
pub fn cache_prune(max_mb: Option<u64>, dry_run: bool) -> Result<JsonValue, String> {
    let root = global_cache_dir();
    let mut files = Vec::new();
    collect_cache_files(&root, &mut files);
    files.sort_by_key(|f| f.mtime);

    let initial_bytes: u64 = files.iter().map(|f| f.bytes).fold(0, u64::saturating_add);
    let target_bytes = match max_mb {
        Some(0) => 0,
        Some(mb) => {
            let cap = mb
                .saturating_mul(1024 * 1024)
                .min(cache_pruner::MAX_CACHE_BUDGET_BYTES);
            cache_pruner::prune_target_bytes(cap)
        }
        None => {
            // Default 10 GiB cap (Blood's default high-water threshold).
            let cap = (10u64 * 1024 * 1024 * 1024).min(cache_pruner::MAX_CACHE_BUDGET_BYTES);
            cache_pruner::prune_target_bytes(cap)
        }
    };

    let mut cur_bytes = initial_bytes;
    let mut evicted_count = 0usize;
    let mut evicted_bytes = 0u64;
    let mut evicted_paths = Vec::new();

    for f in &files {
        if !cache_pruner::prune_should_evict(cur_bytes, target_bytes) {
            break;
        }
        if !dry_run {
            let _ = fs::remove_file(&f.path);
        }
        cur_bytes = cache_pruner::prune_after_evict(cur_bytes, f.bytes);
        evicted_bytes = evicted_bytes.saturating_add(f.bytes);
        evicted_count += 1;
        evicted_paths.push(JsonValue::Str(f.path.display().to_string().replace('\\', "/")));
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("cache_dir", JsonValue::Str(root.display().to_string().replace('\\', "/"))),
        ("dry_run", JsonValue::Bool(dry_run)),
        ("initial_bytes", JsonValue::Int(initial_bytes as i64)),
        ("target_bytes", JsonValue::Int(target_bytes as i64)),
        ("remaining_bytes", JsonValue::Int(cur_bytes as i64)),
        ("evicted_count", JsonValue::Int(evicted_count as i64)),
        ("evicted_bytes", JsonValue::Int(evicted_bytes as i64)),
        ("evicted_files", JsonValue::Array(evicted_paths)),
    ]))
}

/// Blood `blood profile`-style profiler timing check, per-function SMT proving,
/// and runtime execution of zero-arg test functions with optional baseline compare.
pub fn profile_file(
    file: &Path,
    iters: usize,
    compare: Option<&Path>,
) -> Result<(bool, JsonValue), String> {
    let iters = iters.max(1);
    let t0 = Instant::now();
    let (_files, checked) = fang::check_file(file).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let check_us = t0.elapsed().as_micros() as i64;

    let t1 = Instant::now();
    let report = fang::verify_program(&checked, SolverMode::Builtin);
    let verify_us = t1.elapsed().as_micros() as i64;

    let mut fn_profiles = Vec::new();
    for f in &report.functions {
        fn_profiles.push(JsonValue::obj(vec![
            ("name", JsonValue::Str(f.name.clone())),
            ("proved", JsonValue::Int(f.proved as i64)),
            ("failed", JsonValue::Int(f.failed as i64)),
            ("unknown", JsonValue::Int(f.unknown as i64)),
        ]));
    }

    let mut runtime = Vec::new();
    for f in checked
        .program
        .functions
        .iter()
        .filter(|f| f.attrs.test && f.params.is_empty())
    {
        let st = Instant::now();
        for _ in 0..iters {
            let _ = eval_call(&checked, &f.name, Vec::new());
        }
        let total_us = st.elapsed().as_micros() as i64;
        runtime.push(JsonValue::obj(vec![
            ("name", JsonValue::Str(f.name.clone())),
            ("iters", JsonValue::Int(iters as i64)),
            ("avg_us", JsonValue::Int(total_us / (iters as i64))),
        ]));
    }

    let compare_delta = compare.and_then(|cp| {
        let raw = fs::read_to_string(cp).ok()?;
        let prev = parse_json(&raw).ok()?;
        let prev_v = match prev.get("verify_us") {
            Some(JsonValue::Int(n)) => *n,
            _ => return None,
        };
        Some(JsonValue::obj(vec![
            ("baseline_verify_us", JsonValue::Int(prev_v)),
            ("current_verify_us", JsonValue::Int(verify_us)),
            ("delta_us", JsonValue::Int(verify_us - prev_v)),
        ]))
    });

    let ok = report.is_ok();
    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("file", JsonValue::Str(file.display().to_string().replace('\\', "/"))),
            ("check_us", JsonValue::Int(check_us)),
            ("verify_us", JsonValue::Int(verify_us)),
            ("proved_vcs", JsonValue::Int(report.proved as i64)),
            ("total_vcs", JsonValue::Int(report.total_vcs as i64)),
            ("functions", JsonValue::Array(fn_profiles)),
            ("runtime", JsonValue::Array(runtime)),
            ("compare", compare_delta.unwrap_or(JsonValue::Null)),
        ]),
    ))
}
