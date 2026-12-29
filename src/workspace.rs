use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use fang::cert::sha256_hex;
use fang::json::JsonValue;

use crate::concurrency::scoped_join;
use crate::incremental::{run_incremental_tests, TestRunConfig};
use crate::verified_kernel::cache_policy;

/// Resolves the Blood-style global out-of-tree cache directory.
pub fn global_cache_dir() -> PathBuf {
    if let Ok(explicit) = env::var("FANG_BLOOD_CACHE_DIR") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    if cfg!(windows) {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            if !local.is_empty() {
                return PathBuf::from(local).join("fang-blood").join("cache");
            }
        }
    } else if let Ok(xdg) = env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("fang-blood").join("cache");
        }
    } else if let Ok(home) = env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".cache").join("fang-blood");
        }
    }
    env::temp_dir().join("fang-blood-cache")
}

#[derive(Debug, Clone)]
pub struct WorkspaceManifest {
    pub name: String,
    pub members: Vec<String>,
}

pub fn load_manifest(root: &Path) -> WorkspaceManifest {
    let manifest_path = root.join("fang-blood.toml");
    let Ok(raw) = fs::read_to_string(&manifest_path) else {
        return WorkspaceManifest {
            name: root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("workspace")
                .to_string(),
            members: vec![".".into()],
        };
    };
    let mut name = "workspace".to_string();
    let mut members = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("name") {
            if let Some((_, val)) = rest.split_once('=') {
                name = val.trim().trim_matches('"').to_string();
            }
        } else if let Some(rest) = t.strip_prefix("members") {
            if let Some((_, val)) = rest.split_once('=') {
                let inner = val.trim().trim_start_matches('[').trim_end_matches(']');
                for item in inner.split(',') {
                    let m = item.trim().trim_matches('"').trim();
                    if !m.is_empty() {
                        members.push(m.to_string());
                    }
                }
            }
        }
    }
    if members.is_empty() {
        members.push(".".into());
    }
    WorkspaceManifest { name, members }
}

fn collect_fg_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                "target" | "node_modules" | ".git" | ".fang-cache" | ".fang-blood-cache" | "dist"
            ) {
                continue;
            }
            collect_fg_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("fg") {
            out.push(path);
        }
    }
}

pub fn discover_workspace_files(root: &Path) -> Vec<PathBuf> {
    let manifest = load_manifest(root);
    let mut files = Vec::new();
    for m in &manifest.members {
        let target = root.join(m);
        if target.is_file() {
            files.push(target);
        } else if target.is_dir() {
            collect_fg_files(&target, &mut files);
        }
    }
    files.sort();
    files.dedup();
    files
}

fn file_cache_key(path: &Path) -> String {
    let norm = path.display().to_string().replace('\\', "/").to_lowercase();
    sha256_hex(norm.as_bytes())[..16].to_string()
}

struct FileRunOutcome {
    idx: usize,
    ok: bool,
    vcs: i64,
    tests_run: i64,
    tests_skipped: i64,
    cache_hits: i64,
    report: JsonValue,
}

fn process_workspace_file(
    idx: usize,
    file: &Path,
    gcache: &Path,
    run_tests: bool,
    changed_only: bool,
    seed: u64,
    cases: usize,
) -> FileRunOutcome {
    let fcache = gcache.join("modules").join(file_cache_key(file));
    let display = file.display().to_string().replace('\\', "/");
    if run_tests {
        let mut cfg = TestRunConfig::for_file(file);
        cfg.changed_only = changed_only;
        cfg.seed = seed;
        cfg.cases = cases;
        cfg.cache_dir = fcache;
        match run_incremental_tests(file, &cfg) {
            Ok((ok, rep)) => {
                let vcs = match rep.get("total_vcs") { Some(JsonValue::Int(n)) => *n, _ => 0 };
                let tr = match rep.get("tests_run") { Some(JsonValue::Int(n)) => *n, _ => 0 };
                let ts = match rep.get("tests_skipped") { Some(JsonValue::Int(n)) => *n, _ => 0 };
                let hits = match rep.get("verify_cache_hits") { Some(JsonValue::Int(n)) => *n, _ => 0 };
                FileRunOutcome {
                    idx,
                    ok,
                    vcs,
                    tests_run: tr,
                    tests_skipped: ts,
                    cache_hits: hits,
                    report: JsonValue::obj(vec![
                        ("file", JsonValue::Str(display)),
                        ("ok", JsonValue::Bool(ok)),
                        ("report", rep),
                    ]),
                }
            }
            Err(e) => FileRunOutcome {
                idx,
                ok: false,
                vcs: 0,
                tests_run: 0,
                tests_skipped: 0,
                cache_hits: 0,
                report: JsonValue::obj(vec![
                    ("file", JsonValue::Str(display)),
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(e)),
                ]),
            },
        }
    } else {
        match fang::check_file(file) {
            Ok((_f, checked)) => {
                let vcache = fcache.join("verify.cache");
                let (vrep, hits) = fang::cache::verify_program_cached(
                    &checked,
                    fang::prover::SolverMode::Builtin,
                    &vcache,
                );
                let ok = vrep.is_ok();
                FileRunOutcome {
                    idx,
                    ok,
                    vcs: vrep.total_vcs as i64,
                    tests_run: 0,
                    tests_skipped: 0,
                    cache_hits: hits as i64,
                    report: JsonValue::obj(vec![
                        ("file", JsonValue::Str(display)),
                        ("ok", JsonValue::Bool(ok)),
                        ("proved_vcs", JsonValue::Int(vrep.proved as i64)),
                        ("verify_cache_hits", JsonValue::Int(hits as i64)),
                    ]),
                }
            }
            Err((_, diags)) => {
                let msg = diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ");
                FileRunOutcome {
                    idx,
                    ok: false,
                    vcs: 0,
                    tests_run: 0,
                    tests_skipped: 0,
                    cache_hits: 0,
                    report: JsonValue::obj(vec![
                        ("file", JsonValue::Str(display)),
                        ("ok", JsonValue::Bool(false)),
                        ("error", JsonValue::Str(msg)),
                    ]),
                }
            }
        }
    }
}

pub fn run_workspace(
    root: &Path,
    run_tests: bool,
    changed_only: bool,
    seed: u64,
    cases: usize,
) -> Result<(bool, JsonValue), String> {
    let manifest = load_manifest(root);
    let files = discover_workspace_files(root);
    let gcache = global_cache_dir();
    let _ = fs::create_dir_all(&gcache);

    let raw_cpus = thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1)
        .clamp(1, cache_policy::MAX_PARALLEL_WORKERS);
    let workers = cache_policy::parallel_worker_count(files.len() as u64, raw_cpus) as usize;

    let mut outcomes: Vec<FileRunOutcome> = if workers <= 1 {
        files
            .iter()
            .enumerate()
            .map(|(idx, file)| {
                process_workspace_file(idx, file, &gcache, run_tests, changed_only, seed, cases)
            })
            .collect()
    } else {
        let mut buckets: Vec<Vec<(usize, PathBuf)>> = (0..workers).map(|_| Vec::new()).collect();
        for (idx, f) in files.iter().enumerate() {
            buckets[idx % workers].push((idx, f.clone()));
        }
        let jobs: Vec<Box<dyn FnOnce() -> Vec<FileRunOutcome> + Send>> = buckets
            .into_iter()
            .filter(|b| !b.is_empty())
            .map(|bucket| {
                let gc = gcache.clone();
                let f: Box<dyn FnOnce() -> Vec<FileRunOutcome> + Send> = Box::new(move || {
                    bucket
                        .into_iter()
                        .map(|(idx, file)| {
                            process_workspace_file(
                                idx,
                                &file,
                                &gc,
                                run_tests,
                                changed_only,
                                seed,
                                cases,
                            )
                        })
                        .collect()
                });
                f
            })
            .collect();
        scoped_join(jobs).into_iter().flatten().collect()
    };
    outcomes.sort_by_key(|o| o.idx);

    let mut all_ok = true;
    let mut total_vcs = 0i64;
    let mut total_tests_run = 0i64;
    let mut total_tests_skipped = 0i64;
    let mut total_cache_hits = 0i64;
    let mut file_reports = Vec::with_capacity(outcomes.len());

    for o in outcomes {
        all_ok &= o.ok;
        total_vcs += o.vcs;
        total_tests_run += o.tests_run;
        total_tests_skipped += o.tests_skipped;
        total_cache_hits += o.cache_hits;
        file_reports.push(o.report);
    }

    Ok((
        all_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("workspace", JsonValue::Str(manifest.name)),
            ("global_cache_dir", JsonValue::Str(gcache.display().to_string().replace('\\', "/"))),
            ("workers", JsonValue::Int(workers as i64)),
            ("files_total", JsonValue::Int(files.len() as i64)),
            ("total_vcs", JsonValue::Int(total_vcs)),
            ("verify_cache_hits", JsonValue::Int(total_cache_hits)),
            ("tests_run", JsonValue::Int(total_tests_run)),
            ("tests_skipped", JsonValue::Int(total_tests_skipped)),
            ("files", JsonValue::Array(file_reports)),
        ]),
    ))
}

fn snapshot_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut map = BTreeMap::new();
    for f in discover_workspace_files(root) {
        if let Ok(bytes) = fs::read(&f) {
            map.insert(f, sha256_hex(&bytes));
        }
    }
    map
}

/// Deterministic polling watcher; when `max_ticks > 0`, stops after that many ticks.
pub fn watch_workspace(root: &Path, poll_ms: u64, max_ticks: usize) -> Result<JsonValue, String> {
    let mut prev = snapshot_hashes(root);
    let mut ticks = 0usize;
    let mut runs = Vec::new();
    let (ok0, rep0) = run_workspace(root, true, true, 0x9E37_79B9_7F4A_7C15, 100)?;
    runs.push(JsonValue::obj(vec![("tick", JsonValue::Int(0)), ("ok", JsonValue::Bool(ok0)), ("files_total", rep0.get("files_total").cloned().unwrap_or(JsonValue::Int(0)))]));

    loop {
        ticks += 1;
        if max_ticks > 0 && ticks >= max_ticks {
            break;
        }
        thread::sleep(Duration::from_millis(poll_ms.max(20)));
        let cur = snapshot_hashes(root);
        if cur != prev {
            prev = cur;
            let (ok, rep) = run_workspace(root, true, true, 0x9E37_79B9_7F4A_7C15, 100)?;
            runs.push(JsonValue::obj(vec![
                ("tick", JsonValue::Int(ticks as i64)),
                ("ok", JsonValue::Bool(ok)),
                ("tests_run", rep.get("tests_run").cloned().unwrap_or(JsonValue::Int(0))),
            ]));
        }
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("ticks", JsonValue::Int(ticks as i64)),
        ("runs", JsonValue::Array(runs)),
    ]))
}
