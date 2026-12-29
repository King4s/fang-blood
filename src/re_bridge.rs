use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use fang::interp::{eval_call, Value};
use fang::json::{parse_json, JsonValue};
use fang::prover::SolverMode;

use crate::builder::build_verified;
use crate::re_lifter::{lift_pseudocode_to_fang, run_differential_emulation};
use crate::re_session::PersistentRePool;

#[derive(Debug, Clone)]
pub struct ReConfig {
    pub zword_cmd: String,
    pub zword_mcp_cmd: String,
    pub store_dir: Option<String>,
    pub state_dir: Option<String>,
    pub rea_entry: Option<String>,
}

impl ReConfig {
    pub fn from_env() -> Self {
        let zword_cmd = env::var("REA_ZWORD_COMMAND")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| if cfg!(windows) { "zword.exe".into() } else { "zword".into() });
        let zword_mcp_cmd = env::var("REA_ZWORD_MCP_COMMAND")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| if cfg!(windows) { "zword-mcp.exe".into() } else { "zword-mcp".into() });
        let store_dir = env::var("REA_ZWORD_STORE_DIR").ok().filter(|s| !s.is_empty());
        let state_dir = env::var("ZWORD_STATE_DIR").ok().filter(|s| !s.is_empty());
        let rea_entry = env::var("REA_ENTRY_SCRIPT").ok().filter(|s| !s.is_empty());
        Self {
            zword_cmd,
            zword_mcp_cmd,
            store_dir,
            state_dir,
            rea_entry,
        }
    }
}

pub fn zword_import(cfg: &ReConfig, binary: &Path) -> Result<(String, String), String> {
    let store_dir = cfg
        .store_dir
        .clone()
        .unwrap_or_else(|| env::temp_dir().join("fang-blood-zword-store").display().to_string());
    let _ = fs::create_dir_all(&store_dir);

    let mut cmd = Command::new(&cfg.zword_cmd);
    cmd.args(["import", &binary.display().to_string(), "--store", &store_dir]);
    if let Some(state_dir) = &cfg.state_dir {
        cmd.env("ZWORD_STATE_DIR", state_dir);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run zword import ({}): {}", cfg.zword_cmd, e))?;
    if !out.status.success() {
        return Err(format!("zword import failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_json(stdout.trim())
        .map_err(|e| format!("zword import returned non-JSON '{}': {}", stdout.trim(), e))?;
    let binary_id = parsed
        .get("binary_id")
        .and_then(|v| v.as_str())
        .ok_or("zword import omitted binary_id")?
        .to_string();
    Ok((binary_id, store_dir))
}

pub fn re_inspect_pooled(
    pool: &mut PersistentRePool,
    cfg: &ReConfig,
    binary: &Path,
) -> Result<JsonValue, String> {
    let (binary_id, store_dir) = zword_import(cfg, binary)?;
    let session = pool.zword_session(cfg, &store_dir)?;
    let artifact = session.call_tool(
        "inspect_artifact",
        JsonValue::obj(vec![("binary_id", JsonValue::Str(binary_id.clone())), ("limit", JsonValue::Int(32))]),
    )?;
    let functions = session.call_tool(
        "list_functions",
        JsonValue::obj(vec![("binary_id", JsonValue::Str(binary_id.clone())), ("limit", JsonValue::Int(32))]),
    )?;
    let strings = session.call_tool(
        "search_strings",
        JsonValue::obj(vec![("binary_id", JsonValue::Str(binary_id.clone())), ("limit", JsonValue::Int(16))]),
    )?;

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("binary", JsonValue::Str(binary.display().to_string().replace('\\', "/"))),
        ("binary_id", JsonValue::Str(binary_id)),
        ("store_dir", JsonValue::Str(store_dir.replace('\\', "/"))),
        ("artifact", artifact),
        ("functions", functions),
        ("strings", strings),
    ]))
}

pub fn re_inspect(cfg: &ReConfig, binary: &Path) -> Result<JsonValue, String> {
    let mut pool = PersistentRePool::new();
    re_inspect_pooled(&mut pool, cfg, binary)
}

pub fn re_extract_pooled(
    pool: &mut PersistentRePool,
    cfg: &ReConfig,
    binary: &Path,
    target: &str,
    out_fg: Option<&Path>,
) -> Result<JsonValue, String> {
    let (binary_id, store_dir) = zword_import(cfg, binary)?;
    let session = pool.zword_session(cfg, &store_dir)?;
    let addr = if target.starts_with("0x") || target.starts_with("0X") {
        target.to_string()
    } else {
        let find_res = session.call_tool(
            "find_function",
            JsonValue::obj(vec![
                ("binary_id", JsonValue::Str(binary_id.clone())),
                ("query", JsonValue::Str(target.to_string())),
                ("contains", JsonValue::Bool(false)),
                ("limit", JsonValue::Int(5)),
            ]),
        )?;
        find_res
            .get("functions")
            .and_then(|v| match v {
                JsonValue::Array(arr) => arr.first(),
                _ => None,
            })
            .and_then(|f| f.get("address"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("function '{}' not found in binary", target))?
            .to_string()
    };

    let analysis = session.call_tool(
        "analyze_function",
        JsonValue::obj(vec![("binary_id", JsonValue::Str(binary_id.clone())), ("address", JsonValue::Str(addr.clone()))]),
    )?;
    let decompile = session.call_tool(
        "decompile",
        JsonValue::obj(vec![
            ("binary_id", JsonValue::Str(binary_id.clone())),
            ("address", JsonValue::Str(addr.clone())),
            ("max_bytes", JsonValue::Int(16384)),
            ("budget_ms", JsonValue::Int(20000)),
        ]),
    )?;
    let callers = session.call_tool(
        "callers",
        JsonValue::obj(vec![("binary_id", JsonValue::Str(binary_id.clone())), ("address", JsonValue::Str(addr.clone())), ("limit", JsonValue::Int(16))]),
    )?;
    let callees = session.call_tool(
        "callees",
        JsonValue::obj(vec![("binary_id", JsonValue::Str(binary_id.clone())), ("address", JsonValue::Str(addr.clone())), ("limit", JsonValue::Int(16))]),
    )?;

    let pseudo = decompile
        .get("pseudocode")
        .and_then(|v| v.as_str())
        .unwrap_or("// (pseudocode unavailable)");
    let block_count = match analysis.get("block_count") {
        Some(JsonValue::Int(n)) => *n,
        _ => 0,
    };
    let instruction_count = match analysis.get("instruction_count") {
        Some(JsonValue::Int(n)) => *n,
        _ => 0,
    };

    let lifted = lift_pseudocode_to_fang(
        &addr,
        pseudo,
        block_count,
        instruction_count,
        &binary.display().to_string(),
        &binary_id,
    );

    if let Some(out_path) = out_fg {
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(out_path, &lifted.fg_source)
            .map_err(|e| format!("failed writing {}: {}", out_path.display(), e))?;
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("binary_id", JsonValue::Str(binary_id)),
        ("address", JsonValue::Str(addr)),
        ("block_count", JsonValue::Int(block_count)),
        ("instruction_count", JsonValue::Int(instruction_count)),
        ("lift_mode", JsonValue::Str(lifted.lift_mode)),
        ("typechecks", JsonValue::Bool(lifted.typechecks)),
        ("fang_fn", JsonValue::Str(lifted.fn_name)),
        ("out_fg", out_fg.map(|p| JsonValue::Str(p.display().to_string().replace('\\', "/"))).unwrap_or(JsonValue::Null)),
        ("fg_skeleton", JsonValue::Str(lifted.fg_source)),
        ("callers", callers),
        ("callees", callees),
    ]))
}

pub fn re_extract(
    cfg: &ReConfig,
    binary: &Path,
    target: &str,
    out_fg: Option<&Path>,
) -> Result<JsonValue, String> {
    let mut pool = PersistentRePool::new();
    re_extract_pooled(&mut pool, cfg, binary, target, out_fg)
}

#[allow(clippy::too_many_arguments)]
pub fn re_parity_pooled(
    pool: &mut PersistentRePool,
    cfg: &ReConfig,
    binary: &Path,
    target: &str,
    fg_path: &Path,
    fang_fn: &str,
    cases_path: Option<&Path>,
    emulate: bool,
    fuzz_count: usize,
) -> Result<(bool, JsonValue), String> {
    let (_files, checked) = fang::check_file(fg_path).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let report = fang::verify_program(&checked, SolverMode::Builtin);
    let arity = checked
        .fn_map
        .get(fang_fn)
        .map(|f| f.params.len())
        .unwrap_or(1);

    let mut passed = 0i64;
    let mut failed = 0i64;
    let mut mismatches = Vec::new();
    if let Some(cp) = cases_path {
        let raw_cases = fs::read_to_string(cp)
            .map_err(|e| format!("failed reading cases '{}': {}", cp.display(), e))?;
        let parsed_cases = parse_json(&raw_cases)?;
        let cases = match parsed_cases {
            JsonValue::Array(arr) => arr,
            _ => return Err("cases JSON must be an array".into()),
        };
        for (idx, case) in cases.iter().enumerate() {
            let mut args = Vec::new();
            if let Some(JsonValue::Array(arr)) = case.get("args") {
                for a in arr {
                    match a {
                        JsonValue::Int(n) => args.push(Value::Int(*n as i128)),
                        JsonValue::Bool(b) => args.push(Value::Bool(*b)),
                        other => return Err(format!("unsupported parity arg: {:?}", other)),
                    }
                }
            }
            let got = eval_call(&checked, fang_fn, args)?;
            let expected = case.get("expect").unwrap_or(&JsonValue::Null);
            let ok = match (&got, expected) {
                (Value::Int(a), JsonValue::Int(b)) => *a == *b as i128,
                (Value::Bool(a), JsonValue::Bool(b)) => *a == *b,
                _ => false,
            };
            if ok {
                passed += 1;
            } else {
                failed += 1;
                mismatches.push(JsonValue::obj(vec![
                    ("case_index", JsonValue::Int(idx as i64)),
                    ("expected", expected.clone()),
                    ("actual", JsonValue::Str(format!("{:?}", got))),
                ]));
            }
        }
    }

    let (emu_ok, emu_summary) = if emulate {
        let (binary_id, store_dir) = zword_import(cfg, binary)?;
        let session = pool.zword_session(cfg, &store_dir)?;
        let count = if fuzz_count > 0 { fuzz_count } else { 4 };
        run_differential_emulation(session, &binary_id, target, &checked, fang_fn, arity, count, 0xBEEF)?
    } else {
        (true, JsonValue::Null)
    };

    let ok = report.is_ok() && failed == 0 && emu_ok;
    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("smt_verified", JsonValue::Bool(report.is_ok())),
            ("proved_vcs", JsonValue::Int(report.proved as i64)),
            ("cases_passed", JsonValue::Int(passed)),
            ("cases_failed", JsonValue::Int(failed)),
            ("mismatches", JsonValue::Array(mismatches)),
            ("differential_emulation", emu_summary),
        ]),
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn re_parity(
    cfg: &ReConfig,
    binary: &Path,
    target: &str,
    fg_path: &Path,
    fang_fn: &str,
    cases_path: Option<&Path>,
    emulate: bool,
    fuzz_count: usize,
) -> Result<(bool, JsonValue), String> {
    let mut pool = PersistentRePool::new();
    re_parity_pooled(&mut pool, cfg, binary, target, fg_path, fang_fn, cases_path, emulate, fuzz_count)
}

/// One-shot reconstruction pipeline: inspect -> extract/lift -> verify -> certified build.
pub fn re_reconstruct_pooled(
    pool: &mut PersistentRePool,
    cfg: &ReConfig,
    binary: &Path,
    target: &str,
    out_dir: &Path,
) -> Result<(bool, JsonValue), String> {
    let _ = fs::create_dir_all(out_dir);
    let fg_path = out_dir.join("reconstructed.fg");
    let extracted = re_extract_pooled(pool, cfg, binary, target, Some(&fg_path))?;
    let (build_ok, build_rep) = build_verified(&fg_path, "rust", out_dir)?;
    Ok((
        build_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(build_ok)),
            ("fg_path", JsonValue::Str(fg_path.display().to_string().replace('\\', "/"))),
            ("extract", extracted),
            ("build", build_rep),
        ]),
    ))
}

pub fn re_rea_call_pooled(
    pool: &mut PersistentRePool,
    cfg: &ReConfig,
    tool_name: &str,
    tool_args: JsonValue,
) -> Result<JsonValue, String> {
    let session = pool.rea_session(cfg)?;
    session.call_tool(tool_name, tool_args)
}

pub fn re_rea_call(cfg: &ReConfig, tool_name: &str, tool_args: JsonValue) -> Result<JsonValue, String> {
    let mut pool = PersistentRePool::new();
    re_rea_call_pooled(&mut pool, cfg, tool_name, tool_args)
}

const EMBEDDED_KERNELS: &[(&str, &[u8], &str)] = &[
    (
        "blood_scheduler",
        include_bytes!("../fang_core/blood_scheduler.fg"),
        include_str!("../fang_core/blood_scheduler.cert.json"),
    ),
    (
        "ir_lifter_kernel",
        include_bytes!("../fang_core/ir_lifter_kernel.fg"),
        include_str!("../fang_core/ir_lifter_kernel.cert.json"),
    ),
    (
        "contract_oracle",
        include_bytes!("../fang_core/contract_oracle.fg"),
        include_str!("../fang_core/contract_oracle.cert.json"),
    ),
    (
        "patch_planner",
        include_bytes!("../fang_core/patch_planner.fg"),
        include_str!("../fang_core/patch_planner.cert.json"),
    ),
    (
        "actor_router",
        include_bytes!("../fang_core/actor_router.fg"),
        include_str!("../fang_core/actor_router.cert.json"),
    ),
    (
        "semver_graph",
        include_bytes!("../fang_core/semver_graph.fg"),
        include_str!("../fang_core/semver_graph.cert.json"),
    ),
    (
        "bfs_parent_kernel",
        include_bytes!("../fang_core/bfs_parent_kernel.fg"),
        include_str!("../fang_core/bfs_parent_kernel.cert.json"),
    ),
    (
        "cache_policy",
        include_bytes!("../fang_core/cache_policy.fg"),
        include_str!("../fang_core/cache_policy.cert.json"),
    ),
    (
        "sql_kernel",
        include_bytes!("../fang_core/sql_kernel.fg"),
        include_str!("../fang_core/sql_kernel.cert.json"),
    ),
    (
        "cache_pruner",
        include_bytes!("../fang_core/cache_pruner.fg"),
        include_str!("../fang_core/cache_pruner.cert.json"),
    ),
    (
        "codec_kernel",
        include_bytes!("../fang_core/codec_kernel.fg"),
        include_str!("../fang_core/codec_kernel.cert.json"),
    ),
    (
        "impact_kernel",
        include_bytes!("../fang_core/impact_kernel.fg"),
        include_str!("../fang_core/impact_kernel.cert.json"),
    ),
    (
        "archive_kernel",
        include_bytes!("../fang_core/archive_kernel.fg"),
        include_str!("../fang_core/archive_kernel.cert.json"),
    ),
    (
        "resilience_kernel",
        include_bytes!("../fang_core/resilience_kernel.fg"),
        include_str!("../fang_core/resilience_kernel.cert.json"),
    ),
    (
        "jwt_policy_kernel",
        include_bytes!("../fang_core/jwt_policy_kernel.fg"),
        include_str!("../fang_core/jwt_policy_kernel.cert.json"),
    ),
    (
        "decimal_kernel",
        include_bytes!("../fang_core/decimal_kernel.fg"),
        include_str!("../fang_core/decimal_kernel.cert.json"),
    ),
    (
        "binfmt_kernel",
        include_bytes!("../fang_core/binfmt_kernel.fg"),
        include_str!("../fang_core/binfmt_kernel.cert.json"),
    ),
    (
        "datastruct_kernel",
        include_bytes!("../fang_core/datastruct_kernel.fg"),
        include_str!("../fang_core/datastruct_kernel.cert.json"),
    ),
    (
        "schedule_kernel",
        include_bytes!("../fang_core/schedule_kernel.fg"),
        include_str!("../fang_core/schedule_kernel.cert.json"),
    ),
    (
        "wire_kernel",
        include_bytes!("../fang_core/wire_kernel.fg"),
        include_str!("../fang_core/wire_kernel.cert.json"),
    ),
    (
        "contract_advisor_kernel",
        include_bytes!("../fang_core/contract_advisor_kernel.fg"),
        include_str!("../fang_core/contract_advisor_kernel.cert.json"),
    ),
    (
        "crypto_kernel",
        include_bytes!("../fang_core/crypto_kernel.fg"),
        include_str!("../fang_core/crypto_kernel.cert.json"),
    ),
    (
        "crdt_kernel",
        include_bytes!("../fang_core/crdt_kernel.fg"),
        include_str!("../fang_core/crdt_kernel.cert.json"),
    ),
    (
        "workflow_kernel",
        include_bytes!("../fang_core/workflow_kernel.fg"),
        include_str!("../fang_core/workflow_kernel.cert.json"),
    ),
    (
        "scanner_kernel",
        include_bytes!("../fang_core/scanner_kernel.fg"),
        include_str!("../fang_core/scanner_kernel.cert.json"),
    ),
    (
        "policy_kernel",
        include_bytes!("../fang_core/policy_kernel.fg"),
        include_str!("../fang_core/policy_kernel.cert.json"),
    ),
];

/// Verifies all embedded Fang kernel certificates against embedded source bytes
/// without reading from the current working directory.
pub fn verify_embedded_kernels() -> (bool, usize, i64) {
    let mut all_valid = true;
    let mut total_vcs = 0i64;
    for (_name, fg_bytes, cert_raw) in EMBEDDED_KERNELS {
        let Ok(parsed) = parse_json(cert_raw) else {
            all_valid = false;
            continue;
        };
        let verified = parsed.get("verified").and_then(|v| v.as_bool()).unwrap_or(false);
        let failed = match parsed.get("failed_vcs") { Some(JsonValue::Int(n)) => *n, _ => -1 };
        let unknown = match parsed.get("unknown_vcs") { Some(JsonValue::Int(n)) => *n, _ => -1 };
        let proved = match parsed.get("proved_vcs") { Some(JsonValue::Int(n)) => *n, _ => 0 };
        let recorded_sha = parsed
            .get("files")
            .and_then(|v| match v {
                JsonValue::Array(arr) => arr.first(),
                _ => None,
            })
            .and_then(|f| f.get("sha256"))
            .and_then(|s| s.as_str());
        let actual_sha = fang::cert::sha256_hex(fg_bytes);
        if !verified || failed != 0 || unknown != 0 || proved <= 0 || recorded_sha != Some(actual_sha.as_str()) {
            all_valid = false;
        }
        total_vcs += proved;
    }
    (all_valid, EMBEDDED_KERNELS.len(), total_vcs)
}

pub fn doctor(cfg: &ReConfig) -> JsonValue {
    let zword_ver = Command::new(&cfg.zword_cmd)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let rustc_ver = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let wasm32_installed = Command::new("rustc")
        .args(["--print", "target-libdir", "--target", "wasm32-unknown-unknown"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| Path::new(String::from_utf8_lossy(&o.stdout).trim()).is_dir())
        .unwrap_or(false);
    let mcp_exists = Path::new(&cfg.zword_mcp_cmd).is_file();
    let store_exists = cfg.store_dir.as_deref().map(|p| Path::new(p).is_dir()).unwrap_or(false);
    let state_exists = cfg.state_dir.as_deref().map(|p| Path::new(p).is_dir()).unwrap_or(false);
    let rea_exists = cfg.rea_entry.as_deref().map(|p| Path::new(p).is_file()).unwrap_or(false);

    let (embedded_certs_valid, embedded_kernels, embedded_vcs) = verify_embedded_kernels();

    let gcache = crate::workspace::global_cache_dir()
        .display()
        .to_string()
        .replace('\\', "/");

    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(zword_ver.is_some() && rustc_ver.is_some() && embedded_certs_valid)),
        ("fang_blood_version", JsonValue::Str(env!("CARGO_PKG_VERSION").into())),
        ("fang_kernel_cert_valid", JsonValue::Bool(embedded_certs_valid)),
        ("embedded_kernels", JsonValue::Int(embedded_kernels as i64)),
        ("embedded_vcs", JsonValue::Int(embedded_vcs)),
        ("wasm32_target_installed", JsonValue::Bool(wasm32_installed)),
        ("global_cache_dir", JsonValue::Str(gcache)),
        ("rustc", rustc_ver.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
        ("zword", zword_ver.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
        ("zword_mcp_found", JsonValue::Bool(mcp_exists)),
        ("store_dir_exists", JsonValue::Bool(store_exists)),
        ("state_dir_exists", JsonValue::Bool(state_exists)),
        ("rea_entry_found", JsonValue::Bool(rea_exists)),
    ])
}
