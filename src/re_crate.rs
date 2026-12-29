use std::fs;
use std::path::Path;
use std::process::Command;

use fang::bindgen::generate_bindings;
use fang::cert::{generate_certificate, normalize_cert_path, sha256_hex};
use fang::json::JsonValue;
use fang::prover::SolverMode;
use fang::repair::repair_source;

use crate::ledger::{Ledger, LedgerEntry};
use crate::re_bridge::{re_extract_pooled, zword_import, ReConfig};
use crate::re_session::PersistentRePool;

/// Full Binary -> Standalone Verified Rust Crate pipeline:
/// extracts each target via persistent Zword session, lifts to Fang, auto-repairs
/// missing preconditions, proves with SMT, emits SHA-256 certs & safe Rust modules,
/// writes `Cargo.toml` + `src/lib.rs` + `ledger.json`, and compiles with `rustc --crate-type lib`.
pub fn generate_verified_crate(
    pool: &mut PersistentRePool,
    cfg: &ReConfig,
    binary: &Path,
    targets: &[String],
    out_dir: &Path,
) -> Result<(bool, JsonValue), String> {
    if targets.is_empty() {
        return Err("re-crate requires at least one target address or function name".into());
    }
    let (binary_id, _store_dir) = zword_import(cfg, binary)?;
    let fang_dir = out_dir.join("fang_core");
    let src_dir = out_dir.join("src");
    fs::create_dir_all(&fang_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&src_dir).map_err(|e| e.to_string())?;

    let mut ledger = Ledger::new(&binary_id);
    let mut mod_names = Vec::new();
    let mut results = Vec::new();
    let mut all_ok = true;

    for target in targets {
        let extracted = re_extract_pooled(pool, cfg, binary, target, None)?;
        let fn_name = extracted
            .get("fang_fn")
            .and_then(|v| v.as_str())
            .unwrap_or("re_fn")
            .to_string();
        let addr_s = extracted
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or("0x0")
            .to_string();
        let addr_u64 = u64::from_str_radix(addr_s.trim_start_matches("0x").trim_start_matches("0X"), 16)
            .unwrap_or(0);
        let raw_fg = extracted
            .get("fg_skeleton")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let repaired = repair_source(&raw_fg, SolverMode::Builtin);
        let fg_path = fang_dir.join(format!("{}.fg", fn_name));
        fs::write(&fg_path, &repaired.patched_source).map_err(|e| e.to_string())?;

        let (files, checked) = fang::check_file(&fg_path).map_err(|(_, diags)| {
            diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
        })?;
        let vrep = fang::verify_program(&checked, SolverMode::Builtin);
        let entry_ok = vrep.is_ok();
        all_ok &= entry_ok;

        let cert_json = generate_certificate(
            &normalize_cert_path(&fg_path.display().to_string()),
            &files,
            &checked,
            &vrep,
            SolverMode::Builtin,
        )
        .to_json();
        let cert_path = fang_dir.join(format!("{}.cert.json", fn_name));
        fs::write(&cert_path, &cert_json).map_err(|e| e.to_string())?;
        let cert_sha = sha256_hex(cert_json.as_bytes());

        let _ = generate_bindings(&checked, &fg_path, "rust", &src_dir)?;
        mod_names.push(fn_name.clone());

        let stage = if entry_ok { 4 } else { 1 };
        let _ = ledger.upsert(LedgerEntry {
            address: addr_u64,
            size: 1,
            name: fn_name.clone(),
            stage,
            fg_path: format!("fang_core/{}.fg", fn_name),
            cert_sha256: cert_sha,
        });

        results.push(JsonValue::obj(vec![
            ("module", JsonValue::Str(fn_name)),
            ("address", JsonValue::Str(addr_s)),
            ("verified", JsonValue::Bool(entry_ok)),
            ("proved_vcs", JsonValue::Int(vrep.proved as i64)),
        ]));
    }

    let mut lib_rs = String::from("#![forbid(unsafe_code)]\n\n");
    for m in &mod_names {
        lib_rs.push_str(&format!("pub mod {};\n", m));
    }
    let lib_path = src_dir.join("lib.rs");
    fs::write(&lib_path, &lib_rs).map_err(|e| e.to_string())?;

    let cargo_toml =
        "[package]\nname = \"reconstructed_core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n"
            .to_string();
    fs::write(out_dir.join("Cargo.toml"), cargo_toml).map_err(|e| e.to_string())?;
    let ledger_path = out_dir.join("ledger.json");
    ledger.save(&ledger_path)?;

    let rlib_out = out_dir.join("libreconstructed_core.rlib");
    let rustc_out = Command::new("rustc")
        .args([
            "--crate-type",
            "lib",
            "--edition=2021",
            "-D",
            "warnings",
            &lib_path.display().to_string(),
            "-o",
            &rlib_out.display().to_string(),
        ])
        .output()
        .map_err(|e| format!("failed to run rustc: {}", e))?;
    let compiled = rustc_out.status.success();
    all_ok &= compiled;
    let _ = fs::remove_file(&rlib_out);

    Ok((
        all_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("out_dir", JsonValue::Str(out_dir.display().to_string().replace('\\', "/"))),
            ("binary_id", JsonValue::Str(binary_id)),
            ("compiled_zero_warnings", JsonValue::Bool(compiled)),
            ("rustc_stderr", JsonValue::Str(String::from_utf8_lossy(&rustc_out.stderr).trim().to_string())),
            ("modules", JsonValue::Array(results)),
        ]),
    ))
}
