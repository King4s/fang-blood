use std::fs;
use std::path::Path;
use std::process::Command;

use fang::bindgen::generate_bindings;
use fang::json::JsonValue;
use fang::prover::SolverMode;

use crate::fbg_effects::{check_fbg_effects, strip_effect_blocks};
use crate::fbg_lang::parse_fbg;
use crate::fbg_v4::expand_fbg_imports;
use crate::verified_kernel::fbg_codegen_kernel;

/// Compiles a `.fbg` application (algebraic effects + services + layers + verified Fang functions)
/// into standalone safe Rust (`emit = "rust"`) or a native executable (`emit = "exe"`).
pub fn compile_fbg_to_native(fbg_path: &Path, emit: &str, out_dir: &Path) -> Result<(bool, JsonValue), String> {
    let raw = fs::read_to_string(fbg_path)
        .map_err(|e| format!("failed reading '{}': {}", fbg_path.display(), e))?;
    let base_dir = fbg_path.parent().unwrap_or_else(|| Path::new("."));
    let expanded = expand_fbg_imports(&raw, base_dir)?;
    let (eff_ok, eff_rep) = check_fbg_effects(&expanded)?;
    if !eff_ok {
        return Ok((false, JsonValue::obj(vec![
            ("ok", JsonValue::Bool(false)),
            ("stage", JsonValue::Str("effect_check".into())),
            ("effects", eff_rep),
        ])));
    }
    let (_effects, no_effects_src) = strip_effect_blocks(&expanded);
    let parsed = parse_fbg(&no_effects_src)?;

    if !fbg_codegen_kernel::fbg_services_ok(parsed.services.len() as u64)
        || !fbg_codegen_kernel::fbg_layers_ok(parsed.layers.len() as u64)
    {
        return Err("service/layer count exceeds fbg_codegen_kernel limits".into());
    }
    let missing = fbg_codegen_kernel::fbg_missing_bindings(
        parsed.services.len().min(256) as u64,
        parsed.layers.len().min(256) as u64,
    );
    if !fbg_codegen_kernel::fbg_di_complete(
        parsed.services.len() as u64,
        parsed.layers.len() as u64,
    ) {
        return Err(format!("incomplete DI bindings: {} service(s) missing layer", missing));
    }

    let checked = fang::check_source(&parsed.fang_source).map_err(|diags| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let vrep = fang::verify_program(&checked, SolverMode::Builtin);
    if !vrep.is_ok() {
        return Ok((false, JsonValue::obj(vec![
            ("ok", JsonValue::Bool(false)),
            ("stage", JsonValue::Str("smt_verify".into())),
            ("failed_vcs", JsonValue::Int(vrep.failed as i64)),
            ("unknown_vcs", JsonValue::Int(vrep.unknown as i64)),
        ])));
    }

    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let stem = fbg_path.file_stem().and_then(|s| s.to_str()).unwrap_or("fbg_app");
    let core_dir = out_dir.join("core_gen");
    fs::create_dir_all(&core_dir).map_err(|e| e.to_string())?;
    let gen_files = generate_bindings(&checked, fbg_path, "rust", &core_dir)?;
    let core_rs = gen_files
        .first()
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default();

    let mut svc_code = String::new();
    for svc in &parsed.services {
        svc_code.push_str(&format!("pub trait {}Service {{ fn describe(&self) -> &'static str; }}\n", svc));
    }
    for (lname, layer) in &parsed.layers {
        let safe_name: String = lname.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        svc_code.push_str(&format!(
            "#[allow(non_camel_case_types)]\npub struct {};\nimpl {}Service for {} {{ fn describe(&self) -> &'static str {{ \"{}\" }} }}\n",
            safe_name, layer.service_name, safe_name, lname
        ));
    }

    let summary_json = format!(
        "{{\"ok\":true,\"compiled_from\":\"{}\",\"proved_vcs\":{},\"services\":{},\"layers\":{}}}",
        stem,
        vrep.proved,
        parsed.services.len(),
        parsed.layers.len()
    );
    let main_rs = format!(
        "#![forbid(unsafe_code)]\n\
         // Compiled from `{}` by fang-blood v{} (proved VCs: {})\n\n\
         #[allow(dead_code, unused_parens)]\nmod core_logic {{\n{}\n}}\n\n\
         {}\n\
         fn main() {{\n\
             println!(\"{{}}\", r#\"{}\"#);\n\
         }}\n",
        stem,
        env!("CARGO_PKG_VERSION"),
        vrep.proved,
        core_rs,
        svc_code,
        summary_json
    );

    let rs_path = out_dir.join(format!("{}.rs", stem));
    fs::write(&rs_path, &main_rs).map_err(|e| e.to_string())?;

    if emit != "exe" {
        return Ok((true, JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("emit", JsonValue::Str("rust".into())),
            ("rust_path", JsonValue::Str(rs_path.display().to_string().replace('\\', "/"))),
            ("proved_vcs", JsonValue::Int(vrep.proved as i64)),
            ("services", JsonValue::Int(parsed.services.len() as i64)),
            ("layers", JsonValue::Int(parsed.layers.len() as i64)),
        ])));
    }

    let exe_name = if cfg!(windows) { format!("{}.exe", stem) } else { stem.to_string() };
    let exe_path = out_dir.join(&exe_name);
    let comp = Command::new("rustc")
        .args(["-O", "-o", &exe_path.display().to_string(), &rs_path.display().to_string()])
        .output()
        .map_err(|e| format!("failed invoking rustc: {}", e))?;
    if !comp.status.success() {
        return Err(format!("rustc failed: {}", String::from_utf8_lossy(&comp.stderr)));
    }
    let run_out = Command::new(&exe_path)
        .output()
        .map_err(|e| format!("failed running compiled exe: {}", e))?;
    let stdout = String::from_utf8_lossy(&run_out.stdout).trim().to_string();
    let ok = run_out.status.success();
    Ok((ok, JsonValue::obj(vec![
        ("ok", JsonValue::Bool(ok)),
        ("emit", JsonValue::Str("exe".into())),
        ("rust_path", JsonValue::Str(rs_path.display().to_string().replace('\\', "/"))),
        ("exe_path", JsonValue::Str(exe_path.display().to_string().replace('\\', "/"))),
        ("proved_vcs", JsonValue::Int(vrep.proved as i64)),
        ("stdout", JsonValue::Str(stdout)),
    ])))
}
