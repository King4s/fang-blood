use std::fs;
use std::path::Path;

use fang::audit::audit_program;
use fang::bindgen::generate_bindings;
use fang::cert::{generate_certificate, verify_certificate};
use fang::json::JsonValue;
use fang::prover::SolverMode;

pub fn build_verified(
    entry: &Path,
    target: &str,
    out_dir: &Path,
) -> Result<(bool, JsonValue), String> {
    let (files, checked) = fang::check_file(entry).map_err(|(_, diags)| {
        diags
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    let report = fang::verify_program(&checked, SolverMode::Builtin);
    if !report.is_ok() {
        return Ok((
            false,
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(false)),
                ("error", JsonValue::Str("verification failed; refusing to emit artifacts".into())),
                ("proved_vcs", JsonValue::Int(report.proved as i64)),
                ("failed_vcs", JsonValue::Int(report.failed as i64)),
                ("unknown_vcs", JsonValue::Int(report.unknown as i64)),
            ]),
        ));
    }

    let audit = audit_program(&checked, SolverMode::Builtin);
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output dir '{}': {}", out_dir.display(), e))?;
    let stem = entry
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("module");

    let entry_norm = fang::cert::normalize_cert_path(&entry.display().to_string());
    let cert_val = generate_certificate(&entry_norm, &files, &checked, &report, SolverMode::Builtin);
    let cert_json = cert_val.to_json();
    let cert_verify = verify_certificate(&cert_json)?;
    let cert_valid = cert_verify
        .get("valid")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let cert_path = out_dir.join(format!("{}.cert.json", stem));
    fs::write(&cert_path, &cert_json)
        .map_err(|e| format!("failed to write certificate: {}", e))?;

    let langs: Vec<&str> = if target == "all" {
        vec!["rust", "ts", "js", "c", "python", "go", "schema"]
    } else if target == "wasm" {
        vec!["ts"]
    } else {
        vec![target]
    };

    let mut artifacts: Vec<JsonValue> = Vec::new();
    for lang in langs {
        let lang_dir = if target == "all" {
            out_dir.join(lang)
        } else {
            out_dir.to_path_buf()
        };
        let emitted = generate_bindings(&checked, entry, lang, &lang_dir)?;
        for path in emitted {
            artifacts.push(JsonValue::Str(path.display().to_string().replace('\\', "/")));
        }
    }

    let ok = cert_valid && report.is_ok();
    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("proved_vcs", JsonValue::Int(report.proved as i64)),
            ("total_vcs", JsonValue::Int(report.total_vcs as i64)),
            ("audit_clean", JsonValue::Bool(audit.is_clean())),
            ("audit_strict_ok", JsonValue::Bool(audit.is_strict_clean())),
            ("cert_valid", JsonValue::Bool(cert_valid)),
            ("cert_path", JsonValue::Str(cert_path.display().to_string().replace('\\', "/"))),
            ("artifacts", JsonValue::Array(artifacts)),
        ]),
    ))
}

/// Emits native binaries (`exe`), C libraries (`staticlib`, `cdylib`), or size-optimized
/// WebAssembly (`wasm-opt`) from SMT-verified Fang source.
pub fn build_emit(entry: &Path, emit: &str, out_dir: &Path) -> Result<(bool, JsonValue), String> {
    let (_files, checked) = fang::check_file(entry).map_err(|(_, diags)| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let report = fang::verify_program(&checked, SolverMode::Builtin);
    if !report.is_ok() {
        return Ok((
            false,
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(false)),
                ("error", JsonValue::Str("verification failed; refusing to emit artifact".into())),
            ]),
        ));
    }
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let stem = entry.file_stem().and_then(|s| s.to_str()).unwrap_or("module");
    let emitted = generate_bindings(&checked, entry, "rust", out_dir)?;
    let rs_path = emitted
        .into_iter()
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"))
        .ok_or("failed to emit intermediate Rust module")?;

    let (crate_type, out_name, extra_args): (&str, String, Vec<&str>) = match emit {
        "exe" => ("bin", format!("{}{}", stem, if cfg!(windows) { ".exe" } else { "" }), vec![]),
        "staticlib" => ("staticlib", format!("lib{}.a", stem), vec![]),
        "cdylib" => ("cdylib", format!("{}.{}", stem, if cfg!(windows) { "dll" } else if cfg!(target_os = "macos") { "dylib" } else { "so" }), vec![]),
        "wasm-opt" => ("cdylib", format!("{}.opt.wasm", stem), vec!["--target", "wasm32-unknown-unknown", "-C", "opt-level=z", "-C", "lto=yes"]),
        other => return Err(format!("unsupported --emit '{}'; use exe|staticlib|cdylib|wasm-opt", other)),
    };

    let out_path = out_dir.join(&out_name);
    let mut cmd = std::process::Command::new("rustc");
    cmd.args(["--crate-type", crate_type, "--edition=2021"]);
    cmd.args(&extra_args);
    cmd.args([&rs_path.display().to_string(), "-o", &out_path.display().to_string()]);
    let output = cmd.output().map_err(|e| format!("failed to run rustc: {}", e))?;

    if !output.status.success() && emit == "wasm-opt" {
        // Clean fallback to Fang's direct zero-rustc WASM emission if wasm-ld/target is absent.
        let (fb_ok, mut fb_rep) = build_verified(entry, "wasm", out_dir)?;
        if let JsonValue::Object(entries) = &mut fb_rep {
            entries.push(("emit_fallback".into(), JsonValue::Str("fang_direct_wasm".into())));
            entries.push(("rustc_stderr".into(), JsonValue::Str(String::from_utf8_lossy(&output.stderr).trim().to_string())));
        }
        return Ok((fb_ok, fb_rep));
    }
    if !output.status.success() {
        return Ok((
            false,
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(false)),
                ("emit", JsonValue::Str(emit.into())),
                ("rustc_stderr", JsonValue::Str(String::from_utf8_lossy(&output.stderr).trim().to_string())),
            ]),
        ));
    }

    let bytes = fs::read(&out_path).unwrap_or_default();
    let rle_bytes = crate::std_batteries::rle_compress(&bytes).len();
    Ok((
        true,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("emit", JsonValue::Str(emit.into())),
            ("artifact", JsonValue::Str(out_path.display().to_string().replace('\\', "/"))),
            ("artifact_bytes", JsonValue::Int(bytes.len() as i64)),
            ("rle_compressed_bytes", JsonValue::Int(rle_bytes as i64)),
            ("proved_vcs", JsonValue::Int(report.proved as i64)),
        ]),
    ))
}

pub fn scaffold_project(dir: &Path, name: &str) -> Result<JsonValue, String> {
    let safe_name: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    let module_name = if safe_name.is_empty() {
        "app_core".to_string()
    } else {
        safe_name
    };
    let core_dir = dir.join("fang_core");
    let scen_dir = dir.join("scenarios");
    fs::create_dir_all(&core_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&scen_dir).map_err(|e| e.to_string())?;

    let fg_path = core_dir.join(format!("{}.fg", module_name));
    let fg_src = "// Verified core generated by `fang-blood new`.\n\n\
        #[pure]\n#[total]\n#[no_alloc]\n#[no_recursion]\n\
        pub fn bounded_add(a: u64, b: u64, max_val: u64) -> u64\n\
            requires { a <= max_val && b <= max_val }\n\
            ensures { result >= a && result <= max_val }\n\
        {\n\
            if b <= max_val - a { a + b } else { max_val }\n\
        }\n\n\
        #[test]\nfn test_bounded_add() {\n\
            assert_eq!(bounded_add(10, 20, 100), 30);\n\
            assert_eq!(bounded_add(90, 20, 100), 100);\n\
        }\n\n\
        #[prop_test]\nfn prop_bounded_add(a: u64, b: u64) {\n\
            let x: u64 = a % 1001;\n\
            let y: u64 = b % 1001;\n\
            let res: u64 = bounded_add(x, y, 1000);\n\
            assert!(res >= x && res <= 1000);\n\
        }\n".to_string();
    fs::write(&fg_path, fg_src).map_err(|e| e.to_string())?;

    let scen_path = scen_dir.join("smoke.blood.json");
    let scen_src = "{\n  \"name\": \"smoke\",\n  \"steps\": [\n    { \"op\": \"fs_write\", \"path\": \"state.txt\", \"content\": \"ready\" },\n    { \"op\": \"fs_assert\", \"path\": \"state.txt\", \"equals\": \"ready\" },\n    { \"op\": \"race\", \"tasks\": [{ \"name\": \"a\", \"duration_ms\": 40 }, { \"name\": \"b\", \"duration_ms\": 10 }], \"expect_winner\": \"b\" },\n    { \"op\": \"fang_call\", \"fn\": \"bounded_add\", \"args\": [90, 20, 100], \"expect\": 100 }\n  ]\n}\n";
    fs::write(&scen_path, scen_src).map_err(|e| e.to_string())?;

    let readme_path = dir.join("README.md");
    let readme = format!(
        "# {0}\n\nVerified Fang-Blood project.\n\n```sh\n\
        fang-blood test fang_core/{0}.fg --changed --format json\n\
        fang-blood sim scenarios/smoke.blood.json --fg fang_core/{0}.fg --format json\n\
        fang-blood build fang_core/{0}.fg --target rust -o dist\n\
        ```\n",
        module_name
    );
    fs::write(&readme_path, readme).map_err(|e| e.to_string())?;

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("dir", JsonValue::Str(dir.display().to_string().replace('\\', "/"))),
        ("module", JsonValue::Str(module_name)),
        (
            "files",
            JsonValue::Array(vec![
                JsonValue::Str(fg_path.display().to_string().replace('\\', "/")),
                JsonValue::Str(scen_path.display().to_string().replace('\\', "/")),
                JsonValue::Str(readme_path.display().to_string().replace('\\', "/")),
            ]),
        ),
    ]))
}
