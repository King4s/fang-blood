use std::fs;
use std::path::Path;

use fang::cert::sha256_hex;
use fang::json::{parse_json, JsonValue};

use crate::embedded_kernels::EMBEDDED_KERNELS;

/// Generates a CycloneDX v1.5 JSON SBOM covering the crate and all 37 embedded certified Fang kernels.
pub fn generate_cyclonedx_sbom(out_path: Option<&Path>) -> Result<JsonValue, String> {
    let mut components = Vec::new();
    let mut total_vcs = 0i64;
    for (name, fg_bytes, cert_raw) in EMBEDDED_KERNELS {
        let sha = sha256_hex(fg_bytes);
        let proved = parse_json(cert_raw)
            .ok()
            .and_then(|c| match c.get("proved_vcs") { Some(JsonValue::Int(n)) => Some(*n), _ => None })
            .unwrap_or(0);
        total_vcs += proved;
        components.push(JsonValue::obj(vec![
            ("type", JsonValue::Str("library".into())),
            ("name", JsonValue::Str(format!("fang_core/{}", name))),
            ("version", JsonValue::Str(env!("CARGO_PKG_VERSION").into())),
            ("purl", JsonValue::Str(format!("pkg:generic/fang-core-{}@{}", name, env!("CARGO_PKG_VERSION")))),
            ("hashes", JsonValue::Array(vec![JsonValue::obj(vec![
                ("alg", JsonValue::Str("SHA-256".into())),
                ("content", JsonValue::Str(sha)),
            ])])),
            ("properties", JsonValue::Array(vec![
                JsonValue::obj(vec![("name", JsonValue::Str("fang:proved_vcs".into())), ("value", JsonValue::Str(proved.to_string()))]),
                JsonValue::obj(vec![("name", JsonValue::Str("fang:audit_strict".into())), ("value", JsonValue::Str("true".into()))]),
            ])),
        ]));
    }

    let sbom = JsonValue::obj(vec![
        ("bomFormat", JsonValue::Str("CycloneDX".into())),
        ("specVersion", JsonValue::Str("1.5".into())),
        ("version", JsonValue::Int(1)),
        ("metadata", JsonValue::obj(vec![
            ("component", JsonValue::obj(vec![
                ("type", JsonValue::Str("application".into())),
                ("name", JsonValue::Str("fang-blood".into())),
                ("version", JsonValue::Str(env!("CARGO_PKG_VERSION").into())),
                ("licenses", JsonValue::Array(vec![JsonValue::obj(vec![
                    ("license", JsonValue::obj(vec![("id", JsonValue::Str("Apache-2.0".into()))])),
                ])])),
            ])),
        ])),
        ("properties", JsonValue::Array(vec![
            JsonValue::obj(vec![("name", JsonValue::Str("fang:total_kernels".into())), ("value", JsonValue::Str(EMBEDDED_KERNELS.len().to_string()))]),
            JsonValue::obj(vec![("name", JsonValue::Str("fang:total_proved_vcs".into())), ("value", JsonValue::Str(total_vcs.to_string()))]),
            JsonValue::obj(vec![("name", JsonValue::Str("cargo:external_crates".into())), ("value", JsonValue::Str("0".into()))]),
        ])),
        ("components", JsonValue::Array(components)),
    ]);

    if let Some(p) = out_path {
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(p, sbom.to_json()).map_err(|e| format!("failed writing SBOM '{}': {}", p.display(), e))?;
    }
    Ok(sbom)
}
