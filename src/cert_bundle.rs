use std::fs;
use std::path::Path;

use fang::audit::audit_program;
use fang::audit_extra::scan_trojan_source;
use fang::cert::sha256_hex;
use fang::json::{parse_json, JsonValue};
use fang::prover::SolverMode;

use crate::crypto_merkle::MerkleTree;
use crate::workspace::discover_workspace_files;

const BUNDLE_SCHEMA: &str = "fang-blood.bundle-cert/v1";

/// Produces a tamper-evident SHA-256 attestation bundle covering every `.fg`
/// source file and every generated Rust binding in `root`.
pub fn generate_cert_bundle(root: &Path, out_path: &Path) -> Result<(bool, JsonValue), String> {
    let files = discover_workspace_files(root);
    let mut file_entries = Vec::new();
    let mut leaves: Vec<String> = Vec::new();
    let mut merkle_input = String::from(BUNDLE_SCHEMA);
    let mut all_ok = true;
    let mut total_vcs = 0i64;

    for fg in &files {
        let rel = fg
            .strip_prefix(root)
            .unwrap_or(fg)
            .display()
            .to_string()
            .replace('\\', "/");
        let bytes = fs::read(fg).map_err(|e| format!("failed reading '{}': {}", fg.display(), e))?;
        let src_sha = sha256_hex(&bytes);
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let trojan = scan_trojan_source(&[(rel.clone(), text)]);
        let trojan_clean = trojan.is_empty();

        let (verified, proved, strict_ok) = match fang::check_file(fg) {
            Ok((_, checked)) => {
                let vrep = fang::verify_program(&checked, SolverMode::Builtin);
                let aud = audit_program(&checked, SolverMode::Builtin);
                (vrep.is_ok(), vrep.proved as i64, aud.is_strict_clean())
            }
            Err(_) => (false, 0, false),
        };

        let stem = fg.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let gen_rs = root.join("src").join("generated").join(format!("{}.rs", stem));
        let gen_sha = if gen_rs.is_file() {
            fs::read(&gen_rs).ok().map(|b| sha256_hex(&b)).unwrap_or_default()
        } else {
            String::new()
        };

        all_ok &= verified && trojan_clean;
        total_vcs += proved;
        merkle_input.push_str(&format!("|{}|{}|{}", rel, src_sha, gen_sha));
        leaves.push(sha256_hex(format!("{}|{}|{}", rel, src_sha, gen_sha).as_bytes()));

        file_entries.push(JsonValue::obj(vec![
            ("path", JsonValue::Str(rel)),
            ("sha256", JsonValue::Str(src_sha)),
            ("generated_rust_sha256", JsonValue::Str(gen_sha)),
            ("verified", JsonValue::Bool(verified)),
            ("proved_vcs", JsonValue::Int(proved)),
            ("strict_ok", JsonValue::Bool(strict_ok)),
            ("trojan_clean", JsonValue::Bool(trojan_clean)),
        ]));
    }

    let tree = MerkleTree::from_leaves(&leaves);
    let merkle_root = tree.root_hex();
    for (idx, entry) in file_entries.iter_mut().enumerate() {
        if let JsonValue::Object(ref mut pairs) = entry {
            let proof_json: Vec<JsonValue> = tree
                .proof(idx)
                .unwrap_or_default()
                .into_iter()
                .map(|(h, right)| {
                    JsonValue::obj(vec![
                        ("hash", JsonValue::Str(h)),
                        ("right", JsonValue::Bool(right)),
                    ])
                })
                .collect();
            pairs.push(("merkle_proof".into(), JsonValue::Array(proof_json)));
        }
    }

    let bundle_sha256 = sha256_hex(merkle_input.as_bytes());
    let bundle = JsonValue::obj(vec![
        ("schema", JsonValue::Str(BUNDLE_SCHEMA.into())),
        ("ok", JsonValue::Bool(all_ok)),
        ("root", JsonValue::Str(root.display().to_string().replace('\\', "/"))),
        ("total_files", JsonValue::Int(files.len() as i64)),
        ("total_proved_vcs", JsonValue::Int(total_vcs)),
        ("bundle_sha256", JsonValue::Str(bundle_sha256)),
        ("merkle_root", JsonValue::Str(merkle_root)),
        ("files", JsonValue::Array(file_entries)),
    ]);

    if let Some(parent) = out_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(out_path, bundle.to_json())
        .map_err(|e| format!("failed to write bundle '{}': {}", out_path.display(), e))?;
    Ok((all_ok, bundle))
}

/// Offline tamper check verifying every source SHA-256, generated Rust SHA-256,
/// and the aggregate `bundle_sha256` against disk.
pub fn verify_cert_bundle(bundle_path: &Path) -> Result<(bool, JsonValue), String> {
    let raw = fs::read_to_string(bundle_path)
        .map_err(|e| format!("failed reading bundle '{}': {}", bundle_path.display(), e))?;
    let parsed = parse_json(&raw)?;
    let root_str = parsed.get("root").and_then(|v| v.as_str()).unwrap_or(".");
    let root = Path::new(root_str);
    let recorded_bundle = parsed.get("bundle_sha256").and_then(|v| v.as_str()).unwrap_or("");

    let mut mismatches = Vec::new();
    let mut merkle_input = String::from(BUNDLE_SCHEMA);

    if let Some(JsonValue::Array(files)) = parsed.get("files") {
        for f in files {
            let rel = f.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let exp_sha = f.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
            let exp_gen = f.get("generated_rust_sha256").and_then(|v| v.as_str()).unwrap_or("");
            let full = root.join(rel);
            let actual_sha = fs::read(&full)
                .map(|b| sha256_hex(&b))
                .unwrap_or_else(|_| "MISSING".into());
            if actual_sha != exp_sha {
                mismatches.push(JsonValue::Str(format!("source mismatch: {}", rel)));
            }
            let stem = Path::new(rel).file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let gen_rs = root.join("src").join("generated").join(format!("{}.rs", stem));
            let actual_gen = if !exp_gen.is_empty() {
                fs::read(&gen_rs).map(|b| sha256_hex(&b)).unwrap_or_else(|_| "MISSING".into())
            } else {
                String::new()
            };
            if actual_gen != exp_gen {
                mismatches.push(JsonValue::Str(format!("generated rust mismatch: {}", rel)));
            }
            merkle_input.push_str(&format!("|{}|{}|{}", rel, actual_sha, actual_gen));
        }
    }

    let actual_bundle = sha256_hex(merkle_input.as_bytes());
    if actual_bundle != recorded_bundle {
        mismatches.push(JsonValue::Str("bundle_sha256 mismatch".into()));
    }
    let valid = mismatches.is_empty();
    Ok((
        valid,
        JsonValue::obj(vec![
            ("valid", JsonValue::Bool(valid)),
            ("bundle_sha256", JsonValue::Str(actual_bundle)),
            ("mismatches", JsonValue::Array(mismatches)),
        ]),
    ))
}
