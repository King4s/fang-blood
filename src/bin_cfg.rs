use std::fs;
use std::path::Path;

use fang::cert::sha256_hex;
use fang::json::JsonValue;

use crate::binfmt::shannon_entropy_x100;

/// Scans x86-64 binary bytes offline for common function prologs and string xrefs.
pub fn scan_bin_cfg(path: &Path, limit: usize) -> Result<JsonValue, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed reading '{}': {}", path.display(), e))?;
    let max_out = limit.clamp(1, 256);
    let mut prologs = Vec::new();
    let patterns: &[(&str, &[u8])] = &[
        ("push_rbp_mov_rbp_rsp", &[0x55, 0x48, 0x89, 0xe5]),
        ("sub_rsp_imm8", &[0x48, 0x83, 0xec]),
        ("push_rbx_win64", &[0x40, 0x53, 0x48, 0x83, 0xec]),
        ("endbr64", &[0xf3, 0x0f, 0x1e, 0xfa]),
    ];

    for (i, win) in bytes.windows(5).enumerate() {
        if prologs.len() >= max_out {
            break;
        }
        for &(name, pat) in patterns {
            if win.len() >= pat.len() && &win[..pat.len()] == pat {
                prologs.push(JsonValue::obj(vec![
                    ("offset", JsonValue::Int(i as i64)),
                    ("kind", JsonValue::Str(name.into())),
                ]));
                break;
            }
        }
    }

    let mut string_refs = Vec::new();
    let mut cur = Vec::new();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if (0x20..=0x7E).contains(&b) {
            if cur.is_empty() {
                start = i;
            }
            if cur.len() < 80 {
                cur.push(b);
            }
        } else {
            if cur.len() >= 8 && string_refs.len() < 32 {
                string_refs.push(JsonValue::obj(vec![
                    ("offset", JsonValue::Int(start as i64)),
                    ("text", JsonValue::Str(String::from_utf8_lossy(&cur).to_string())),
                ]));
            }
            cur.clear();
        }
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("path", JsonValue::Str(path.display().to_string().replace('\\', "/"))),
        ("size_bytes", JsonValue::Int(bytes.len() as i64)),
        ("prolog_count", JsonValue::Int(prologs.len() as i64)),
        ("prologs", JsonValue::Array(prologs)),
        ("string_refs", JsonValue::Array(string_refs)),
    ]))
}

/// Non-destructive in-memory patch simulator returning SHA-256 and entropy deltas without modifying disk.
pub fn simulate_patch(path: &Path, offset: usize, patch_bytes: &[u8]) -> Result<JsonValue, String> {
    let orig = fs::read(path).map_err(|e| format!("failed reading '{}': {}", path.display(), e))?;
    if offset.checked_add(patch_bytes.len()).map(|end| end > orig.len()).unwrap_or(true) {
        return Err("patch range out of bounds".into());
    }
    let old_sha = sha256_hex(&orig);
    let old_ent = shannon_entropy_x100(&orig) as i64;
    let mut patched = orig;
    patched[offset..offset + patch_bytes.len()].copy_from_slice(patch_bytes);
    let new_sha = sha256_hex(&patched);
    let new_ent = shannon_entropy_x100(&patched) as i64;

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("non_destructive", JsonValue::Bool(true)),
        ("offset", JsonValue::Int(offset as i64)),
        ("patched_len", JsonValue::Int(patch_bytes.len() as i64)),
        ("old_sha256", JsonValue::Str(old_sha)),
        ("new_sha256", JsonValue::Str(new_sha)),
        ("entropy_delta_x100", JsonValue::Int(new_ent - old_ent)),
    ]))
}
