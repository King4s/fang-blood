use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use fang::json::JsonValue;

use crate::binfmt::shannon_entropy_x100;
use crate::verified_kernel::scanner_kernel;

#[derive(Debug, Clone)]
pub struct YaraRule {
    pub name: String,
    pub pattern: Vec<u8>,
    pub description: String,
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty()
        || !scanner_kernel::str_len_ok(needle.len() as u64)
        || needle.len() > haystack.len()
        || haystack.len() as u64 > scanner_kernel::MAX_SCAN_BYTES
    {
        return None;
    }
    let total = haystack.len() as u64;
    let max_off = haystack.len() - needle.len();
    for off in 0..=max_off {
        if scanner_kernel::scan_window_ok(total, off as u64, needle.len() as u64)
            && &haystack[off..off + needle.len()] == needle
        {
            return Some(off);
        }
    }
    None
}

/// Extracts printable ASCII and UTF-16LE strings guarded by `scanner_kernel`.
pub fn extract_strings(path: &Path, min_len: usize, limit: usize) -> Result<JsonValue, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed reading '{}': {}", path.display(), e))?;
    if bytes.len() as u64 > scanner_kernel::MAX_SCAN_BYTES {
        return Err("binary exceeds MAX_SCAN_BYTES".into());
    }
    let min_l = min_len.clamp(3, 64);
    let max_out = limit.clamp(1, 512);
    let mut ascii = Vec::new();
    let mut cur = Vec::new();
    for &b in &bytes {
        if (0x20..=0x7E).contains(&b) {
            if scanner_kernel::str_len_ok(cur.len() as u64) {
                cur.push(b);
            }
        } else {
            if cur.len() >= min_l && ascii.len() < max_out {
                ascii.push(String::from_utf8_lossy(&cur).to_string());
            }
            cur.clear();
        }
    }
    if cur.len() >= min_l && ascii.len() < max_out {
        ascii.push(String::from_utf8_lossy(&cur).to_string());
    }

    let mut utf16 = Vec::new();
    let mut wcur = Vec::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() && utf16.len() < max_out {
        if (0x20..=0x7E).contains(&bytes[i]) && bytes[i + 1] == 0 {
            if scanner_kernel::str_len_ok(wcur.len() as u64) {
                wcur.push(bytes[i]);
            }
            i += 2;
        } else {
            if wcur.len() >= min_l {
                utf16.push(String::from_utf8_lossy(&wcur).to_string());
            }
            wcur.clear();
            i += 1;
        }
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("ascii_count", JsonValue::Int(ascii.len() as i64)),
        ("utf16_count", JsonValue::Int(utf16.len() as i64)),
        ("ascii", JsonValue::Array(ascii.into_iter().map(JsonValue::Str).collect())),
        ("utf16", JsonValue::Array(utf16.into_iter().map(JsonValue::Str).collect())),
    ]))
}

/// Extracts imported DLL / shared-library names via safe printable suffix scan (zero panics).
pub fn extract_imports_safe(bytes: &[u8]) -> Vec<String> {
    let mut dlls = BTreeSet::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+') {
            if cur.len() < 128 {
                cur.push(b);
            }
        } else {
            if cur.len() >= 5 && cur.len() <= 64 {
                let s = String::from_utf8_lossy(&cur).to_string();
                let low = s.to_ascii_lowercase();
                if (low.ends_with(".dll") || low.ends_with(".so") || low.ends_with(".dylib"))
                    && s.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false)
                {
                    dlls.insert(s);
                }
            }
            cur.clear();
        }
        if dlls.len() >= 64 {
            break;
        }
    }
    dlls.into_iter().collect()
}

fn builtin_rules() -> Vec<YaraRule> {
    vec![
        YaraRule {
            name: "AES_SBOX".into(),
            pattern: vec![0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5],
            description: "Standard AES forward S-box prefix".into(),
        },
        YaraRule {
            name: "SHA256_IV_BE".into(),
            pattern: vec![0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85],
            description: "SHA-256 initial hash value (big-endian)".into(),
        },
        YaraRule {
            name: "SHA256_IV_LE".into(),
            pattern: vec![0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb],
            description: "SHA-256 initial hash value (little-endian)".into(),
        },
        YaraRule {
            name: "PE_DOS_STUB".into(),
            pattern: b"This program cannot be run in DOS mode".to_vec(),
            description: "Standard PE DOS header stub string".into(),
        },
    ]
}

/// Runs built-in and custom YARA-lite byte-pattern + entropy rules safely against a binary.
pub fn scan_yara_lite(path: &Path, custom_rules: &[YaraRule]) -> Result<JsonValue, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed reading '{}': {}", path.display(), e))?;
    if bytes.len() as u64 > scanner_kernel::MAX_SCAN_BYTES {
        return Err("binary exceeds MAX_SCAN_BYTES".into());
    }
    let mut rules = builtin_rules();
    for r in custom_rules {
        if scanner_kernel::scan_rule_count_ok((rules.len() + 1) as u64) {
            rules.push(r.clone());
        }
    }
    let mut matches = Vec::new();
    for r in &rules {
        if let Some(off) = find_bytes(&bytes, &r.pattern) {
            matches.push(JsonValue::obj(vec![
                ("rule", JsonValue::Str(r.name.clone())),
                ("offset", JsonValue::Int(off as i64)),
                ("description", JsonValue::Str(r.description.clone())),
            ]));
        }
    }
    let ent = shannon_entropy_x100(&bytes);
    if ent >= 720 {
        matches.push(JsonValue::obj(vec![
            ("rule", JsonValue::Str("HIGH_ENTROPY_PACKED".into())),
            ("offset", JsonValue::Int(0)),
            ("description", JsonValue::Str(format!("Whole-file Shannon entropy {} (>=7.20)", ent))),
        ]));
    }
    let imports = extract_imports_safe(&bytes);
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("path", JsonValue::Str(path.display().to_string().replace('\\', "/"))),
        ("size_bytes", JsonValue::Int(bytes.len() as i64)),
        ("entropy_x100", JsonValue::Int(ent as i64)),
        ("rules_checked", JsonValue::Int(rules.len() as i64)),
        ("match_count", JsonValue::Int(matches.len() as i64)),
        ("matches", JsonValue::Array(matches)),
        ("imports_detected", JsonValue::Array(imports.into_iter().map(JsonValue::Str).collect())),
    ]))
}
