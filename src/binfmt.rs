use std::fs;
use std::path::Path;

use fang::cert::sha256_hex;
use fang::json::JsonValue;

use crate::verified_kernel::binfmt_kernel;

fn rd_u16_le(b: &[u8], off: usize) -> Option<u16> {
    if !binfmt_kernel::bin_slice_in_bounds(b.len() as u64, off as u64, 2) {
        return None;
    }
    Some(u16::from_le_bytes([b[off], b[off + 1]]))
}

fn rd_u32_le(b: &[u8], off: usize) -> Option<u32> {
    if !binfmt_kernel::bin_slice_in_bounds(b.len() as u64, off as u64, 4) {
        return None;
    }
    Some(u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]))
}

fn rd_u64_le(b: &[u8], off: usize) -> Option<u64> {
    if !binfmt_kernel::bin_slice_in_bounds(b.len() as u64, off as u64, 8) {
        return None;
    }
    Some(u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ]))
}

/// Computes Shannon entropy (0.00..=8.00) scaled by 100 (`0..=800`).
pub fn shannon_entropy_x100(data: &[u8]) -> u64 {
    if data.is_empty() {
        return 0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let n = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / n;
            ent -= p * p.log2();
        }
    }
    (ent * 100.0).round().clamp(0.0, 800.0) as u64
}

fn section_json(name: String, offset: usize, size: usize, bytes: &[u8]) -> JsonValue {
    let slice = if binfmt_kernel::bin_slice_in_bounds(bytes.len() as u64, offset as u64, size as u64) {
        &bytes[offset..offset + size]
    } else {
        &[]
    };
    let ent_x100 = shannon_entropy_x100(slice);
    let packed = binfmt_kernel::entropy_is_packed(ent_x100);
    JsonValue::obj(vec![
        ("name", JsonValue::Str(name)),
        ("offset", JsonValue::Int(offset as i64)),
        ("size", JsonValue::Int(size as i64)),
        ("entropy_x100", JsonValue::Int(ent_x100 as i64)),
        ("packed_suspect", JsonValue::Bool(packed)),
        ("sha256", JsonValue::Str(sha256_hex(slice))),
    ])
}

fn parse_pe(bytes: &[u8]) -> Option<(String, String, Vec<JsonValue>)> {
    let pe_off = rd_u32_le(bytes, 0x3C)? as usize;
    if !binfmt_kernel::bin_slice_in_bounds(bytes.len() as u64, pe_off as u64, 24) {
        return None;
    }
    if &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let machine = rd_u16_le(bytes, pe_off + 4)?;
    let arch = match machine {
        0x8664 => "x86_64",
        0x014c => "x86",
        0xaa64 => "aarch64",
        _ => "unknown",
    }
    .to_string();
    let num_sec = rd_u16_le(bytes, pe_off + 6)? as u64;
    let opt_sz = rd_u16_le(bytes, pe_off + 20)? as usize;
    let entry_rva = rd_u32_le(bytes, pe_off + 24 + 16).unwrap_or(0);
    let sec_off = pe_off + 24 + opt_sz;
    let mut secs = Vec::new();
    if binfmt_kernel::bin_section_count_ok(num_sec) {
        for i in 0..num_sec as usize {
            let base = sec_off + i * 40;
            if !binfmt_kernel::bin_slice_in_bounds(bytes.len() as u64, base as u64, 40) {
                break;
            }
            let name_end = bytes[base..base + 8].iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&bytes[base..base + name_end]).to_string();
            let raw_sz = rd_u32_le(bytes, base + 16).unwrap_or(0) as usize;
            let raw_ptr = rd_u32_le(bytes, base + 20).unwrap_or(0) as usize;
            secs.push(section_json(name, raw_ptr, raw_sz, bytes));
        }
    }
    Some((arch, format!("0x{:x}", entry_rva), secs))
}

fn parse_elf(bytes: &[u8]) -> Option<(String, String, Vec<JsonValue>)> {
    if bytes.len() < 52 {
        return None;
    }
    let class = bytes[4];
    let machine = rd_u16_le(bytes, 18).unwrap_or(0);
    let arch = match machine {
        0x3e => "x86_64",
        0x03 => "x86",
        0xb7 => "aarch64",
        _ => "unknown",
    }
    .to_string();
    let entry = if class == 2 {
        rd_u64_le(bytes, 24).unwrap_or(0)
    } else {
        rd_u32_le(bytes, 24).unwrap_or(0) as u64
    };
    let mut secs = Vec::new();
    if class == 2 && bytes.len() >= 64 {
        let sh_off = rd_u64_le(bytes, 40).unwrap_or(0) as usize;
        let sh_ent = rd_u16_le(bytes, 58).unwrap_or(0) as usize;
        let sh_num = rd_u16_le(bytes, 60).unwrap_or(0) as u64;
        if sh_ent >= 64 && binfmt_kernel::bin_section_count_ok(sh_num) {
            for i in 0..sh_num as usize {
                let base = sh_off + i * sh_ent;
                if !binfmt_kernel::bin_slice_in_bounds(bytes.len() as u64, base as u64, 64) {
                    break;
                }
                let s_off = rd_u64_le(bytes, base + 24).unwrap_or(0) as usize;
                let s_sz = rd_u64_le(bytes, base + 32).unwrap_or(0) as usize;
                if s_sz > 0 && s_off < bytes.len() {
                    secs.push(section_json(format!("sec_{}", i), s_off, s_sz, bytes));
                }
            }
        }
    }
    Some((arch, format!("0x{:x}", entry), secs))
}

fn parse_wasm(bytes: &[u8]) -> (String, String, Vec<JsonValue>) {
    let mut secs = Vec::new();
    let mut off = 8usize;
    while off + 2 <= bytes.len() && secs.len() < binfmt_kernel::MAX_SECTIONS as usize {
        let sec_id = bytes[off];
        off += 1;
        let mut sz = 0usize;
        let mut shift = 0u32;
        while off < bytes.len() && shift <= 28 {
            let b = bytes[off];
            off += 1;
            sz |= ((b & 0x7F) as usize) << shift;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        let name = match sec_id {
            0 => "custom", 1 => "type", 2 => "import", 3 => "function",
            4 => "table", 5 => "memory", 6 => "global", 7 => "export",
            10 => "code", 11 => "data", _ => "other",
        };
        secs.push(section_json(name.to_string(), off, sz, bytes));
        off = off.saturating_add(sz);
    }
    ("wasm32".into(), "0x0".into(), secs)
}

/// Offline zero-dependency binary format & entropy inspector (`PE`/`ELF`/`Mach-O`/`WASM`).
pub fn inspect_binary_offline(path: &Path) -> Result<JsonValue, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed reading '{}': {}", path.display(), e))?;
    if bytes.len() as u64 > binfmt_kernel::MAX_BIN_SIZE {
        return Err("binary exceeds binfmt_kernel::MAX_BIN_SIZE".into());
    }
    let whole_ent = shannon_entropy_x100(&bytes);
    let whole_sha = sha256_hex(&bytes);

    let (format, arch, entry, sections) = if bytes.len() >= 2 && &bytes[0..2] == b"MZ" {
        let (a, e, s) = parse_pe(&bytes).unwrap_or(("unknown".into(), "0x0".into(), Vec::new()));
        ("PE", a, e, s)
    } else if bytes.len() >= 4 && &bytes[0..4] == b"\x7fELF" {
        let (a, e, s) = parse_elf(&bytes).unwrap_or(("unknown".into(), "0x0".into(), Vec::new()));
        ("ELF", a, e, s)
    } else if bytes.len() >= 4 && &bytes[0..4] == b"\x00asm" {
        let (a, e, s) = parse_wasm(&bytes);
        ("WASM", a, e, s)
    } else if bytes.len() >= 4 && matches!(&bytes[0..4], b"\xcf\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf") {
        ("Mach-O", "arm64/x86_64".into(), "0x0".into(), Vec::new())
    } else {
        ("unknown", "unknown".into(), "0x0".into(), Vec::new())
    };

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("path", JsonValue::Str(path.display().to_string().replace('\\', "/"))),
        ("format", JsonValue::Str(format.into())),
        ("arch", JsonValue::Str(arch)),
        ("entry", JsonValue::Str(entry)),
        ("size_bytes", JsonValue::Int(bytes.len() as i64)),
        ("sha256", JsonValue::Str(whole_sha)),
        ("entropy_x100", JsonValue::Int(whole_ent as i64)),
        ("packed_suspect", JsonValue::Bool(binfmt_kernel::entropy_is_packed(whole_ent))),
        ("section_count", JsonValue::Int(sections.len() as i64)),
        ("sections", JsonValue::Array(sections)),
    ]))
}
