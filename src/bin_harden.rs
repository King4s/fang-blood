use std::fs;
use std::path::Path;

use fang::json::JsonValue;

/// Offline PE/ELF security hardening auditor returning a 0–100 score and flag breakdown.
pub fn audit_binary_hardening(path: &Path) -> Result<JsonValue, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed reading '{}': {}", path.display(), e))?;
    let mut format = "unknown";
    let mut aslr_pie = false;
    let mut nx_dep = false;
    let mut cfg_or_relro = false;
    let mut stack_guard = false;

    if bytes.len() >= 0x40 && &bytes[0..2] == b"MZ" {
        format = "PE";
        let pe_off = u32::from_le_bytes(bytes[0x3C..0x40].try_into().unwrap_or([0; 4])) as usize;
        if pe_off + 24 + 72 <= bytes.len() && &bytes[pe_off..pe_off + 4] == b"PE\0\0" {
            let opt = pe_off + 24;
            let magic = u16::from_le_bytes([bytes[opt], bytes[opt + 1]]);
            let dll_chars_off = if magic == 0x20b || magic == 0x10b { opt + 70 } else { 0 };
            if dll_chars_off > 0 && dll_chars_off + 2 <= bytes.len() {
                let dc = u16::from_le_bytes([bytes[dll_chars_off], bytes[dll_chars_off + 1]]);
                aslr_pie = (dc & 0x0040) != 0;       // DYNAMIC_BASE
                nx_dep = (dc & 0x0100) != 0;         // NX_COMPAT
                cfg_or_relro = (dc & 0x4000) != 0;   // GUARD_CF
                stack_guard = (dc & 0x0020) != 0 || bytes.windows(16).any(|w| w == b"__security_check");
            }
        }
    } else if bytes.len() >= 64 && &bytes[0..4] == b"\x7fELF" {
        format = "ELF";
        let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
        aslr_pie = e_type == 3; // ET_DYN
        let ph_off = u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8])) as usize;
        let ph_ent = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
        let ph_num = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
        for i in 0..ph_num {
            let base = ph_off + i * ph_ent;
            if base + 8 > bytes.len() { break; }
            let p_type = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap_or([0; 4]));
            let p_flags = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap_or([0; 4]));
            if p_type == 0x6474_e551 { // PT_GNU_STACK
                nx_dep = (p_flags & 1) == 0; // PF_X cleared
            }
            if p_type == 0x6474_e552 { // PT_GNU_RELRO
                cfg_or_relro = true;
            }
        }
        stack_guard = bytes.windows(16).any(|w| w == b"__stack_chk_fail");
    }

    let score = (if aslr_pie { 25 } else { 0 })
        + (if nx_dep { 25 } else { 0 })
        + (if cfg_or_relro { 25 } else { 0 })
        + (if stack_guard { 25 } else { 0 });

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("path", JsonValue::Str(path.display().to_string().replace('\\', "/"))),
        ("format", JsonValue::Str(format.into())),
        ("score", JsonValue::Int(score)),
        ("aslr_pie", JsonValue::Bool(aslr_pie)),
        ("nx_dep", JsonValue::Bool(nx_dep)),
        ("cfg_or_relro", JsonValue::Bool(cfg_or_relro)),
        ("stack_guard", JsonValue::Bool(stack_guard)),
    ]))
}
