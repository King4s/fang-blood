use crate::std_batteries::crc32_ieee;
use crate::verified_kernel::archive_kernel;

/// Sliding-window LZ77 compressor verified against `archive_kernel::lz_match_valid`.
/// Format: `0x00 <lit>` or `0x01 <dist_hi> <dist_lo> <len>`.
pub fn lz77_compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let max_win = archive_kernel::MAX_LZ_WINDOW as usize;
    let max_match = archive_kernel::MAX_LZ_MATCH as usize;

    while pos < input.len() {
        let win_start = pos.saturating_sub(max_win);
        let mut best_dist = 0usize;
        let mut best_len = 0usize;
        let max_len = (input.len() - pos).min(max_match);

        if max_len >= 3 {
            for cand in win_start..pos {
                let mut len = 0usize;
                while len < max_len && input[cand + len] == input[pos + len] {
                    len += 1;
                }
                if len >= 3 && len > best_len {
                    best_len = len;
                    best_dist = pos - cand;
                }
            }
        }

        if best_len >= 3 && archive_kernel::lz_match_valid(pos as u64, best_dist as u64, best_len as u64) {
            let d = best_dist as u16;
            out.push(0x01);
            out.push((d >> 8) as u8);
            out.push((d & 0xFF) as u8);
            out.push(best_len as u8);
            pos += best_len;
        } else {
            out.push(0x00);
            out.push(input[pos]);
            pos += 1;
        }
    }
    out
}

pub fn lz77_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        match data[i] {
            0x00 => {
                if i + 1 >= data.len() {
                    return Err("truncated LZ77 literal".into());
                }
                out.push(data[i + 1]);
                i += 2;
            }
            0x01 => {
                if i + 3 >= data.len() {
                    return Err("truncated LZ77 backreference".into());
                }
                let dist = (((data[i + 1] as usize) << 8) | (data[i + 2] as usize)) as u64;
                let len = data[i + 3] as u64;
                if !archive_kernel::lz_match_valid(out.len() as u64, dist, len) {
                    return Err("invalid LZ77 backreference (archive_kernel)".into());
                }
                for _ in 0..len {
                    let src = out.len() - (dist as usize);
                    let b = out[src];
                    out.push(b);
                }
                i += 4;
            }
            tag => return Err(format!("unknown LZ77 tag 0x{:02x}", tag)),
        }
    }
    Ok(out)
}

fn write_octal(buf: &mut [u8], val: usize) {
    let s = format!("{:0width$o}", val, width = buf.len().saturating_sub(1));
    let bytes = s.as_bytes();
    let copy_len = bytes.len().min(buf.len().saturating_sub(1));
    buf[..copy_len].copy_from_slice(&bytes[..copy_len]);
    if let Some(last) = buf.last_mut() {
        *last = 0;
    }
}

/// Packs `(name, content)` pairs into a POSIX `ustar` TAR archive (512-byte aligned via `archive_kernel`).
pub fn tar_pack(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let nlen = nb.len().min(99);
        hdr[..nlen].copy_from_slice(&nb[..nlen]);
        write_octal(&mut hdr[100..108], 0o644);
        write_octal(&mut hdr[108..116], 0);
        write_octal(&mut hdr[116..124], 0);
        write_octal(&mut hdr[124..136], data.len());
        write_octal(&mut hdr[136..148], 0);
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let chksum: usize = hdr.iter().map(|&b| b as usize).sum();
        let chk_str = format!("{:06o}\0 ", chksum);
        hdr[148..156].copy_from_slice(chk_str.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let padded = archive_kernel::tar_padded_size(data.len() as u64) as usize;
        if padded > data.len() {
            out.resize(out.len() + (padded - data.len()), 0);
        }
    }
    out.resize(out.len() + 1024, 0);
    out
}

pub fn tar_unpack(archive: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    while off + 512 <= archive.len() {
        let hdr = &archive[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&hdr[..name_end]).to_string();
        let size_s = String::from_utf8_lossy(&hdr[124..136]);
        let size_clean = size_s.trim_matches(|c: char| c == '\0' || c.is_whitespace());
        let size = usize::from_str_radix(size_clean, 8)
            .map_err(|_| format!("invalid TAR size '{}'", size_clean))?;
        off += 512;
        if off + size > archive.len() {
            return Err("truncated TAR entry payload".into());
        }
        let payload = archive[off..off + size].to_vec();
        entries.push((name, payload));
        let padded = archive_kernel::tar_padded_size(size as u64) as usize;
        off += padded;
    }
    Ok(entries)
}

/// Packs `(name, content)` pairs into a standard stored ZIP archive with CRC-32 verification.
pub fn zip_pack_stored(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data) in entries {
        let nb = name.as_bytes();
        let crc = crc32_ieee(data);
        let local_offset = out.len() as u32;
        let size = data.len() as u32;

        // Local file header (PK\x03\x04)
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(data);

        // Central directory header (PK\x01\x02)
        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(nb);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of central directory (PK\x05\x06)
    let count = entries.len() as u16;
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn zip_unpack_stored(archive: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    while off + 30 <= archive.len() {
        let sig = u32::from_le_bytes([archive[off], archive[off + 1], archive[off + 2], archive[off + 3]]);
        if sig != 0x0403_4B50 {
            break;
        }
        let crc = u32::from_le_bytes([archive[off + 14], archive[off + 15], archive[off + 16], archive[off + 17]]);
        let comp_sz = u32::from_le_bytes([archive[off + 18], archive[off + 19], archive[off + 20], archive[off + 21]]) as usize;
        let name_len = u16::from_le_bytes([archive[off + 26], archive[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([archive[off + 28], archive[off + 29]]) as usize;
        let name_start = off + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start + comp_sz > archive.len() {
            return Err("truncated ZIP entry".into());
        }
        let name = String::from_utf8_lossy(&archive[name_start..name_start + name_len]).to_string();
        let data = archive[data_start..data_start + comp_sz].to_vec();
        if crc32_ieee(&data) != crc {
            return Err(format!("ZIP CRC-32 mismatch for '{}'", name));
        }
        entries.push((name, data));
        off = data_start + comp_sz;
    }
    Ok(entries)
}
