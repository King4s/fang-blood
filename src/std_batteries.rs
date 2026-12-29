use crate::verified_kernel::codec_kernel;

/// Verified RLE compression (`codec_kernel::rle_emit_len` bounds every run to 1..=255).
pub fn rle_compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < input.len() {
        let byte = input[i];
        let mut run = 1usize;
        while i + run < input.len() && input[i + run] == byte {
            run += 1;
        }
        let mut remaining = run as u64;
        while remaining > 0 {
            let emit = codec_kernel::rle_emit_len(remaining);
            out.push(emit as u8);
            out.push(byte);
            remaining -= emit;
        }
        i += run;
    }
    out
}

pub fn rle_decompress(input: &[u8]) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err("corrupt RLE stream: odd length".into());
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < input.len() {
        let count = input[i] as usize;
        let val = input[i + 1];
        if count == 0 {
            return Err("corrupt RLE stream: zero run".into());
        }
        for _ in 0..count {
            out.push(val);
        }
        i += 2;
    }
    Ok(out)
}

/// Standard IEEE 802.3 CRC-32 checksum.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard Base64 encoder verified against `codec_kernel::b64_encoded_len`.
pub fn base64_encode(input: &[u8]) -> String {
    let expected = if input.len() as u64 <= codec_kernel::MAX_B64_INPUT {
        Some(codec_kernel::b64_encoded_len(input.len() as u64) as usize)
    } else {
        None
    };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { B64_TABLE[((triple >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_TABLE[(triple & 63) as usize] as char } else { '=' });
    }
    if let Some(exp) = expected {
        debug_assert_eq!(out.len(), exp);
    }
    out
}

fn b64_val(b: u8) -> Result<u32, String> {
    match b {
        b'A'..=b'Z' => Ok((b - b'A') as u32),
        b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
        b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("invalid base64 byte '{}'", b as char)),
    }
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks(4) {
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let v2 = if pad2 { 0 } else { b64_val(chunk[2])? };
        let v3 = if pad3 { 0 } else { b64_val(chunk[3])? };
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub fn hex_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("invalid hex length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let b = clean.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16).ok_or("invalid hex char")?;
        let lo = (b[i + 1] as char).to_digit(16).ok_or("invalid hex char")?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(out)
}

#[derive(Clone)]
enum Atom {
    Any,
    Lit(char),
    Class(Vec<(char, char)>),
}

fn compile_regex(pat: &str) -> Vec<(Atom, char)> {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let atom = match chars[i] {
            '.' => {
                i += 1;
                Atom::Any
            }
            '\\' if i + 1 < chars.len() => {
                let c = chars[i + 1];
                i += 2;
                Atom::Lit(c)
            }
            '[' => {
                i += 1;
                let mut ranges = Vec::new();
                while i < chars.len() && chars[i] != ']' {
                    let start = chars[i];
                    if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i + 2] != ']' {
                        ranges.push((start, chars[i + 2]));
                        i += 3;
                    } else {
                        ranges.push((start, start));
                        i += 1;
                    }
                }
                if i < chars.len() && chars[i] == ']' {
                    i += 1;
                }
                Atom::Class(ranges)
            }
            c => {
                i += 1;
                Atom::Lit(c)
            }
        };
        let quant = if i < chars.len() && matches!(chars[i], '*' | '+' | '?') {
            let q = chars[i];
            i += 1;
            q
        } else {
            '1'
        };
        out.push((atom, quant));
    }
    out
}

fn atom_matches(atom: &Atom, ch: char) -> bool {
    match atom {
        Atom::Any => ch != '\n',
        Atom::Lit(c) => *c == ch,
        Atom::Class(ranges) => ranges.iter().any(|(a, b)| ch >= *a && ch <= *b),
    }
}

fn match_here(tokens: &[(Atom, char)], text: &[char], anchor_end: bool) -> bool {
    if tokens.is_empty() {
        return !anchor_end || text.is_empty();
    }
    let (atom, quant) = &tokens[0];
    let rest = &tokens[1..];
    match *quant {
        '*' => {
            if match_here(rest, text, anchor_end) {
                return true;
            }
            let mut idx = 0usize;
            while idx < text.len() && atom_matches(atom, text[idx]) {
                idx += 1;
                if match_here(rest, &text[idx..], anchor_end) {
                    return true;
                }
            }
            false
        }
        '+' => {
            let mut idx = 0usize;
            while idx < text.len() && atom_matches(atom, text[idx]) {
                idx += 1;
                if match_here(rest, &text[idx..], anchor_end) {
                    return true;
                }
            }
            false
        }
        '?' => {
            if match_here(rest, text, anchor_end) {
                return true;
            }
            !text.is_empty() && atom_matches(atom, text[0]) && match_here(rest, &text[1..], anchor_end)
        }
        _ => !text.is_empty() && atom_matches(atom, text[0]) && match_here(rest, &text[1..], anchor_end),
    }
}

/// Zero-dependency regex matcher supporting `^`, `$`, `.`, `*`, `+`, `?`, `[a-z]`, and `\`.
pub fn regex_is_match(pattern: &str, text: &str) -> bool {
    let (anchor_start, p1) = match pattern.strip_prefix('^') {
        Some(rest) => (true, rest),
        None => (false, pattern),
    };
    let (anchor_end, p2) = match p1.strip_suffix('$') {
        Some(rest) => (true, rest),
        None => (false, p1),
    };
    let tokens = compile_regex(p2);
    let chars: Vec<char> = text.chars().collect();
    if anchor_start {
        return match_here(&tokens, &chars, anchor_end);
    }
    for start in 0..=chars.len() {
        if match_here(&tokens, &chars[start..], anchor_end) {
            return true;
        }
    }
    false
}

/// Deterministic LCS unified line diff.
pub fn unified_diff(old: &str, new: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let (m, n) = (a.len(), b.len());
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut out = vec!["--- old".to_string(), "+++ new".to_string()];
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if a[i] == b[j] {
            out.push(format!(" {}", a[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(format!("-{}", a[i]));
            i += 1;
        } else {
            out.push(format!("+{}", b[j]));
            j += 1;
        }
    }
    while i < m {
        out.push(format!("-{}", a[i]));
        i += 1;
    }
    while j < n {
        out.push(format!("+{}", b[j]));
        j += 1;
    }
    out.join("\n")
}

/// Case-insensitive subsequence fuzzy scorer (higher is better; `None` if no match).
pub fn fuzzy_score(query: &str, candidate: &str) -> Option<i64> {
    if query.is_empty() {
        return Some(0);
    }
    let q: Vec<char> = query.chars().flat_map(|c| c.to_lowercase()).collect();
    let c: Vec<char> = candidate.chars().flat_map(|ch| ch.to_lowercase()).collect();
    let (mut qi, mut score, mut last_match) = (0usize, 0i64, None::<usize>);
    for (ci, &ch) in c.iter().enumerate() {
        if qi < q.len() && ch == q[qi] {
            score += 10;
            if last_match.map(|lm| lm + 1 == ci).unwrap_or(false) {
                score += 15;
            }
            if ci == 0 || matches!(c[ci - 1], '_' | '-' | '/' | '.' | ' ') {
                score += 12;
            }
            last_match = Some(ci);
            qi += 1;
        }
    }
    if qi == q.len() {
        Some(score - (c.len() as i64))
    } else {
        None
    }
}
