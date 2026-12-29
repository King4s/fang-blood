use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::batteries::TapeRng;
use crate::code_nav::glob_match;
use crate::std_batteries::regex_is_match;
use crate::verified_kernel::codec_kernel;

/// RFC-4180 CSV parser supporting quoted fields and escaped `""`.
pub fn parse_csv(raw: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let mut row = Vec::new();
        let mut cur = String::new();
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0usize;
        let mut in_q = false;
        while i < chars.len() {
            let ch = chars[i];
            if in_q {
                if ch == '"' && i + 1 < chars.len() && chars[i + 1] == '"' {
                    cur.push('"');
                    i += 2;
                    continue;
                }
                if ch == '"' {
                    in_q = false;
                } else {
                    cur.push(ch);
                }
            } else if ch == '"' {
                in_q = true;
            } else if ch == ',' {
                row.push(cur.clone());
                cur.clear();
            } else {
                cur.push(ch);
            }
            i += 1;
        }
        row.push(cur);
        if !(row.len() == 1 && row[0].is_empty() && line.trim().is_empty()) {
            rows.push(row);
        }
    }
    rows
}

pub fn write_csv(rows: &[Vec<String>]) -> String {
    rows.iter()
        .map(|row| {
            row.iter()
                .map(|cell| {
                    if cell.contains(',') || cell.contains('"') || cell.contains('\n') {
                        format!("\"{}\"", cell.replace('"', "\"\""))
                    } else {
                        cell.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Flat TOML parser supporting `[section]`, strings, ints, bools, and simple arrays.
pub fn parse_toml_flat(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut section = String::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(sec) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = sec.trim().to_string();
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = if section.is_empty() {
                k.trim().to_string()
            } else {
                format!("{}.{}", section, k.trim())
            };
            let val = v.trim().trim_matches('"').to_string();
            out.insert(key, val);
        }
    }
    out
}

/// `bjq`-style JSON path query (supports `.a.b[0]`, `$.items[1].name`, `.length`).
pub fn json_query(val: &JsonValue, path: &str) -> Result<JsonValue, String> {
    let clean = path.trim().trim_start_matches('$').trim_start_matches('.');
    if clean.is_empty() {
        return Ok(val.clone());
    }
    let mut cur = val.clone();
    for seg in clean.split('.') {
        if seg.is_empty() {
            continue;
        }
        if seg == "length" {
            let n = match &cur {
                JsonValue::Array(a) => a.len() as i64,
                JsonValue::Object(o) => o.len() as i64,
                JsonValue::Str(s) => s.len() as i64,
                _ => return Err(".length requires array, object, or string".into()),
            };
            cur = JsonValue::Int(n);
            continue;
        }
        let (field, idx_opt) = if let Some((f, rest)) = seg.split_once('[') {
            let idx_s = rest.trim_end_matches(']');
            let idx = idx_s
                .parse::<usize>()
                .map_err(|_| format!("invalid array index '{}'", idx_s))?;
            (f, Some(idx))
        } else {
            (seg, None)
        };
        if !field.is_empty() {
            cur = cur
                .get(field)
                .cloned()
                .ok_or_else(|| format!("missing field '{}'", field))?;
        }
        if let Some(idx) = idx_opt {
            cur = match cur {
                JsonValue::Array(arr) => arr
                    .get(idx)
                    .cloned()
                    .ok_or_else(|| format!("index {} out of bounds", idx))?,
                _ => return Err(format!("expected array before '[{}]'", idx)),
            };
        }
    }
    Ok(cur)
}

/// Parses a URL into scheme, host, port, path, and query parameters.
pub fn parse_url(raw: &str) -> Result<JsonValue, String> {
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| format!("URL missing scheme: '{}'", raw))?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<i64>().ok()),
        None => (authority, None),
    };
    let (path, query_raw) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let mut query_pairs = Vec::new();
    if let Some(q) = query_raw {
        for part in q.split('&') {
            if let Some((k, v)) = part.split_once('=') {
                query_pairs.push((k.to_string(), JsonValue::Str(v.to_string())));
            }
        }
    }
    Ok(JsonValue::obj(vec![
        ("scheme", JsonValue::Str(scheme.to_string())),
        ("host", JsonValue::Str(host.to_string())),
        ("port", port.map(JsonValue::Int).unwrap_or(JsonValue::Null)),
        ("path", JsonValue::Str(path.to_string())),
        ("query", JsonValue::Object(query_pairs)),
    ]))
}

pub fn semver_parse(s: &str) -> Result<(u64, u64, u64), String> {
    let clean = s.trim().trim_start_matches('v').trim_start_matches('^');
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("invalid semver '{}'", s));
    }
    let maj = parts[0].parse::<u64>().map_err(|_| "invalid major")?;
    let min = parts[1].parse::<u64>().map_err(|_| "invalid minor")?;
    let pat = parts[2].parse::<u64>().map_err(|_| "invalid patch")?;
    Ok((maj, min, pat))
}

/// Evaluates SemVer requirements using the formally verified `codec_kernel`.
pub fn semver_satisfies(ver: &str, req: &str) -> Result<bool, String> {
    let (maj, min, pat) = semver_parse(ver)?;
    let r = req.trim();
    if let Some(rest) = r.strip_prefix('^') {
        let (rm, rn, rp) = semver_parse(rest)?;
        return Ok(codec_kernel::semver_caret_ok(rm, rn, rp, maj, min, pat));
    }
    if let Some(rest) = r.strip_prefix(">=") {
        let (rm, rn, rp) = semver_parse(rest)?;
        return Ok(codec_kernel::semver_cmp(maj, min, pat, rm, rn, rp) >= 0);
    }
    let (rm, rn, rp) = semver_parse(r)?;
    Ok(codec_kernel::semver_cmp(maj, min, pat, rm, rn, rp) == 0)
}

/// Deterministic RFC-4122 v4 UUID generator backed by `TapeRng`.
pub fn uuid_from_seed(seed: u64) -> String {
    let mut rng = TapeRng::from_seed(seed);
    let mut bytes = [0u8; 16];
    for chunk in bytes.chunks_mut(8) {
        let v = rng.next_u64().to_be_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn walk_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if dir.is_file() {
        out.push(dir.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".fang-cache" | ".fang-blood-cache") {
                continue;
            }
            walk_files(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// Built-in `bgrep`-style regex content search app.
pub fn run_grep(pattern: &str, root: &Path) -> Result<JsonValue, String> {
    let mut files = Vec::new();
    walk_files(root, &mut files);
    files.sort();
    let mut matches = Vec::new();
    for f in files {
        let Ok(raw) = fs::read_to_string(&f) else {
            continue;
        };
        let rel = f.strip_prefix(root).unwrap_or(&f).display().to_string().replace('\\', "/");
        for (idx, line) in raw.lines().enumerate() {
            if regex_is_match(pattern, line) {
                matches.push(JsonValue::obj(vec![
                    ("file", JsonValue::Str(rel.clone())),
                    ("line", JsonValue::Int((idx + 1) as i64)),
                    ("text", JsonValue::Str(line.to_string())),
                ]));
                if matches.len() >= 200 {
                    break;
                }
            }
        }
        if matches.len() >= 200 {
            break;
        }
    }
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("pattern", JsonValue::Str(pattern.to_string())),
        ("count", JsonValue::Int(matches.len() as i64)),
        ("matches", JsonValue::Array(matches)),
    ]))
}

/// Built-in `bfd`-style glob file finder app.
pub fn run_fd(glob: Option<&str>, root: &Path) -> Result<JsonValue, String> {
    let mut files = Vec::new();
    walk_files(root, &mut files);
    files.sort();
    let mut results = Vec::new();
    for f in files {
        let rel = f.strip_prefix(root).unwrap_or(&f).display().to_string().replace('\\', "/");
        let name = f.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let keep = match glob {
            Some(g) => glob_match(g, name) || glob_match(g, &rel),
            None => true,
        };
        if keep {
            results.push(JsonValue::Str(rel));
        }
    }
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("count", JsonValue::Int(results.len() as i64)),
        ("files", JsonValue::Array(results)),
    ]))
}

/// Built-in `bjq`-style JSON query app.
pub fn run_jq(query: &str, file: &Path) -> Result<JsonValue, String> {
    let raw = fs::read_to_string(file)
        .map_err(|e| format!("failed reading '{}': {}", file.display(), e))?;
    let parsed = parse_json(&raw)?;
    let val = json_query(&parsed, query)?;
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("query", JsonValue::Str(query.to_string())),
        ("result", val),
    ]))
}
