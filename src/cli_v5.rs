use std::fs;
use std::path::Path;

use fang::json::JsonValue;

use crate::cache_mgmt::{cache_prune, cache_status, profile_file};
use crate::code_nav::{map_workspace, rewrite_workspace, show_definitions};
use crate::pkg_guide::{guide_topic, pkg_command};
use crate::sql_engine::run_sql_script;
use crate::std_batteries::{
    base64_decode, base64_encode, crc32_ieee, fuzzy_score, hex_decode, hex_encode,
    regex_is_match, rle_compress, rle_decompress, unified_diff,
};
use crate::std_formats::{
    parse_csv, parse_toml_flat, parse_url, run_fd, run_grep, run_jq, semver_satisfies,
    uuid_from_seed,
};

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// Runs built-in `fang-blood std <op>` utility commands.
pub fn run_std_op(op: &str, args: &[String]) -> Result<JsonValue, String> {
    match op {
        "b64-enc" => {
            let input = args.first().ok_or("missing text")?;
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(base64_encode(input.as_bytes())))]))
        }
        "b64-dec" => {
            let input = args.first().ok_or("missing base64")?;
            let bytes = base64_decode(input)?;
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(String::from_utf8_lossy(&bytes).into_owned()))]))
        }
        "hex-enc" => {
            let input = args.first().ok_or("missing text")?;
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(hex_encode(input.as_bytes())))]))
        }
        "hex-dec" => {
            let input = args.first().ok_or("missing hex")?;
            let bytes = hex_decode(input)?;
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(String::from_utf8_lossy(&bytes).into_owned()))]))
        }
        "crc32" => {
            let input = args.first().ok_or("missing text")?;
            let c = crc32_ieee(input.as_bytes());
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("crc32", JsonValue::Str(format!("{:08x}", c)))]))
        }
        "rle-roundtrip" => {
            let input = args.first().ok_or("missing text")?;
            let comp = rle_compress(input.as_bytes());
            let decomp = rle_decompress(&comp)?;
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(decomp == input.as_bytes())),
                ("raw_bytes", JsonValue::Int(input.len() as i64)),
                ("compressed_bytes", JsonValue::Int(comp.len() as i64)),
            ]))
        }
        "regex" => {
            let pat = args.first().ok_or("missing pattern")?;
            let text = args.get(1).ok_or("missing text")?;
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("matched", JsonValue::Bool(regex_is_match(pat, text)))]))
        }
        "diff" => {
            let a = args.first().ok_or("missing old_file_or_text")?;
            let b = args.get(1).ok_or("missing new_file_or_text")?;
            let old = fs::read_to_string(a).unwrap_or_else(|_| a.clone());
            let new = fs::read_to_string(b).unwrap_or_else(|_| b.clone());
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("diff", JsonValue::Str(unified_diff(&old, &new)))]))
        }
        "fuzzy" => {
            let q = args.first().ok_or("missing query")?;
            let cand = args.get(1).ok_or("missing candidate")?;
            let s = fuzzy_score(q, cand);
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("score", s.map(JsonValue::Int).unwrap_or(JsonValue::Null))]))
        }
        "csv" => {
            let raw = args.first().ok_or("missing csv text or file")?;
            let text = fs::read_to_string(raw).unwrap_or_else(|_| raw.clone());
            let rows = parse_csv(&text);
            let json_rows = rows
                .into_iter()
                .map(|r| JsonValue::Array(r.into_iter().map(JsonValue::Str).collect()))
                .collect();
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("rows", JsonValue::Array(json_rows))]))
        }
        "toml" => {
            let raw = args.first().ok_or("missing toml file or text")?;
            let text = fs::read_to_string(raw).unwrap_or_else(|_| raw.clone());
            let pairs = parse_toml_flat(&text)
                .into_iter()
                .map(|(k, v)| (k, JsonValue::Str(v)))
                .collect();
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("values", JsonValue::Object(pairs))]))
        }
        "url" => {
            let u = args.first().ok_or("missing url")?;
            parse_url(u)
        }
        "semver" => {
            let ver = args.first().ok_or("missing version")?;
            let req = args.get(1).ok_or("missing requirement")?;
            let sat = semver_satisfies(ver, req)?;
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(sat)), ("satisfies", JsonValue::Bool(sat)), ("version", JsonValue::Str(ver.clone())), ("req", JsonValue::Str(req.clone()))]))
        }
        "uuid" => {
            let seed = args.first().and_then(|s| s.parse::<u64>().ok()).unwrap_or(42);
            Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("uuid", JsonValue::Str(uuid_from_seed(seed)))]))
        }
        other => Err(format!("unknown std op '{}'", other)),
    }
}

/// Dispatches v0.5.0 Blood-parity CLI subcommands.
pub fn try_run_v5(cmd: &str, rest: &[String]) -> Option<Result<bool, String>> {
    match cmd {
        "map" => Some((|| {
            let dir = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let sig = flag_val(rest, "--sig");
            let glob = flag_val(rest, "--glob");
            let json = map_workspace(Path::new(dir), glob.as_deref(), sig.as_deref(), has_flag(rest, "--docs"))?;
            println!("{}", json.to_json());
            Ok(true)
        })()),
        "show" => Some((|| {
            let dir = flag_val(rest, "--dir").unwrap_or_else(|| ".".into());
            let mut names = Vec::new();
            let mut skip_next = false;
            for a in rest {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if a == "--dir" {
                    skip_next = true;
                    continue;
                }
                if !a.starts_with('-') {
                    names.push(a.clone());
                }
            }
            let json = show_definitions(
                Path::new(&dir),
                &names,
                has_flag(rest, "--docs"),
                has_flag(rest, "--callers"),
                has_flag(rest, "--expanded"),
            )?;
            let ok = json.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "sql" => Some((|| {
            let script = if let Some(fp) = flag_val(rest, "--file") {
                fs::read_to_string(&fp).map_err(|e| format!("failed reading '{}': {}", fp, e))?
            } else {
                rest.first().cloned().ok_or("usage: fang-blood sql \"<script>\" | --file <f.sql>")?
            };
            let json = run_sql_script(&script)?;
            println!("{}", json.to_json());
            Ok(true)
        })()),
        "cache" => Some((|| {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("status");
            let json = match sub {
                "prune" => {
                    let max_mb = flag_val(rest, "--max-mb").and_then(|s| s.parse::<u64>().ok());
                    cache_prune(max_mb, has_flag(rest, "--dry-run"))?
                }
                _ => cache_status(),
            };
            println!("{}", json.to_json());
            Ok(true)
        })()),
        "profile" => Some((|| {
            let file = rest.first().ok_or("usage: fang-blood profile <file.fg> [--iters N] [--compare base.json]")?;
            let iters = flag_val(rest, "--iters").and_then(|s| s.parse::<usize>().ok()).unwrap_or(20);
            let cmp = flag_val(rest, "--compare");
            let (ok, json) = profile_file(Path::new(file), iters, cmp.as_deref().map(Path::new))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "guide" => Some({
            let topic = rest.first().map(|s| s.as_str());
            println!("{}", guide_topic(topic).to_json());
            Ok(true)
        }),
        "pkg" => Some((|| {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("search");
            let dir = flag_val(rest, "--dir").unwrap_or_else(|| ".".into());
            let arg = rest.get(1).filter(|s| !s.starts_with('-')).map(|s| s.as_str());
            let json = pkg_command(Path::new(&dir), sub, arg, has_flag(rest, "--dry-run"))?;
            println!("{}", json.to_json());
            Ok(true)
        })()),
        "rewrite" => Some((|| {
            let dir = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let json = rewrite_workspace(Path::new(dir), has_flag(rest, "--apply"))?;
            println!("{}", json.to_json());
            Ok(true)
        })()),
        "std" => Some((|| {
            let op = rest.first().ok_or("usage: fang-blood std <op> [args...]")?;
            let json = run_std_op(op, &rest[1..])?;
            let ok = json.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "grep" => Some((|| {
            let pat = rest.first().ok_or("usage: fang-blood grep <regex> [dir]")?;
            let dir = rest.get(1).map(|s| s.as_str()).unwrap_or(".");
            println!("{}", run_grep(pat, Path::new(dir))?.to_json());
            Ok(true)
        })()),
        "fd" => Some((|| {
            let dir = flag_val(rest, "--dir").unwrap_or_else(|| ".".into());
            let glob = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str());
            println!("{}", run_fd(glob, Path::new(&dir))?.to_json());
            Ok(true)
        })()),
        "jq" => Some((|| {
            let query = rest.first().ok_or("usage: fang-blood jq <query> <file.json>")?;
            let file = rest.get(1).ok_or("missing <file.json>")?;
            println!("{}", run_jq(query, Path::new(file))?.to_json());
            Ok(true)
        })()),
        _ => None,
    }
}
