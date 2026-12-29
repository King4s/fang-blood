use std::fs;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::archive_codec::{lz77_compress, lz77_decompress, tar_pack, tar_unpack, zip_pack_stored, zip_unpack_stored};
use crate::code_nav::impact_analysis;
use crate::decimal_time::{utf8_char_count, utf8_safe_slice, DateTimeUtc, Decimal};
use crate::doc_auth::{jwt_sign_hs256, jwt_verify_hs256, parse_markdown_outline, parse_yaml_flat, validate_json_schema};
use crate::eval_pipeline::eval_expr_in_file;
use crate::ratchet_sarif::{export_sarif, ratchet_diff};
use crate::resilience::{CircuitBreaker, RetryPolicy, TokenBucket};

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

/// Dispatches v0.6.0 CLI subcommands.
pub fn try_run_v6(cmd: &str, rest: &[String]) -> Option<Result<bool, String>> {
    match cmd {
        "impact" => Some({
            let run = (|| {
                let target = rest.first().ok_or("usage: fang-blood impact <fn_name> [dir]")?;
                let dir = rest.get(1).map(|s| s.as_str()).unwrap_or(".");
                let json = impact_analysis(Path::new(dir), target)?;
                println!("{}", json.to_json());
                Ok(true)
            })();
            run
        }),
        "archive" => Some((|| {
            let op = rest.first().ok_or("usage: fang-blood archive lz77|tar-roundtrip|zip-roundtrip <text>")?;
            let text = rest.get(1).ok_or("missing payload text")?;
            let json = match op.as_str() {
                "lz77" => {
                    let comp = lz77_compress(text.as_bytes());
                    let dec = lz77_decompress(&comp)?;
                    JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(dec == text.as_bytes())),
                        ("raw_bytes", JsonValue::Int(text.len() as i64)),
                        ("compressed_bytes", JsonValue::Int(comp.len() as i64)),
                    ])
                }
                "tar-roundtrip" => {
                    let packed = tar_pack(&[("hello.txt".into(), text.as_bytes().to_vec())]);
                    let unpacked = tar_unpack(&packed)?;
                    let ok = unpacked.first().map(|(_, b)| b.as_slice() == text.as_bytes()).unwrap_or(false);
                    JsonValue::obj(vec![("ok", JsonValue::Bool(ok)), ("archive_bytes", JsonValue::Int(packed.len() as i64)), ("entries", JsonValue::Int(unpacked.len() as i64))])
                }
                "zip-roundtrip" => {
                    let packed = zip_pack_stored(&[("hello.txt".into(), text.as_bytes().to_vec())]);
                    let unpacked = zip_unpack_stored(&packed)?;
                    let ok = unpacked.first().map(|(_, b)| b.as_slice() == text.as_bytes()).unwrap_or(false);
                    JsonValue::obj(vec![("ok", JsonValue::Bool(ok)), ("archive_bytes", JsonValue::Int(packed.len() as i64)), ("entries", JsonValue::Int(unpacked.len() as i64))])
                }
                other => return Err(format!("unknown archive op '{}'", other)),
            };
            println!("{}", json.to_json());
            Ok(json.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
        })()),
        "resilience" => Some((|| {
            let op = rest.first().ok_or("usage: fang-blood resilience bucket|backoff|cb <args...>")?;
            let json = match op.as_str() {
                "bucket" => {
                    let cap = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(10);
                    let cost = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
                    let mut b = TokenBucket::new(cap);
                    let allowed = b.try_take(cost);
                    JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("allowed", JsonValue::Bool(allowed)), ("remaining", JsonValue::Int(b.tokens as i64))])
                }
                "backoff" => {
                    let base = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(100);
                    let att = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);
                    let max_ms = rest.get(3).and_then(|s| s.parse().ok()).unwrap_or(10000);
                    let p = RetryPolicy::new(base, max_ms, 16);
                    JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("delay_ms", JsonValue::Int(p.delay_for(att) as i64))])
                }
                "cb" => {
                    let thresh = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(3);
                    let fails = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);
                    let mut cb = CircuitBreaker::new(thresh);
                    for _ in 0..fails {
                        cb.record_failure();
                    }
                    JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("state", JsonValue::Str(cb.state_name().into())), ("allow", JsonValue::Bool(cb.allow_request()))])
                }
                other => return Err(format!("unknown resilience op '{}'", other)),
            };
            println!("{}", json.to_json());
            Ok(true)
        })()),
        "doc" => Some((|| {
            let op = rest.first().ok_or("usage: fang-blood doc yaml|schema|md|jwt-sign|jwt-verify <args...>")?;
            let json = match op.as_str() {
                "yaml" => {
                    let raw = rest.get(1).ok_or("missing yaml text or file")?;
                    let text = fs::read_to_string(raw).unwrap_or_else(|_| raw.clone());
                    let pairs = parse_yaml_flat(&text).into_iter().map(|(k, v)| (k, JsonValue::Str(v))).collect();
                    JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("values", JsonValue::Object(pairs))])
                }
                "schema" => {
                    let inst = parse_json(rest.get(1).ok_or("missing instance json")?)?;
                    let sch = parse_json(rest.get(2).ok_or("missing schema json")?)?;
                    validate_json_schema(&inst, &sch)
                }
                "md" => {
                    let raw = rest.get(1).ok_or("missing markdown file or text")?;
                    let text = fs::read_to_string(raw).unwrap_or_else(|_| raw.clone());
                    parse_markdown_outline(&text)
                }
                "jwt-sign" => {
                    let payload = rest.get(1).ok_or("missing payload json")?;
                    let secret = rest.get(2).ok_or("missing secret")?;
                    JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("token", JsonValue::Str(jwt_sign_hs256(payload, secret)))])
                }
                "jwt-verify" => {
                    let token = rest.get(1).ok_or("missing token")?;
                    let secret = rest.get(2).ok_or("missing secret")?;
                    let now = rest.get(3).and_then(|s| s.parse().ok()).unwrap_or(1000);
                    let skew = rest.get(4).and_then(|s| s.parse().ok()).unwrap_or(60);
                    jwt_verify_hs256(token, secret, now, skew)
                }
                other => return Err(format!("unknown doc op '{}'", other)),
            };
            println!("{}", json.to_json());
            Ok(json.get("ok").and_then(|v| v.as_bool()).unwrap_or(true))
        })()),
        "dec" => Some((|| {
            let op = rest.first().ok_or("usage: fang-blood dec add|sub|bps <a> <b>")?;
            let a = Decimal::parse(rest.get(1).ok_or("missing a")?)?;
            let json = match op.as_str() {
                "add" => JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(a.checked_add(Decimal::parse(rest.get(2).ok_or("missing b")?)?)?.format()))]),
                "sub" => JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(a.checked_sub(Decimal::parse(rest.get(2).ok_or("missing b")?)?)?.format()))]),
                "bps" => {
                    let bps: i64 = rest.get(2).ok_or("missing bps")?.parse().map_err(|_| "invalid bps")?;
                    JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(a.apply_bps(bps)?.format()))])
                }
                other => return Err(format!("unknown dec op '{}'", other)),
            };
            println!("{}", json.to_json());
            Ok(true)
        })()),
        "time" => Some((|| {
            let op = rest.first().ok_or("usage: fang-blood time parse|add|diff|utf8 <args...>")?;
            let json = match op.as_str() {
                "parse" => DateTimeUtc::parse_rfc3339(rest.get(1).ok_or("missing rfc3339")?)?.to_json(),
                "add" => {
                    let dt = DateTimeUtc::parse_rfc3339(rest.get(1).ok_or("missing rfc3339")?)?;
                    let secs: i64 = rest.get(2).ok_or("missing seconds")?.parse().map_err(|_| "invalid seconds")?;
                    DateTimeUtc(dt.0 + secs).to_json()
                }
                "diff" => {
                    let a = DateTimeUtc::parse_rfc3339(rest.get(1).ok_or("missing start")?)?;
                    let b = DateTimeUtc::parse_rfc3339(rest.get(2).ok_or("missing end")?)?;
                    JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("diff_secs", JsonValue::Int(b.0 - a.0))])
                }
                "utf8" => {
                    let s = rest.get(1).ok_or("missing text")?;
                    let max_b = rest.get(2).and_then(|x| x.parse().ok()).unwrap_or(s.len());
                    JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("chars", JsonValue::Int(utf8_char_count(s) as i64)), ("prefix", JsonValue::Str(utf8_safe_slice(s, max_b).into()))])
                }
                other => return Err(format!("unknown time op '{}'", other)),
            };
            println!("{}", json.to_json());
            Ok(true)
        })()),
        "ratchet" => Some((|| {
            let dir = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let base = flag_val(rest, "--baseline");
            let wbase = flag_val(rest, "--write-baseline");
            let (ok, json) = ratchet_diff(Path::new(dir), base.as_deref().map(Path::new), wbase.as_deref().map(Path::new))?;
            println!("{}", json.to_json());
            Ok(ok)
        })()),
        "sarif" => Some((|| {
            let dir = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let out = flag_val(rest, "-o");
            let json = export_sarif(Path::new(dir), out.as_deref().map(Path::new))?;
            println!("{}", json.to_json());
            Ok(true)
        })()),
        "eval" => Some((|| {
            let expr = rest.first().ok_or("usage: fang-blood eval \"fn(args)\" --fg <file.fg>")?;
            let fg = flag_val(rest, "--fg").ok_or("missing --fg <file.fg>")?;
            let json = eval_expr_in_file(Path::new(&fg), expr)?;
            println!("{}", json.to_json());
            Ok(true)
        })()),
        _ => None,
    }
}
