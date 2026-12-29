use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::archive_codec::{lz77_compress, lz77_decompress, tar_pack, tar_unpack, zip_pack_stored, zip_unpack_stored};
use crate::code_nav::{impact_analysis, rewrite_workspace};
use crate::decimal_time::{DateTimeUtc, Decimal};
use crate::doc_auth::{jwt_sign_hs256, jwt_verify_hs256, parse_markdown_outline, parse_yaml_flat, validate_json_schema};
use crate::eval_pipeline::{eval_expr_in_file, run_pipeline};
use crate::ratchet_sarif::{export_sarif, ratchet_diff};
use crate::re_bridge::ReConfig;
use crate::re_session::PersistentRePool;
use crate::resilience::{CircuitBreaker, RetryPolicy, TokenBucket};

fn tool_def(name: &str, desc: &str, props: Vec<(&str, JsonValue)>, req: &[&str]) -> JsonValue {
    JsonValue::obj(vec![
        ("name", JsonValue::Str(name.into())),
        ("description", JsonValue::Str(desc.into())),
        (
            "inputSchema",
            JsonValue::obj(vec![
                ("type", JsonValue::Str("object".into())),
                ("properties", JsonValue::obj(props)),
                ("required", JsonValue::Array(req.iter().map(|s| JsonValue::Str((*s).into())).collect())),
            ]),
        ),
    ])
}

fn str_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("string".into())), ("description", JsonValue::Str(desc.into()))])
}
fn bool_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("boolean".into())), ("description", JsonValue::Str(desc.into()))])
}
fn int_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("integer".into())), ("description", JsonValue::Str(desc.into()))])
}

pub fn tools_list_v6() -> Vec<JsonValue> {
    vec![
        tool_def("fb_impact", "Transitive reverse call-graph impact analysis governed by impact_kernel.", vec![("function", str_prop("Target function name")), ("dir", str_prop("Workspace root"))], &["function"]),
        tool_def("fb_archive", "Run verified LZ77, TAR, or ZIP round-trip operations (archive_kernel).", vec![("op", str_prop("lz77|tar-roundtrip|zip-roundtrip")), ("text", str_prop("Payload text"))], &["op", "text"]),
        tool_def("fb_resilience", "Run verified token-bucket, backoff, or circuit-breaker simulation.", vec![("op", str_prop("bucket|backoff|cb")), ("arg1", int_prop("First param")), ("arg2", int_prop("Second param")), ("arg3", int_prop("Third param"))], &["op"]),
        tool_def("fb_doc_auth", "Parse YAML/Markdown, validate JSON Schema, or sign/verify dev HS256 JWT (jwt_policy_kernel).", vec![("op", str_prop("yaml|schema|md|jwt-sign|jwt-verify")), ("input", str_prop("Input text or token")), ("arg2", str_prop("Schema JSON or secret")), ("now_secs", int_prop("Epoch seconds for jwt-verify"))], &["op", "input"]),
        tool_def("fb_decimal_time", "Exact fixed-point Decimal (decimal_kernel) and RFC-3339 DateTime math.", vec![("op", str_prop("dec-add|dec-sub|dec-bps|time-parse|time-add|time-diff")), ("a", str_prop("First value")), ("b", str_prop("Second value"))], &["op", "a"]),
        tool_def("fb_ratchet", "Blood-style CI ratchet-diff against saved quality baseline.", vec![("dir", str_prop("Workspace root")), ("baseline", str_prop("Baseline JSON path")), ("write_baseline", str_prop("Write baseline JSON path"))], &[]),
        tool_def("fb_sarif", "Export workspace lint/audit/dead-code findings as SARIF v2.1.0 JSON.", vec![("dir", str_prop("Workspace root")), ("out_path", str_prop("Optional output .sarif path"))], &[]),
        tool_def("fb_eval", "Evaluate a single call expression directly inside a Fang .fg module.", vec![("file", str_prop("Path to .fg")), ("expr", str_prop("Call expression like clamp_page_size(999)"))], &["file", "expr"]),
        tool_def("fb_pipeline", "Run an atomic multi-stage pipeline (check/repair/mutate/sql/eval/ratchet/cert_bundle/extract/parity).", vec![("steps", JsonValue::obj(vec![("type", JsonValue::Str("array".into())), ("description", JsonValue::Str("Array of step objects with op".into()))]))], &["steps"]),
        tool_def("fb_rewrite", "Preview or apply workspace-wide Fang formatting & safe rewrite migrations.", vec![("dir", str_prop("Workspace root")), ("apply", bool_prop("Write changes to disk"))], &[]),
    ]
}

pub fn try_dispatch_v6(
    pool: &mut PersistentRePool,
    re_cfg: &ReConfig,
    name: &str,
    args: &JsonValue,
) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_impact" => Some({
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            match args.get("function").and_then(|v| v.as_str()) {
                Some(f) => impact_analysis(Path::new(dir), f),
                None => Err("missing function".into()),
            }
        }),
        "fb_archive" => Some((|| {
            let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
            let text = args.get("text").and_then(|v| v.as_str()).ok_or("missing text")?;
            match op {
                "lz77" => {
                    let c = lz77_compress(text.as_bytes());
                    let d = lz77_decompress(&c)?;
                    Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(d == text.as_bytes())), ("compressed_bytes", JsonValue::Int(c.len() as i64))]))
                }
                "tar-roundtrip" => {
                    let p = tar_pack(&[("item.txt".into(), text.as_bytes().to_vec())]);
                    let u = tar_unpack(&p)?;
                    Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(u.len() == 1)), ("archive_bytes", JsonValue::Int(p.len() as i64))]))
                }
                "zip-roundtrip" => {
                    let p = zip_pack_stored(&[("item.txt".into(), text.as_bytes().to_vec())]);
                    let u = zip_unpack_stored(&p)?;
                    Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(u.len() == 1)), ("archive_bytes", JsonValue::Int(p.len() as i64))]))
                }
                other => Err(format!("unknown archive op '{}'", other)),
            }
        })()),
        "fb_resilience" => Some((|| {
            let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
            let a1 = match args.get("arg1") { Some(JsonValue::Int(n)) => *n as u64, _ => 10 };
            let a2 = match args.get("arg2") { Some(JsonValue::Int(n)) => *n as u64, _ => 1 };
            let a3 = match args.get("arg3") { Some(JsonValue::Int(n)) => *n as u64, _ => 10000 };
            match op {
                "bucket" => {
                    let mut b = TokenBucket::new(a1);
                    let ok = b.try_take(a2);
                    Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("allowed", JsonValue::Bool(ok)), ("remaining", JsonValue::Int(b.tokens as i64))]))
                }
                "backoff" => Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("delay_ms", JsonValue::Int(RetryPolicy::new(a1, a3, 16).delay_for(a2) as i64))])),
                "cb" => {
                    let mut cb = CircuitBreaker::new(a1);
                    for _ in 0..a2 { cb.record_failure(); }
                    Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("state", JsonValue::Str(cb.state_name().into()))]))
                }
                other => Err(format!("unknown resilience op '{}'", other)),
            }
        })()),
        "fb_doc_auth" => Some((|| {
            let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
            let input = args.get("input").and_then(|v| v.as_str()).ok_or("missing input")?;
            let arg2 = args.get("arg2").and_then(|v| v.as_str()).unwrap_or("");
            match op {
                "yaml" => Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("values", JsonValue::Object(parse_yaml_flat(input).into_iter().map(|(k, v)| (k, JsonValue::Str(v))).collect()))])),
                "schema" => Ok(validate_json_schema(&parse_json(input)?, &parse_json(arg2)?)),
                "md" => Ok(parse_markdown_outline(input)),
                "jwt-sign" => Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("token", JsonValue::Str(jwt_sign_hs256(input, arg2)))])),
                "jwt-verify" => {
                    let now = match args.get("now_secs") { Some(JsonValue::Int(n)) if *n >= 0 => *n as u64, _ => 1000 };
                    Ok(jwt_verify_hs256(input, arg2, now, 60))
                }
                other => Err(format!("unknown doc op '{}'", other)),
            }
        })()),
        "fb_decimal_time" => Some((|| {
            let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
            let a = args.get("a").and_then(|v| v.as_str()).ok_or("missing a")?;
            let b = args.get("b").and_then(|v| v.as_str()).unwrap_or("");
            match op {
                "dec-add" => Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(Decimal::parse(a)?.checked_add(Decimal::parse(b)?)?.format()))])),
                "dec-sub" => Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(Decimal::parse(a)?.checked_sub(Decimal::parse(b)?)?.format()))])),
                "dec-bps" => Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", JsonValue::Str(Decimal::parse(a)?.apply_bps(b.parse().map_err(|_| "invalid bps")?)?.format()))])),
                "time-parse" => Ok(DateTimeUtc::parse_rfc3339(a)?.to_json()),
                "time-add" => Ok(DateTimeUtc(DateTimeUtc::parse_rfc3339(a)?.0 + b.parse::<i64>().map_err(|_| "invalid secs")?).to_json()),
                "time-diff" => Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("diff_secs", JsonValue::Int(DateTimeUtc::parse_rfc3339(b)?.0 - DateTimeUtc::parse_rfc3339(a)?.0))])),
                other => Err(format!("unknown decimal_time op '{}'", other)),
            }
        })()),
        "fb_ratchet" => Some({
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let base = args.get("baseline").and_then(|v| v.as_str()).map(Path::new);
            let wbase = args.get("write_baseline").and_then(|v| v.as_str()).map(Path::new);
            ratchet_diff(Path::new(dir), base, wbase).map(|(_, j)| j)
        }),
        "fb_sarif" => Some({
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let out = args.get("out_path").and_then(|v| v.as_str()).map(Path::new);
            export_sarif(Path::new(dir), out)
        }),
        "fb_eval" => Some((|| {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let expr = args.get("expr").and_then(|v| v.as_str()).ok_or("missing expr")?;
            eval_expr_in_file(Path::new(file), expr)
        })()),
        "fb_pipeline" => Some((|| {
            let steps = match args.get("steps") {
                Some(JsonValue::Array(arr)) => arr,
                _ => return Err("missing steps array".into()),
            };
            Ok(run_pipeline(pool, re_cfg, steps)?.1)
        })()),
        "fb_rewrite" => Some({
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let apply = args.get("apply").and_then(|v| v.as_bool()).unwrap_or(false);
            rewrite_workspace(Path::new(dir), apply)
        }),
        _ => None,
    }
}
