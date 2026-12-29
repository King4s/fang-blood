use std::collections::BTreeMap;

use fang::cert::sha256_hex;
use fang::json::{parse_json, JsonValue};

use crate::std_batteries::{base64_decode, base64_encode, hex_decode};
use crate::verified_kernel::jwt_policy_kernel;

/// Zero-dependency nested YAML parser supporting indentation keys (`a.b.c`),
/// quoted/unquoted scalars, comments, and `- item` lists.
pub fn parse_yaml_flat(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut list_idx: BTreeMap<String, usize> = BTreeMap::new();

    for line in raw.lines() {
        let trimmed_end = line.trim_end();
        let t = trimmed_end.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        while stack.last().map(|(ind, _)| *ind >= indent).unwrap_or(false) {
            stack.pop();
        }
        if let Some(item) = t.strip_prefix("- ") {
            let prefix = stack.iter().map(|(_, k)| k.as_str()).collect::<Vec<_>>().join(".");
            let idx = list_idx.entry(prefix.clone()).or_insert(0);
            let key = if prefix.is_empty() {
                format!("[{}]", *idx)
            } else {
                format!("{}[{}]", prefix, *idx)
            };
            out.insert(key, item.trim().trim_matches('"').trim_matches('\'').to_string());
            *idx += 1;
            continue;
        }
        if let Some((k_raw, v_raw)) = t.split_once(':') {
            let k = k_raw.trim().to_string();
            let v = v_raw.trim();
            if v.is_empty() {
                stack.push((indent, k));
            } else {
                let mut parts: Vec<&str> = stack.iter().map(|(_, s)| s.as_str()).collect();
                parts.push(&k);
                let val = v.trim_matches('"').trim_matches('\'').to_string();
                out.insert(parts.join("."), val);
            }
        }
    }
    out
}

fn json_type_name(v: &JsonValue) -> &'static str {
    match v {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "boolean",
        JsonValue::Int(_) => "integer",
        JsonValue::Float(_) => "number",
        JsonValue::Str(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

fn validate_node(instance: &JsonValue, schema: &JsonValue, path: &str, errors: &mut Vec<String>) {
    if let Some(expected_type) = schema.get("type").and_then(|v| v.as_str()) {
        let actual = json_type_name(instance);
        let ok = expected_type == actual || (expected_type == "number" && actual == "integer");
        if !ok {
            errors.push(format!("{}: expected type '{}', got '{}'", path, expected_type, actual));
        }
    }
    if let Some(JsonValue::Array(enum_vals)) = schema.get("enum") {
        if !enum_vals.iter().any(|e| e == instance) {
            errors.push(format!("{}: value not in enum", path));
        }
    }
    if let JsonValue::Int(n) = instance {
        if let Some(JsonValue::Int(min)) = schema.get("minimum") {
            if n < min {
                errors.push(format!("{}: {} < minimum {}", path, n, min));
            }
        }
        if let Some(JsonValue::Int(max)) = schema.get("maximum") {
            if n > max {
                errors.push(format!("{}: {} > maximum {}", path, n, max));
            }
        }
    }
    if let JsonValue::Object(_) = instance {
        if let Some(JsonValue::Array(reqs)) = schema.get("required") {
            for r in reqs {
                if let Some(key) = r.as_str() {
                    if instance.get(key).is_none() {
                        errors.push(format!("{}: missing required property '{}'", path, key));
                    }
                }
            }
        }
        if let Some(JsonValue::Object(props)) = schema.get("properties") {
            for (k, sub_schema) in props {
                if let Some(val) = instance.get(k) {
                    validate_node(val, sub_schema, &format!("{}.{}", path, k), errors);
                }
            }
        }
    }
}

/// Validates a JSON value against a JSON Schema subset (`type`, `required`, `properties`, `minimum`, `maximum`, `enum`).
pub fn validate_json_schema(instance: &JsonValue, schema: &JsonValue) -> JsonValue {
    let mut errors = Vec::new();
    validate_node(instance, schema, "$", &mut errors);
    let ok = errors.is_empty();
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(ok)),
        ("error_count", JsonValue::Int(errors.len() as i64)),
        ("errors", JsonValue::Array(errors.into_iter().map(JsonValue::Str).collect())),
    ])
}

/// Extracts Markdown headings and fenced code blocks into a structured AST outline.
pub fn parse_markdown_outline(raw: &str) -> JsonValue {
    let mut headings = Vec::new();
    let mut code_blocks = Vec::new();
    let mut in_fence = false;
    let mut fence_lang = String::new();
    let mut fence_start = 0usize;
    let mut fence_lines = 0usize;

    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("```") {
            if !in_fence {
                in_fence = true;
                fence_lang = rest.trim().to_string();
                fence_start = idx + 1;
                fence_lines = 0;
            } else {
                in_fence = false;
                code_blocks.push(JsonValue::obj(vec![
                    ("lang", JsonValue::Str(fence_lang.clone())),
                    ("line", JsonValue::Int(fence_start as i64)),
                    ("lines", JsonValue::Int(fence_lines as i64)),
                ]));
            }
            continue;
        }
        if in_fence {
            fence_lines += 1;
            continue;
        }
        let hashes = t.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) && t.as_bytes().get(hashes) == Some(&b' ') {
            headings.push(JsonValue::obj(vec![
                ("level", JsonValue::Int(hashes as i64)),
                ("text", JsonValue::Str(t[hashes + 1..].trim().to_string())),
                ("line", JsonValue::Int((idx + 1) as i64)),
            ]));
        }
    }

    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("heading_count", JsonValue::Int(headings.len() as i64)),
        ("code_block_count", JsonValue::Int(code_blocks.len() as i64)),
        ("headings", JsonValue::Array(headings)),
        ("code_blocks", JsonValue::Array(code_blocks)),
    ])
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let hex = sha256_hex(data);
    let raw = hex_decode(&hex).unwrap_or_default();
    let mut out = [0u8; 32];
    let n = raw.len().min(32);
    out[..n].copy_from_slice(&raw[..n]);
    out
}

/// RFC-2104 HMAC-SHA256 built directly on Fang's `sha256_hex` (dev/test only; unaudited).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    let mut outer = Vec::with_capacity(96);
    for &kb in &k_block {
        inner.push(kb ^ 0x36);
        outer.push(kb ^ 0x5C);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256_bytes(&inner);
    outer.extend_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

fn b64url_encode(data: &[u8]) -> String {
    base64_encode(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut padded = s.replace('-', "+").replace('_', "/");
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    base64_decode(&padded)
}

/// Signs an HS256 JWT token for dev/test workflows (NOT audited for production crypto).
pub fn jwt_sign_hs256(payload_json: &str, secret: &str) -> String {
    let header_b64 = b64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_b64 = b64url_encode(payload_json.as_bytes());
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    format!("{}.{}", signing_input, b64url_encode(&sig))
}

/// Verifies an HS256 JWT signature and enforces `exp`/`nbf` via `jwt_policy_kernel`.
pub fn jwt_verify_hs256(token: &str, secret: &str, now_secs: u64, skew_secs: u64) -> JsonValue {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str("expected 3 JWT segments".into()))]);
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let expected = b64url_encode(&hmac_sha256(secret.as_bytes(), signing_input.as_bytes()));
    if expected != parts[2] {
        return JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str("signature mismatch".into()))]);
    }
    let Ok(payload_bytes) = b64url_decode(parts[1]) else {
        return JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str("invalid payload encoding".into()))]);
    };
    let Ok(payload_str) = String::from_utf8(payload_bytes) else {
        return JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str("non-UTF8 payload".into()))]);
    };
    let Ok(payload) = parse_json(&payload_str) else {
        return JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str("invalid payload JSON".into()))]);
    };

    let safe_skew = skew_secs.min(jwt_policy_kernel::MAX_CLOCK_SKEW_SECS);
    let safe_now = now_secs.min(jwt_policy_kernel::MAX_EPOCH_SECS);
    if let Some(JsonValue::Int(exp)) = payload.get("exp") {
        let safe_exp = (*exp).max(0) as u64;
        if safe_exp <= jwt_policy_kernel::MAX_EPOCH_SECS
            && !jwt_policy_kernel::jwt_not_expired(safe_now, safe_exp, safe_skew)
        {
            return JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str("token expired (jwt_policy_kernel)".into()))]);
        }
    }
    if let Some(JsonValue::Int(nbf)) = payload.get("nbf") {
        let safe_nbf = (*nbf).max(0) as u64;
        if safe_nbf <= jwt_policy_kernel::MAX_EPOCH_SECS
            && !jwt_policy_kernel::jwt_not_before_ok(safe_now, safe_nbf, safe_skew)
        {
            return JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str("token not yet valid (jwt_policy_kernel)".into()))]);
        }
    }

    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("payload", payload),
        ("note", JsonValue::Str("dev/test HS256 (unaudited)".into())),
    ])
}
