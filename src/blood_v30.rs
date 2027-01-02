use std::collections::BTreeSet;

use fang::json::JsonValue;

use crate::crypto_merkle::{bytes_to_hex, hmac_sha256, sha256_bytes};
use crate::verified_kernel::blood_v30_kernel;

const MAX_BIBTEX_BYTES: usize = 256 * 1024;
const MAX_BIBTEX_ENTRIES: usize = 2048;

/// Extracts the identifier right after a keyword prefix (e.g. `trait Foo`).
fn ident_after<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(prefix)?;
    let name = rest
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
        .next()?
        .trim();
    if name.is_empty() { None } else { Some(name) }
}

/// Checks `@sealed` trait/service/struct access and `impl` visibility rules from Blood v0.0.29,
/// guarded by `blood_v30_kernel::sealed_access_allowed` and `impl_visibility_valid`.
pub fn check_sealed_and_impl_visibility(source: &str, same_package: bool) -> (bool, JsonValue) {
    let mut sealed_names: BTreeSet<String> = BTreeSet::new();
    let mut priv_names: BTreeSet<String> = BTreeSet::new();
    let mut diagnostics: Vec<JsonValue> = Vec::new();
    let mut pending_sealed = false;
    let mut in_impl_or_layer = false;
    let mut brace_depth: i32 = 0;

    for (idx, line) in source.lines().enumerate() {
        let line_no = (idx + 1) as i64;
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        if t == "@sealed" {
            pending_sealed = true;
            continue;
        }
        let is_priv_decl = t.starts_with("priv ");
        let body_t = t
            .strip_prefix("pub ")
            .or_else(|| t.strip_prefix("priv "))
            .unwrap_or(t);
        if let Some(name) = ident_after(body_t, "trait ")
            .or_else(|| ident_after(body_t, "service "))
            .or_else(|| ident_after(body_t, "struct "))
        {
            if pending_sealed {
                sealed_names.insert(name.to_string());
                pending_sealed = false;
            }
            if is_priv_decl {
                priv_names.insert(name.to_string());
            }
        } else if !t.starts_with('@') {
            pending_sealed = false;
        }

        if !in_impl_or_layer {
            let is_pub_impl = t.starts_with("pub impl ")
                || (t.starts_with("@derive") && t.contains(" pub impl "));
            let is_priv_impl = t.starts_with("priv impl ");
            if is_pub_impl {
                if !blood_v30_kernel::impl_visibility_valid(true, false, false) {
                    diagnostics.push(JsonValue::obj(vec![
                        ("line", JsonValue::Int(line_no)),
                        ("kind", JsonValue::Str("syntax_error".into())),
                        ("message", JsonValue::Str("`pub impl` and `@derive pub impl` are forbidden".into())),
                    ]));
                }
            } else if is_priv_impl {
                let target = t.strip_prefix("priv impl ").unwrap_or("");
                let has_priv = priv_names.iter().any(|p| target.contains(p.as_str()));
                if !blood_v30_kernel::impl_visibility_valid(false, true, has_priv) {
                    diagnostics.push(JsonValue::obj(vec![
                        ("line", JsonValue::Int(line_no)),
                        ("kind", JsonValue::Str("privacy_violation".into())),
                        ("message", JsonValue::Str("`priv impl` requires a `priv` declaration in its head or bounds".into())),
                    ]));
                }
            }

            if t.starts_with("impl ") || t.starts_with("priv impl ") || t.starts_with("pub impl ") {
                let head = t.split('{').next().unwrap_or(t);
                for s in &sealed_names {
                    if head.contains(s.as_str()) && !blood_v30_kernel::sealed_access_allowed(true, same_package) {
                        diagnostics.push(JsonValue::obj(vec![
                            ("line", JsonValue::Int(line_no)),
                            ("kind", JsonValue::Str("sealed_violation".into())),
                            ("message", JsonValue::Str(format!("cannot implement `@sealed` declaration `{}` outside its package", s))),
                        ]));
                    }
                }
                if t.contains('{') {
                    in_impl_or_layer = true;
                    brace_depth = 0;
                }
            } else if t.starts_with("layer ") {
                if let Some((_, rhs)) = t.split_once(':') {
                    let target = rhs.split('{').next().unwrap_or(rhs).trim();
                    if sealed_names.contains(target) && !blood_v30_kernel::sealed_access_allowed(true, same_package) {
                        diagnostics.push(JsonValue::obj(vec![
                            ("line", JsonValue::Int(line_no)),
                            ("kind", JsonValue::Str("sealed_violation".into())),
                            ("message", JsonValue::Str(format!("cannot provide layer for `@sealed` service `{}` outside its package", target))),
                        ]));
                    }
                }
                if t.contains('{') {
                    in_impl_or_layer = true;
                    brace_depth = 0;
                }
            } else if let Some(after_new) = t.strip_prefix("new ") {
                let ty = after_new
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if sealed_names.contains(ty) && !blood_v30_kernel::sealed_access_allowed(true, same_package) {
                    diagnostics.push(JsonValue::obj(vec![
                        ("line", JsonValue::Int(line_no)),
                        ("kind", JsonValue::Str("sealed_violation".into())),
                        ("message", JsonValue::Str(format!("cannot construct `@sealed` struct `{}` outside its package", ty))),
                    ]));
                }
            }
        } else if t.starts_with("pub fn ") || t.starts_with("priv fn ") {
            diagnostics.push(JsonValue::obj(vec![
                ("line", JsonValue::Int(line_no)),
                ("kind", JsonValue::Str("syntax_error".into())),
                ("message", JsonValue::Str("`pub`/`priv` visibility modifiers are forbidden on `impl`/`layer` methods".into())),
            ]));
        }

        if in_impl_or_layer {
            for ch in t.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            if brace_depth <= 0 {
                in_impl_or_layer = false;
                brace_depth = 0;
            }
        }
    }

    let ok = diagnostics.is_empty();
    let payload = JsonValue::obj(vec![
        ("ok", JsonValue::Bool(ok)),
        ("same_package", JsonValue::Bool(same_package)),
        ("sealed_declarations", JsonValue::Array(sealed_names.into_iter().map(JsonValue::Str).collect())),
        ("diagnostics", JsonValue::Array(diagnostics)),
    ]);
    (ok, payload)
}

/// Captured structured record matching Blood v0.0.29 `std.Log.Sim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    pub kind: String,
    pub level: String,
    pub message: String,
    pub fields: Vec<(String, String)>,
}

impl LogRecord {
    pub fn to_json(&self) -> JsonValue {
        let fields = JsonValue::Object(
            self.fields
                .iter()
                .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
                .collect(),
        );
        JsonValue::obj(vec![
            ("kind", JsonValue::Str(self.kind.clone())),
            ("level", JsonValue::Str(self.level.clone())),
            ("message", JsonValue::Str(self.message.clone())),
            ("fields", fields),
        ])
    }
}

/// Bounded in-memory log & span simulator matching Blood v0.0.29 `std.Log.Sim`.
#[derive(Debug, Clone)]
pub struct LogSim {
    max_cap: usize,
    items: Vec<LogRecord>,
    dropped: usize,
}

impl LogSim {
    pub fn new(cap: usize) -> Self {
        let clamped = cap.clamp(1, blood_v30_kernel::MAX_LOG_SIM_RECORDS as usize);
        Self { max_cap: clamped, items: Vec::new(), dropped: 0 }
    }

    fn push(&mut self, rec: LogRecord) -> bool {
        if !blood_v30_kernel::log_sim_can_push(self.items.len() as u64, self.max_cap as u64) {
            self.dropped += 1;
            return false;
        }
        let next = blood_v30_kernel::log_sim_next_count(self.items.len() as u64, self.max_cap as u64);
        self.items.push(rec);
        debug_assert_eq!(self.items.len() as u64, next);
        true
    }

    pub fn info(&mut self, message: &str, fields: Vec<(String, String)>) -> bool {
        self.push(LogRecord { kind: "event".into(), level: "info".into(), message: message.into(), fields })
    }

    pub fn warn(&mut self, message: &str, fields: Vec<(String, String)>) -> bool {
        self.push(LogRecord { kind: "event".into(), level: "warn".into(), message: message.into(), fields })
    }

    pub fn error(&mut self, message: &str, fields: Vec<(String, String)>) -> bool {
        self.push(LogRecord { kind: "event".into(), level: "error".into(), message: message.into(), fields })
    }

    pub fn span(&mut self, name: &str, fields: Vec<(String, String)>) -> bool {
        self.push(LogRecord { kind: "span".into(), level: "span".into(), message: name.into(), fields })
    }

    pub fn records(&self) -> &[LogRecord] {
        &self.items
    }

    pub fn events(&self) -> Vec<&LogRecord> {
        self.items.iter().filter(|r| r.kind == "event").collect()
    }

    pub fn spans(&self) -> Vec<&LogRecord> {
        self.items.iter().filter(|r| r.kind == "span").collect()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn drain(&mut self) -> Vec<LogRecord> {
        std::mem::take(&mut self.items)
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.dropped = 0;
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("capacity", JsonValue::Int(self.max_cap as i64)),
            ("len", JsonValue::Int(self.items.len() as i64)),
            ("event_count", JsonValue::Int(self.events().len() as i64)),
            ("span_count", JsonValue::Int(self.spans().len() as i64)),
            ("dropped", JsonValue::Int(self.dropped as i64)),
            ("records", JsonValue::Array(self.items.iter().map(LogRecord::to_json).collect())),
        ])
    }
}

fn uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Pure-Rust zero-FFI AWS4-HMAC-SHA256 signer & presigned URL helper (`pkg/s3/sigv4`, Blood v0.0.29).
#[allow(clippy::too_many_arguments)]
pub fn s3_sigv4_sign(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    region: &str,
    service: &str,
    amz_date: &str,
    access_key: &str,
    secret_key: &str,
    payload: &[u8],
    presign_expires: Option<u64>,
) -> Result<JsonValue, String> {
    if amz_date.len() != 16 || !amz_date.ends_with('Z') || amz_date.as_bytes()[8] != b'T' {
        return Err("amz_date must match YYYYMMDDTHHMMSSZ".into());
    }
    let date_stamp = &amz_date[..8];
    if !date_stamp.bytes().all(|b| b.is_ascii_digit()) {
        return Err("amz_date prefix must be 8 ASCII digits".into());
    }
    let credential_scope = format!("{}/{}/{}/aws4_request", date_stamp, region, service);
    let mut k_secret = Vec::with_capacity(4 + secret_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_key.as_bytes());
    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");

    let (eff_query, canonical_headers, signed_headers, payload_hash) = match presign_expires {
        Some(secs) => {
            if !blood_v30_kernel::sigv4_expiry_ok(secs) {
                return Err(format!(
                    "presign_expires {} out of verified bounds [1, {}]",
                    secs,
                    blood_v30_kernel::MAX_SIGV4_EXPIRY_SECS
                ));
            }
            let mut params: Vec<(String, String)> = canonical_query
                .split('&')
                .filter(|p| !p.is_empty())
                .map(|p| match p.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (p.to_string(), String::new()),
                })
                .collect();
            let cred = format!("{}/{}", access_key, credential_scope);
            params.push(("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into()));
            params.push(("X-Amz-Credential".into(), uri_encode(&cred)));
            params.push(("X-Amz-Date".into(), amz_date.to_string()));
            params.push(("X-Amz-Expires".into(), secs.to_string()));
            params.push(("X-Amz-SignedHeaders".into(), "host".into()));
            params.sort();
            let q = params
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect::<Vec<_>>()
                .join("&");
            (q, format!("host:{}\n", host), "host", "UNSIGNED-PAYLOAD".to_string())
        }
        None => {
            let ph = bytes_to_hex(&sha256_bytes(payload));
            let ch = format!("host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n", host, ph, amz_date);
            (canonical_query.to_string(), ch, "host;x-amz-content-sha256;x-amz-date", ph)
        }
    };

    let uri = if canonical_uri.is_empty() { "/" } else { canonical_uri };
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        uri,
        eff_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );
    let cr_hash = bytes_to_hex(&sha256_bytes(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{}\n{}\n{}", amz_date, credential_scope, cr_hash);
    let signature = bytes_to_hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, credential_scope, signed_headers, signature
    );
    let presigned_url = presign_expires.map(|_| {
        JsonValue::Str(format!("https://{}{}?{}&X-Amz-Signature={}", host, uri, eff_query, signature))
    });

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("algorithm", JsonValue::Str("AWS4-HMAC-SHA256".into())),
        ("credential_scope", JsonValue::Str(credential_scope)),
        ("signed_headers", JsonValue::Str(signed_headers.into())),
        ("payload_sha256", JsonValue::Str(payload_hash)),
        ("canonical_request_sha256", JsonValue::Str(cr_hash)),
        ("signature", JsonValue::Str(signature)),
        ("authorization_header", JsonValue::Str(authorization_header)),
        ("presigned_url", presigned_url.unwrap_or(JsonValue::Null)),
    ]))
}

/// Checks Blood v0.0.30 `pkg/grammar` cumulative tag-dispatch limits (`ERR_LIMIT`).
pub fn check_grammar_bounds(states: u64, suffixes: u64) -> (bool, JsonValue) {
    let ok = blood_v30_kernel::grammar_bounds_ok(states, suffixes);
    let err = if ok { JsonValue::Null } else { JsonValue::Str("ERR_LIMIT".into()) };
    let payload = JsonValue::obj(vec![
        ("ok", JsonValue::Bool(ok)),
        ("states", JsonValue::Int(states as i64)),
        ("suffixes", JsonValue::Int(suffixes as i64)),
        ("max_states", JsonValue::Int(blood_v30_kernel::MAX_GRAMMAR_STATES as i64)),
        ("max_suffixes", JsonValue::Int(blood_v30_kernel::MAX_GRAMMAR_SUFFIXES as i64)),
        ("error", err),
    ]);
    (ok, payload)
}

/// Bounded pure-Rust BibTeX parser matching Blood v0.0.29 `pkg/bibtex` (source-order entries).
pub fn parse_bibtex(input: &str) -> Result<JsonValue, String> {
    if input.len() > MAX_BIBTEX_BYTES {
        return Err(format!("bibtex input exceeds {} bytes", MAX_BIBTEX_BYTES));
    }
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut entries: Vec<JsonValue> = Vec::new();

    while i < bytes.len() {
        while i < bytes.len() && bytes[i] != b'@' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if entries.len() >= MAX_BIBTEX_ENTRIES {
            return Err(format!("bibtex exceeds {} entries", MAX_BIBTEX_ENTRIES));
        }
        i += 1; // skip '@'
        let type_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let entry_type = input[type_start..i].to_ascii_lowercase();
        if entry_type.is_empty() {
            return Err(format!("missing BibTeX entry type at byte {}", type_start));
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'{' {
            return Err(format!("expected '{{' after @{} at byte {}", entry_type, i));
        }
        i += 1; // skip '{'

        // Read citekey up to ','
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'}' {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(format!("unclosed BibTeX entry @{}", entry_type));
        }
        let citekey = input[key_start..i].trim().to_string();
        if citekey.is_empty() {
            return Err(format!("missing citation key in @{}", entry_type));
        }
        let mut fields: Vec<(String, JsonValue)> = Vec::new();
        if bytes[i] == b',' {
            i += 1;
        }

        loop {
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(format!("unclosed BibTeX entry @{}({})", entry_type, citekey));
            }
            if bytes[i] == b'}' {
                i += 1;
                break;
            }
            let fk_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-') {
                i += 1;
            }
            let field_name = input[fk_start..i].to_ascii_lowercase();
            if field_name.is_empty() {
                return Err(format!("invalid field name in @{}({}) at byte {}", entry_type, citekey, fk_start));
            }
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b'=' {
                return Err(format!("expected '=' after field '{}' in @{}", field_name, citekey));
            }
            i += 1; // skip '='
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(format!("missing value for field '{}' in @{}", field_name, citekey));
            }
            let val = if bytes[i] == b'{' {
                i += 1;
                let vs = i;
                let mut depth = 1usize;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'{' {
                        depth += 1;
                    } else if bytes[i] == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
                if depth != 0 {
                    return Err(format!("unclosed '{{' in field '{}' of @{}", field_name, citekey));
                }
                let s = input[vs..i].trim().to_string();
                i += 1;
                s
            } else if bytes[i] == b'"' {
                i += 1;
                let vs = i;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(format!("unclosed '\"' in field '{}' of @{}", field_name, citekey));
                }
                let s = input[vs..i].trim().to_string();
                i += 1;
                s
            } else {
                let vs = i;
                while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'}' {
                    i += 1;
                }
                input[vs..i].trim().to_string()
            };
            fields.push((field_name, JsonValue::Str(val)));
        }

        entries.push(JsonValue::obj(vec![
            ("entry_type", JsonValue::Str(entry_type)),
            ("citekey", JsonValue::Str(citekey)),
            ("fields", JsonValue::Object(fields)),
        ]));
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("count", JsonValue::Int(entries.len() as i64)),
        ("entries", JsonValue::Array(entries)),
    ]))
}
