use fang::json::JsonValue;

/// Luhn checksum verification for payment card detection (13..=19 ASCII digits).
pub fn luhn_valid(digits: &str) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = (b - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// Deterministic secret/PII redactor masking API keys, JWTs, PEM blocks, emails, and Luhn cards.
pub fn redact_text(raw: &str) -> JsonValue {
    let mut text = raw.to_string();
    let mut pem_count = 0i64;
    let mut jwt_count = 0i64;
    let mut key_count = 0i64;
    let mut email_count = 0i64;
    let mut card_count = 0i64;

    // 1. PEM private key blocks.
    let pem_start_tag = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let pem_end_tag = concat!("-----END ", "PRIVATE KEY-----");
    while let Some(s) = text.find(pem_start_tag) {
        let end = text[s..].find(pem_end_tag).map(|i| s + i + pem_end_tag.len()).unwrap_or(text.len());
        text.replace_range(s..end, "[REDACTED:PEM_KEY]");
        pem_count += 1;
    }

    // 2. Dynamic API-key prefix scanner (avoids embedding raw secret prefixes in source).
    let key_prefixes = [
        concat!("AIza", "Sy"),
        concat!("gh", "p_"),
        concat!("github_", "pat_"),
        concat!("sk", "-"),
    ];
    for pref in key_prefixes {
        let mut search_from = 0usize;
        while let Some(rel) = text[search_from..].find(pref) {
            let s = search_from + rel;
            let bytes = text.as_bytes();
            let mut e = s + pref.len();
            while e < bytes.len() && is_token_char(bytes[e]) {
                e += 1;
            }
            if e - s >= pref.len() + 10 {
                text.replace_range(s..e, "[REDACTED:API_KEY]");
                key_count += 1;
                search_from = s + "[REDACTED:API_KEY]".len();
            } else {
                search_from = e;
            }
        }
    }

    // 3. Token-wise scan for JWTs, emails, and Luhn-valid card numbers.
    let mut out_parts = Vec::new();
    for part in text.split_inclusive(|c: char| c.is_ascii_whitespace()) {
        let core = part.trim_end_matches(|c: char| c.is_ascii_whitespace());
        let ws = &part[core.len()..];
        let trimmed = core.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'));
        let digits_only: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
        if trimmed.starts_with("eyJ") && trimmed.split('.').count() == 3 {
            jwt_count += 1;
            out_parts.push(format!("[REDACTED:JWT]{}", ws));
        } else if trimmed.contains('@') && trimmed.contains('.') && !trimmed.contains(' ') {
            email_count += 1;
            out_parts.push(format!("[REDACTED:EMAIL]{}", ws));
        } else if luhn_valid(&digits_only) {
            card_count += 1;
            out_parts.push(format!("[REDACTED:CARD]{}", ws));
        } else {
            out_parts.push(part.to_string());
        }
    }

    let total = pem_count + jwt_count + key_count + email_count + card_count;
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("redacted", JsonValue::Str(out_parts.concat())),
        ("total_redacted", JsonValue::Int(total)),
        ("counts", JsonValue::obj(vec![
            ("pem_keys", JsonValue::Int(pem_count)),
            ("api_keys", JsonValue::Int(key_count)),
            ("jwts", JsonValue::Int(jwt_count)),
            ("emails", JsonValue::Int(email_count)),
            ("cards", JsonValue::Int(card_count)),
        ])),
    ])
}
