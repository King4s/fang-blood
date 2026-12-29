use fang::json::JsonValue;

use crate::verified_kernel::asn1_kernel;

fn decode_oid(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut parts = vec![(bytes[0] / 40).to_string(), (bytes[0] % 40).to_string()];
    let mut val = 0u64;
    for &b in &bytes[1..] {
        val = (val << 7) | ((b & 0x7F) as u64);
        if (b & 0x80) == 0 {
            parts.push(val.to_string());
            val = 0;
        }
    }
    parts.join(".")
}

fn parse_len(data: &[u8], off: &mut usize) -> Result<usize, String> {
    let first = *data.get(*off).ok_or("truncated DER length")?;
    *off += 1;
    if (first & 0x80) == 0 {
        return Ok(first as usize);
    }
    let nbytes = (first & 0x7F) as usize;
    if nbytes == 0 || nbytes > 4 || *off + nbytes > data.len() {
        return Err("invalid DER long-form length".into());
    }
    let mut len = 0usize;
    for _ in 0..nbytes {
        len = (len << 8) | (data[*off] as usize);
        *off += 1;
    }
    Ok(len)
}

fn parse_tlv(data: &[u8], off: &mut usize, depth: u64) -> Result<JsonValue, String> {
    if !asn1_kernel::der_depth_ok(depth) {
        return Err("DER nesting exceeds MAX_DER_DEPTH (32)".into());
    }
    let tag = *data.get(*off).ok_or("truncated DER tag")?;
    *off += 1;
    let len = parse_len(data, off)?;
    if data.len() > asn1_kernel::MAX_DER_LEN as usize
        || !asn1_kernel::der_tlv_bounds_ok(data.len() as u64, *off as u64, len as u64)
    {
        return Err("DER TLV exceeds buffer bounds".into());
    }
    let val = &data[*off..*off + len];
    *off += len;

    let (kind, decoded) = match tag {
        0x02 => ("INTEGER", JsonValue::Int(val.iter().fold(0i64, |a, &b| (a << 8) | (b as i64)))),
        0x04 => ("OCTET_STRING", JsonValue::Str(crate::crypto_merkle::bytes_to_hex(val))),
        0x05 => ("NULL", JsonValue::Null),
        0x06 => ("OID", JsonValue::Str(decode_oid(val))),
        0x0C | 0x13 | 0x16 | 0x17 => ("STRING", JsonValue::Str(String::from_utf8_lossy(val).to_string())),
        0x30 | 0x31 => {
            let mut inner_off = 0usize;
            let mut items = Vec::new();
            while inner_off < val.len() {
                items.push(parse_tlv(val, &mut inner_off, depth + 1)?);
            }
            (if tag == 0x30 { "SEQUENCE" } else { "SET" }, JsonValue::Array(items))
        }
        other => {
            return Ok(JsonValue::obj(vec![
                ("tag", JsonValue::Int(other as i64)),
                ("kind", JsonValue::Str("RAW".into())),
                ("hex", JsonValue::Str(crate::crypto_merkle::bytes_to_hex(val))),
            ]));
        }
    };
    Ok(JsonValue::obj(vec![
        ("tag", JsonValue::Int(tag as i64)),
        ("kind", JsonValue::Str(kind.into())),
        ("len", JsonValue::Int(len as i64)),
        ("value", decoded),
    ]))
}

/// Zero-dependency ASN.1 DER TLV decoder guarded by `asn1_kernel`.
pub fn parse_der(data: &[u8]) -> Result<JsonValue, String> {
    if data.is_empty() || data.len() > asn1_kernel::MAX_DER_LEN as usize {
        return Err("empty or oversized DER input".into());
    }
    let mut off = 0usize;
    let node = parse_tlv(data, &mut off, 0)?;
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("bytes_consumed", JsonValue::Int(off as i64)),
        ("root", node),
    ]))
}
