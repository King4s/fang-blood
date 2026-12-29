use fang::json::JsonValue;

use crate::verified_kernel::wire_kernel;

/// Parses a raw HTTP/1.1 request message into structured JSON.
pub fn parse_http1_request(raw: &str) -> Result<JsonValue, String> {
    let norm = raw.replace("\r\n", "\n");
    let (head, body) = norm.split_once("\n\n").unwrap_or((&norm, ""));
    let mut lines = head.lines();
    let start = lines.next().ok_or("empty HTTP request")?;
    let mut sp = start.split_whitespace();
    let method = sp.next().ok_or("missing HTTP method")?;
    let path = sp.next().ok_or("missing HTTP path")?;
    let version = sp.next().unwrap_or("HTTP/1.1");
    let mut headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), JsonValue::Str(v.trim().to_string())));
        }
    }
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("method", JsonValue::Str(method.to_string())),
        ("path", JsonValue::Str(path.to_string())),
        ("version", JsonValue::Str(version.to_string())),
        ("headers", JsonValue::Object(headers)),
        ("body", JsonValue::Str(body.to_string())),
    ]))
}

pub fn encode_http1_response(status: u16, reason: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    )
}

/// Encodes an RFC-6455 WebSocket frame guarded by `wire_kernel::ws_frame_len_ok`.
pub fn ws_encode_frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Result<Vec<u8>, String> {
    if !wire_kernel::ws_frame_len_ok(payload.len() as u64) {
        return Err("WebSocket payload exceeds MAX_WS_PAYLOAD (wire_kernel)".into());
    }
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    let mask_bit = if mask.is_some() { 0x80u8 } else { 0 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= 65535 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if let Some(m) = mask {
        out.extend_from_slice(&m);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ m[i % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    Ok(out)
}

pub fn ws_decode_frame(frame: &[u8]) -> Result<(u8, Vec<u8>), String> {
    if frame.len() < 2 {
        return Err("truncated WebSocket frame".into());
    }
    let opcode = frame[0] & 0x0F;
    let masked = (frame[1] & 0x80) != 0;
    let len_byte = (frame[1] & 0x7F) as usize;
    let (payload_len, mut off) = if len_byte <= 125 {
        (len_byte, 2)
    } else if len_byte == 126 {
        if frame.len() < 4 {
            return Err("truncated 16-bit WS length".into());
        }
        (u16::from_be_bytes([frame[2], frame[3]]) as usize, 4)
    } else {
        if frame.len() < 10 {
            return Err("truncated 64-bit WS length".into());
        }
        let n = u64::from_be_bytes([
            frame[2], frame[3], frame[4], frame[5],
            frame[6], frame[7], frame[8], frame[9],
        ]);
        (n as usize, 10)
    };
    if !wire_kernel::ws_frame_len_ok(payload_len as u64) {
        return Err("WebSocket frame exceeds MAX_WS_PAYLOAD".into());
    }
    let mask = if masked {
        if off + 4 > frame.len() {
            return Err("truncated WS mask".into());
        }
        let m = [frame[off], frame[off + 1], frame[off + 2], frame[off + 3]];
        off += 4;
        Some(m)
    } else {
        None
    };
    if off + payload_len > frame.len() {
        return Err("truncated WS payload".into());
    }
    let mut payload = frame[off..off + payload_len].to_vec();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    Ok((opcode, payload))
}

pub fn proto_encode_varint(mut val: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
    out
}

fn proto_decode_varint(data: &[u8], off: &mut usize) -> Result<u64, String> {
    let mut res = 0u64;
    let mut shift = 0u32;
    let mut count = 0u64;
    loop {
        if !wire_kernel::varint_step_ok(count) {
            return Err("Protobuf varint exceeds MAX_VARINT_BYTES".into());
        }
        let b = *data.get(*off).ok_or("truncated Protobuf varint")?;
        *off += 1;
        res |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(res);
        }
        shift += 7;
        count += 1;
    }
}

/// Decodes raw Protobuf wire fields (varint, 64-bit, len-delimited, 32-bit) via `wire_kernel`.
pub fn proto_decode_fields(data: &[u8]) -> Result<JsonValue, String> {
    let mut off = 0usize;
    let mut fields = Vec::new();
    while off < data.len() {
        let key = proto_decode_varint(data, &mut off)?;
        let field_num = key >> 3;
        let wire_type = key & 0x07;
        if !wire_kernel::proto_wire_type_ok(wire_type) {
            return Err(format!("invalid Protobuf wire type {}", wire_type));
        }
        let value = match wire_type {
            0 => JsonValue::Int(proto_decode_varint(data, &mut off)? as i64),
            1 => {
                if off + 8 > data.len() { return Err("truncated fixed64".into()); }
                let v = u64::from_le_bytes(data[off..off + 8].try_into().unwrap_or([0; 8]));
                off += 8;
                JsonValue::Int(v as i64)
            }
            2 => {
                let len = proto_decode_varint(data, &mut off)? as usize;
                if off + len > data.len() { return Err("truncated length-delimited".into()); }
                let s = String::from_utf8_lossy(&data[off..off + len]).to_string();
                off += len;
                JsonValue::Str(s)
            }
            5 => {
                if off + 4 > data.len() { return Err("truncated fixed32".into()); }
                let v = u32::from_le_bytes(data[off..off + 4].try_into().unwrap_or([0; 4]));
                off += 4;
                JsonValue::Int(v as i64)
            }
            _ => JsonValue::Null,
        };
        fields.push(JsonValue::obj(vec![
            ("field", JsonValue::Int(field_num as i64)),
            ("wire_type", JsonValue::Int(wire_type as i64)),
            ("value", value),
        ]));
    }
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("count", JsonValue::Int(fields.len() as i64)),
        ("fields", JsonValue::Array(fields)),
    ]))
}

fn cbor_read_arg(data: &[u8], off: &mut usize, addl: u8) -> Result<u64, String> {
    match addl {
        0..=23 => Ok(addl as u64),
        24 => {
            let b = *data.get(*off).ok_or("truncated CBOR u8")?;
            *off += 1;
            Ok(b as u64)
        }
        25 => {
            if *off + 2 > data.len() { return Err("truncated CBOR u16".into()); }
            let v = u16::from_be_bytes([data[*off], data[*off + 1]]);
            *off += 2;
            Ok(v as u64)
        }
        26 => {
            if *off + 4 > data.len() { return Err("truncated CBOR u32".into()); }
            let v = u32::from_be_bytes(data[*off..*off + 4].try_into().unwrap_or([0; 4]));
            *off += 4;
            Ok(v as u64)
        }
        _ => Err(format!("unsupported CBOR additional info {}", addl)),
    }
}

fn cbor_decode_at(data: &[u8], off: &mut usize, depth: usize) -> Result<JsonValue, String> {
    if depth > 32 {
        return Err("CBOR nesting limit reached".into());
    }
    let init = *data.get(*off).ok_or("truncated CBOR")?;
    *off += 1;
    let major = init >> 5;
    let addl = init & 0x1F;
    match major {
        0 => Ok(JsonValue::Int(cbor_read_arg(data, off, addl)? as i64)),
        1 => Ok(JsonValue::Int(-1 - (cbor_read_arg(data, off, addl)? as i64))),
        2 | 3 => {
            let n = cbor_read_arg(data, off, addl)? as usize;
            if *off + n > data.len() { return Err("truncated CBOR string/bytes".into()); }
            let s = String::from_utf8_lossy(&data[*off..*off + n]).to_string();
            *off += n;
            Ok(JsonValue::Str(s))
        }
        4 => {
            let n = cbor_read_arg(data, off, addl)? as usize;
            let mut arr = Vec::with_capacity(n.min(256));
            for _ in 0..n {
                arr.push(cbor_decode_at(data, off, depth + 1)?);
            }
            Ok(JsonValue::Array(arr))
        }
        5 => {
            let n = cbor_read_arg(data, off, addl)? as usize;
            let mut pairs = Vec::with_capacity(n.min(256));
            for _ in 0..n {
                let k = match cbor_decode_at(data, off, depth + 1)? {
                    JsonValue::Str(s) => s,
                    other => other.to_json(),
                };
                let v = cbor_decode_at(data, off, depth + 1)?;
                pairs.push((k, v));
            }
            Ok(JsonValue::Object(pairs))
        }
        7 => match addl {
            20 => Ok(JsonValue::Bool(false)),
            21 => Ok(JsonValue::Bool(true)),
            22 => Ok(JsonValue::Null),
            _ => Err(format!("unsupported CBOR simple value {}", addl)),
        },
        _ => Err(format!("unsupported CBOR major type {}", major)),
    }
}

/// Zero-dependency CBOR decoder returning `JsonValue`.
pub fn cbor_decode(data: &[u8]) -> Result<JsonValue, String> {
    let mut off = 0usize;
    cbor_decode_at(data, &mut off, 0)
}
