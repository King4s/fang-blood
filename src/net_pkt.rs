use fang::json::JsonValue;

use crate::verified_kernel::net_kernel;

/// Encodes a standard RFC 1035 DNS query packet for `domain` (`qtype`: 1=A, 28=AAAA).
pub fn dns_encode_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes());      // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in domain.trim_end_matches('.').split('.') {
        if !label.is_empty() && label.len() <= 63 {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

/// Decodes a DNS wire header + question name with pointer-loop guard (`net_kernel::dns_jump_ok`).
pub fn dns_decode_query(pkt: &[u8]) -> Result<JsonValue, String> {
    if pkt.len() < 12 {
        return Err("truncated DNS header".into());
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let mut off = 12usize;
    let mut jumps = 0u64;
    let mut labels = Vec::new();
    let mut saved_next: Option<usize> = None;

    while off < pkt.len() {
        let b = pkt[off];
        if b == 0 {
            if saved_next.is_none() { saved_next = Some(off + 1); }
            break;
        }
        if (b & 0xC0) == 0xC0 {
            if !net_kernel::dns_jump_ok(jumps) {
                return Err("DNS compression pointer loop detected".into());
            }
            if off + 1 >= pkt.len() { return Err("truncated DNS pointer".into()); }
            if saved_next.is_none() { saved_next = Some(off + 2); }
            off = (((b & 0x3F) as usize) << 8) | (pkt[off + 1] as usize);
            jumps += 1;
        } else {
            let l = b as usize;
            off += 1;
            if off + l > pkt.len() { return Err("truncated DNS label".into()); }
            labels.push(String::from_utf8_lossy(&pkt[off..off + l]).to_string());
            off += l;
        }
    }
    let q_end = saved_next.unwrap_or(off);
    let qtype = if q_end + 2 <= pkt.len() { u16::from_be_bytes([pkt[q_end], pkt[q_end + 1]]) } else { 0 };
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("id", JsonValue::Int(id as i64)),
        ("qdcount", JsonValue::Int(qdcount as i64)),
        ("domain", JsonValue::Str(labels.join("."))),
        ("qtype", JsonValue::Int(qtype as i64)),
    ]))
}

pub fn parse_ipv4(ip: &str) -> Result<u32, String> {
    let parts: Vec<&str> = ip.trim().split('.').collect();
    if parts.len() != 4 { return Err(format!("invalid IPv4 '{}'", ip)); }
    let mut out = 0u32;
    for p in parts {
        let oct: u8 = p.parse().map_err(|_| format!("invalid octet '{}'", p))?;
        out = (out << 8) | (oct as u32);
    }
    Ok(out)
}

/// Parses an IPv4 CIDR block (`10.0.0.0/8`) guarded by `net_kernel::cidr_v4_ok`.
pub fn parse_cidr_v4(cidr: &str) -> Result<(u32, u64), String> {
    let (ip_s, pref_s) = cidr.split_once('/').ok_or("CIDR missing '/'")?;
    let ip = parse_ipv4(ip_s)?;
    let prefix: u64 = pref_s.parse().map_err(|_| "invalid CIDR prefix")?;
    if !net_kernel::cidr_v4_ok(prefix) {
        return Err("IPv4 CIDR prefix must be 0..=32".into());
    }
    let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
    Ok((ip & mask, prefix))
}

/// Longest-prefix-match routing lookup returning the winning next-hop.
pub fn lpm_route(routes: &[(&str, &str)], target_ip: &str) -> Result<Option<(String, u64)>, String> {
    let ip = parse_ipv4(target_ip)?;
    let mut best: Option<(String, u64)> = None;
    for &(cidr, hop) in routes {
        let (net, pref) = parse_cidr_v4(cidr)?;
        let mask = if pref == 0 { 0u32 } else { u32::MAX << (32 - pref) };
        if (ip & mask) == net {
            let pick = match &best {
                None => true,
                Some((_, cur_p)) => net_kernel::lpm_pick_b(*cur_p, pref),
            };
            if pick {
                best = Some((hop.to_string(), pref));
            }
        }
    }
    Ok(best)
}
