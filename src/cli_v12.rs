use std::collections::BTreeMap;
use std::path::Path;

use fang::json::JsonValue;

use crate::aead_chacha::{aead_open, aead_seal};
use crate::asn1_der::parse_der;
use crate::bin_harden::audit_binary_hardening;
use crate::crypto_merkle::bytes_to_hex;
use crate::fuzzy_dedup::dedup_records;
use crate::huffman::{huffman_decode, huffman_encode};
use crate::net_pkt::{dns_decode_query, dns_encode_query, lpm_route};
use crate::openapi_gen::generate_openapi_from_file;
use crate::peg_parser::{PegExpr, PegGrammar};
use crate::rv32_emu::run_rv32i;
use crate::scoreboard::generate_scoreboard;

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn parse_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) { return Err("hex must have even length".into()); }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        out.push(u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "invalid hex byte")?);
    }
    Ok(out)
}

/// Dispatches v0.12.0 CLI subcommands (#11–#20).
pub fn try_run_v12(cmd: &str, rest: &[String]) -> Option<Result<bool, String>> {
    match cmd {
        "aead" => {
            let msg = rest.first().map(|s| s.as_str()).unwrap_or("fang-blood");
            let key = [0x42u8; 32];
            let nonce = [0x01u8; 12];
            Some(aead_seal(&key, &nonce, b"aad", msg.as_bytes()).and_then(|(ct, tag)| {
                let pt = aead_open(&key, &nonce, b"aad", &ct, &tag)?;
                println!("{}", JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(pt == msg.as_bytes())),
                    ("ct_hex", JsonValue::Str(bytes_to_hex(&ct))),
                    ("tag_hex", JsonValue::Str(bytes_to_hex(&tag))),
                ]).to_json());
                Ok(pt == msg.as_bytes())
            }))
        }
        "asn1" => Some(match rest.first() {
            Some(hx) => parse_hex(hx).and_then(|b| parse_der(&b)).map(|j| { println!("{}", j.to_json()); true }),
            None => Err("usage: fang-blood asn1 <der_hex>".into()),
        }),
        "net-pkt" => {
            let domain = rest.first().map(|s| s.as_str()).unwrap_or("example.com");
            let pkt = dns_encode_query(0x1234, domain, 1);
            Some(dns_decode_query(&pkt).and_then(|dns| {
                let hop = lpm_route(&[("10.0.0.0/8", "gw-a"), ("10.1.0.0/16", "gw-b")], "10.1.2.3")?;
                println!("{}", JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("dns", dns),
                    ("lpm_hop", hop.map(|(h, _)| JsonValue::Str(h)).unwrap_or(JsonValue::Null)),
                ]).to_json());
                Ok(true)
            }))
        }
        "huffman" => {
            let msg = rest.first().map(|s| s.as_str()).unwrap_or("fang-blood verified fang-blood");
            Some(huffman_encode(msg.as_bytes()).and_then(|(packed, bits, codes)| {
                let dec = huffman_decode(&packed, bits, &codes)?;
                println!("{}", JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(dec == msg.as_bytes())),
                    ("raw_bytes", JsonValue::Int(msg.len() as i64)),
                    ("packed_bytes", JsonValue::Int(packed.len() as i64)),
                    ("total_bits", JsonValue::Int(bits as i64)),
                ]).to_json());
                Ok(dec == msg.as_bytes())
            }))
        }
        "isa-emu" => {
            // ADDI x1, x0, 20; ADDI x2, x0, 22; ADD x3, x1, x2; ECALL
            let prog = [0x0140_0093u32, 0x0160_0113, 0x0020_81b3, 0x0000_0073];
            Some(run_rv32i(&prog, 100).map(|j| { println!("{}", j.to_json()); true }))
        }
        "bin-harden" => Some(match rest.first() {
            Some(p) => audit_binary_hardening(Path::new(p)).map(|j| { println!("{}", j.to_json()); true }),
            None => Err("usage: fang-blood bin-harden <binary>".into()),
        }),
        "peg" => {
            let input = rest.first().map(|s| s.as_str()).unwrap_or("12345");
            let mut rules = BTreeMap::new();
            rules.insert("num".into(), PegExpr::Plus(Box::new(PegExpr::Range(b'0', b'9'))));
            let g = PegGrammar { rules };
            Some(g.parse("num", input).map(|j| { println!("{}", j.to_json()); true }))
        }
        "dedup" => {
            let csv = rest.first().map(|s| s.as_str()).unwrap_or("fang-blood,fang_blood,other");
            let items: Vec<&str> = csv.split(',').map(str::trim).collect();
            println!("{}", dedup_records(&items, 0.85).to_json());
            Some(Ok(true))
        }
        "openapi" => Some(match rest.first() {
            Some(p) => generate_openapi_from_file(Path::new(p)).map(|j| { println!("{}", j.to_json()); true }),
            None => Err("usage: fang-blood openapi <file.fg>".into()),
        }),
        "scoreboard" => {
            let dir = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let out = flag_val(rest, "-o");
            Some(generate_scoreboard(Path::new(dir), out.as_deref().map(Path::new)).map(|(ok, j)| {
                println!("{}", j.to_json());
                ok
            }))
        }
        _ => None,
    }
}
