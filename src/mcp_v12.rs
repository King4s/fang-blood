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

fn parse_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) { return Err("hex must have even length".into()); }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        out.push(u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "invalid hex byte")?);
    }
    Ok(out)
}

pub fn tools_list_v12() -> Vec<JsonValue> {
    vec![
        tool_def("fb_aead", "RFC 8439 ChaCha20-Poly1305 AEAD seal/open round-trip (aead_kernel).", vec![("plaintext", str_prop("Plaintext message"))], &["plaintext"]),
        tool_def("fb_asn1", "Zero-dep ASN.1 DER TLV decoder (asn1_kernel).", vec![("der_hex", str_prop("DER hex bytes"))], &["der_hex"]),
        tool_def("fb_net_pkt", "RFC 1035 DNS wire encode/decode & CIDR LPM route lookup (net_kernel).", vec![("domain", str_prop("Domain name")), ("target_ip", str_prop("IPv4 address"))], &["domain"]),
        tool_def("fb_huffman", "Canonical Huffman encode/decode round-trip (huffman_kernel).", vec![("text", str_prop("Input text"))], &["text"]),
        tool_def("fb_isa_emu", "Offline RV32I RISC-V decoder & bounded mini-emulator (isa_kernel).", vec![], &[]),
        tool_def("fb_bin_harden", "Offline PE/ELF security hardening auditor (0-100 score).", vec![("file", str_prop("Path to binary"))], &["file"]),
        tool_def("fb_peg", "Packrat memoized PEG parser check (peg_kernel).", vec![("input", str_prop("Input string"))], &["input"]),
        tool_def("fb_dedup", "Jaro-Winkler & MinHash fuzzy duplicate clustering.", vec![("items_csv", str_prop("Comma-separated strings"))], &["items_csv"]),
        tool_def("fb_openapi", "Generate OpenAPI 3.1.0 JSON from //@derive(HttpApi) Fang structs.", vec![("file", str_prop("Path to .fg file"))], &["file"]),
        tool_def("fb_scoreboard", "Unified platform health self-check & offline HTML+SVG scoreboard.", vec![("dir", str_prop("Workspace root")), ("out_html", str_prop("Optional output HTML path"))], &[]),
    ]
}

pub fn try_dispatch_v12(name: &str, args: &JsonValue) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_aead" => {
            let msg = args.get("plaintext").and_then(|v| v.as_str()).unwrap_or("fang-blood");
            let key = [0x42u8; 32];
            let nonce = [0x01u8; 12];
            Some(aead_seal(&key, &nonce, b"aad", msg.as_bytes()).and_then(|(ct, tag)| {
                let pt = aead_open(&key, &nonce, b"aad", &ct, &tag)?;
                Ok(JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(pt == msg.as_bytes())),
                    ("ct_hex", JsonValue::Str(bytes_to_hex(&ct))),
                    ("tag_hex", JsonValue::Str(bytes_to_hex(&tag))),
                ]))
            }))
        }
        "fb_asn1" => Some(match args.get("der_hex").and_then(|v| v.as_str()) {
            Some(hx) => parse_hex(hx).and_then(|b| parse_der(&b)),
            None => Err("missing der_hex".into()),
        }),
        "fb_net_pkt" => {
            let domain = args.get("domain").and_then(|v| v.as_str()).unwrap_or("example.com");
            let ip = args.get("target_ip").and_then(|v| v.as_str()).unwrap_or("10.1.2.3");
            let pkt = dns_encode_query(0x1234, domain, 1);
            Some(dns_decode_query(&pkt).and_then(|dns| {
                let hop = lpm_route(&[("10.0.0.0/8", "gw-a"), ("10.1.0.0/16", "gw-b")], ip)?;
                Ok(JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("dns", dns),
                    ("lpm_hop", hop.map(|(h, _)| JsonValue::Str(h)).unwrap_or(JsonValue::Null)),
                ]))
            }))
        }
        "fb_huffman" => {
            let txt = args.get("text").and_then(|v| v.as_str()).unwrap_or("fang-blood");
            Some(huffman_encode(txt.as_bytes()).and_then(|(p, bits, codes)| {
                let dec = huffman_decode(&p, bits, &codes)?;
                Ok(JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(dec == txt.as_bytes())),
                    ("packed_bytes", JsonValue::Int(p.len() as i64)),
                    ("total_bits", JsonValue::Int(bits as i64)),
                ]))
            }))
        }
        "fb_isa_emu" => Some(run_rv32i(&[0x0140_0093, 0x0160_0113, 0x0020_81b3, 0x0000_0073], 100)),
        "fb_bin_harden" => Some(match args.get("file").and_then(|v| v.as_str()) {
            Some(f) => audit_binary_hardening(Path::new(f)),
            None => Err("missing file".into()),
        }),
        "fb_peg" => {
            let input = args.get("input").and_then(|v| v.as_str()).unwrap_or("");
            let mut rules = BTreeMap::new();
            rules.insert("num".into(), PegExpr::Plus(Box::new(PegExpr::Range(b'0', b'9'))));
            Some(PegGrammar { rules }.parse("num", input))
        }
        "fb_dedup" => {
            let csv = args.get("items_csv").and_then(|v| v.as_str()).unwrap_or("");
            let items: Vec<&str> = csv.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
            Some(Ok(dedup_records(&items, 0.85)))
        }
        "fb_openapi" => Some(match args.get("file").and_then(|v| v.as_str()) {
            Some(f) => generate_openapi_from_file(Path::new(f)),
            None => Err("missing file".into()),
        }),
        "fb_scoreboard" => {
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let out = args.get("out_html").and_then(|v| v.as_str()).map(Path::new);
            Some(generate_scoreboard(Path::new(dir), out).map(|(_, j)| j))
        }
        _ => None,
    }
}
