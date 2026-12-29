use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fang::json::{parse_json, JsonValue};
use fang_blood::aead_chacha::{aead_open, aead_seal, poly1305_mac};
use fang_blood::asn1_der::parse_der;
use fang_blood::bin_harden::audit_binary_hardening;
use fang_blood::crypto_merkle::bytes_to_hex;
use fang_blood::embedded_kernels::verify_embedded_kernels;
use fang_blood::fuzzy_dedup::{damerau_levenshtein, dedup_records, jaro_winkler, minhash_signature};
use fang_blood::huffman::{huffman_decode, huffman_encode};
use fang_blood::mcp::tools_list;
use fang_blood::net_pkt::{dns_decode_query, dns_encode_query, lpm_route};
use fang_blood::openapi_gen::{generate_openapi_from_file, validate_openapi_example};
use fang_blood::peg_parser::{PegExpr, PegGrammar};
use fang_blood::re_bridge::{doctor, ReConfig};
use fang_blood::rv32_emu::run_rv32i;
use fang_blood::scoreboard::generate_scoreboard;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v12-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v12_all_53_kernels_469_vcs_and_105_mcp_tools() {
    let (ok, count, vcs) = verify_embedded_kernels();
    assert!(ok);
    assert_eq!(count, 53);
    assert_eq!(vcs, 469);
    let doc = doctor(&ReConfig::from_env());
    assert_eq!(doc.get("embedded_kernels"), Some(&JsonValue::Int(53)));
    assert_eq!(doc.get("embedded_vcs"), Some(&JsonValue::Int(469)));
    assert_eq!(match tools_list() { JsonValue::Array(a) => a.len(), _ => 0 }, 105);
}

#[test]
fn v12_rfc8439_poly1305_and_chacha20_aead() {
    // Official RFC 8439 Section 2.5.2 Poly1305 test vector.
    let pkey: [u8; 32] = [
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
        0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
        0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b,
    ];
    let pmsg = b"Cryptographic Forum Research Group";
    let mac = poly1305_mac(&pkey, pmsg);
    assert_eq!(bytes_to_hex(&mac), "a8061dc1305136c6c22b8baf0c0127a9");

    // Round-trip + tamper detection.
    let key = [0x11u8; 32];
    let nonce = [0x22u8; 12];
    let aad = b"header";
    let pt = b"fang-blood verified AEAD message!";
    let (ct, tag) = aead_seal(&key, &nonce, aad, pt).unwrap();
    assert_eq!(aead_open(&key, &nonce, aad, &ct, &tag).unwrap(), pt);
    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    assert!(aead_open(&key, &nonce, aad, &ct, &bad_tag).is_err());
}

#[test]
fn v12_asn1_der_dns_lpm_and_huffman() {
    // SEQUENCE { INTEGER 42, OID 1.2.840.113549.1.1.1 }
    let der: [u8; 16] = [
        0x30, 0x0e,
        0x02, 0x01, 0x2a,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    let parsed = parse_der(&der).unwrap();
    assert_eq!(parsed.get("ok").and_then(|v| v.as_bool()), Some(true));
    let root = parsed.get("root").unwrap();
    assert_eq!(root.get("kind").and_then(|v| v.as_str()), Some("SEQUENCE"));
    let items = match root.get("value") { Some(JsonValue::Array(a)) => a, _ => panic!() };
    assert_eq!(items[0].get("value"), Some(&JsonValue::Int(42)));
    assert_eq!(items[1].get("value").and_then(|v| v.as_str()), Some("1.2.840.113549.1.1.1"));

    let pkt = dns_encode_query(0xabcd, "sub.example.com", 1);
    let dns = dns_decode_query(&pkt).unwrap();
    assert_eq!(dns.get("domain").and_then(|v| v.as_str()), Some("sub.example.com"));
    let hop = lpm_route(&[("10.0.0.0/8", "broad"), ("10.2.0.0/16", "specific")], "10.2.3.4").unwrap().unwrap();
    assert_eq!(hop.0, "specific");

    let msg = b"canonical huffman compression test canonical huffman!";
    let (packed, bits, codes) = huffman_encode(msg).unwrap();
    assert!(packed.len() < msg.len());
    assert_eq!(huffman_decode(&packed, bits, &codes).unwrap(), msg);
}

#[test]
fn v12_rv32i_emu_bin_harden_peg_dedup_openapi_scoreboard() {
    // ADDI x1, x0, 20; ADDI x2, x0, 22; ADD x3, x1, x2; ECALL
    let rv = run_rv32i(&[0x0140_0093, 0x0160_0113, 0x0020_81b3, 0x0000_0073], 100).unwrap();
    assert_eq!(rv.get("halted").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(rv.get("x3"), Some(&JsonValue::Int(42)));

    let exe = std::env::current_exe().unwrap();
    let harden = audit_binary_hardening(&exe).unwrap();
    assert_eq!(harden.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert!(matches!(harden.get("score"), Some(JsonValue::Int(s)) if *s >= 25));

    let mut rules = BTreeMap::new();
    rules.insert("ident".into(), PegExpr::Plus(Box::new(PegExpr::Range(b'a', b'z'))));
    let g = PegGrammar { rules };
    assert_eq!(g.parse("ident", "fangblood").unwrap().get("matched").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(g.parse("ident", "123").unwrap().get("matched").and_then(|v| v.as_bool()), Some(false));

    assert!(jaro_winkler("fang-blood", "fang_blood") > 0.9);
    assert_eq!(damerau_levenshtein("ab", "ba"), 1);
    assert_eq!(minhash_signature("hello").len(), 16);
    assert_eq!(dedup_records(&["fang-blood", "fang_blood", "other"], 0.85).get("unique_count"), Some(&JsonValue::Int(2)));

    let dir = temp_dir("v12");
    let api_fg = dir.join("api.fg");
    fs::write(&api_fg, "//@derive(HttpApi)\npub struct User {\n  id: u64,\n  name: String,\n}\n").unwrap();
    let spec = generate_openapi_from_file(&api_fg).unwrap();
    assert_eq!(spec.get("openapi").and_then(|v| v.as_str()), Some("3.1.0"));
    let ex = parse_json(r#"{"id":1,"name":"Ada"}"#).unwrap();
    assert_eq!(validate_openapi_example(&spec, "User", &ex).get("ok").and_then(|v| v.as_bool()), Some(true));

    let sb_html = dir.join("scoreboard.html");
    let (sok, srep) = generate_scoreboard(Path::new("."), Some(&sb_html)).unwrap();
    assert!(sok, "scoreboard failed: {}", srep.to_json());
    assert_eq!(srep.get("score"), Some(&JsonValue::Int(100)));
    assert!(fs::read_to_string(&sb_html).unwrap().contains("<svg"));
    let _ = fs::remove_dir_all(&dir);
}
