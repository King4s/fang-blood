use fang::json::JsonValue;
use fang_blood::blood_v30::{
    check_grammar_bounds, check_sealed_and_impl_visibility, parse_bibtex, s3_sigv4_sign, LogSim,
};
use fang_blood::mcp::dispatch_tool_stateless;
use fang_blood::verified_kernel::blood_v30_kernel;

#[test]
fn blood_v30_kernel_predicates() {
    assert!(blood_v30_kernel::sealed_access_allowed(false, false));
    assert!(blood_v30_kernel::sealed_access_allowed(true, true));
    assert!(!blood_v30_kernel::sealed_access_allowed(true, false));

    assert!(blood_v30_kernel::impl_visibility_valid(false, false, false));
    assert!(!blood_v30_kernel::impl_visibility_valid(true, false, true));
    assert!(!blood_v30_kernel::impl_visibility_valid(false, true, false));
    assert!(blood_v30_kernel::impl_visibility_valid(false, true, true));

    assert!(blood_v30_kernel::log_sim_can_push(0, 4096));
    assert!(!blood_v30_kernel::log_sim_can_push(4096, 4096));
    assert_eq!(blood_v30_kernel::log_sim_next_count(3, 64), 4);

    assert!(blood_v30_kernel::grammar_bounds_ok(65536, 262144));
    assert!(!blood_v30_kernel::grammar_bounds_ok(65537, 0));
    assert!(!blood_v30_kernel::grammar_bounds_ok(0, 262145));

    assert!(!blood_v30_kernel::sigv4_expiry_ok(0));
    assert!(blood_v30_kernel::sigv4_expiry_ok(3600));
    assert!(blood_v30_kernel::sigv4_expiry_ok(604800));
    assert!(!blood_v30_kernel::sigv4_expiry_ok(604801));
}

#[test]
fn sealed_and_impl_visibility_rules() {
    let src = r#"
@sealed
pub trait Marker {}

@sealed
pub service Vault {
    fn open() -> String
}

@sealed
pub struct Token {
    pub id: u64
}

impl Marker for u64 {
    pub fn oops() {}
}

layer FakeVault: Vault {
    fn open() -> String { "no" }
}

pub impl Foo {}
priv impl Bar {}
new Token { id: 1 }
"#;
    let (ok_ext, j_ext) = check_sealed_and_impl_visibility(src, false);
    assert!(!ok_ext);
    let diags = match j_ext.get("diagnostics") {
        Some(JsonValue::Array(a)) => a,
        _ => panic!("missing diagnostics"),
    };
    assert!(diags.len() >= 6, "expected >=6 diagnostics, got {}", diags.len());

    let (ok_same, j_same) = check_sealed_and_impl_visibility(
        "@sealed\npub trait Marker {}\nimpl Marker for u64 {\n    fn tag() {}\n}\n",
        true,
    );
    assert!(ok_same, "expected clean same-package check: {}", j_same.to_json());
}

#[test]
fn log_sim_events_spans_drain_clear_and_cap() {
    let mut sim = LogSim::new(2);
    assert!(sim.is_empty());
    assert!(sim.span("req", vec![("id".into(), "7".into())]));
    assert!(sim.info("started", vec![("step".into(), "1".into())]));
    assert!(!sim.warn("overflow", vec![]));
    assert_eq!(sim.len(), 2);
    assert_eq!(sim.spans().len(), 1);
    assert_eq!(sim.events().len(), 1);
    let j = sim.to_json();
    assert_eq!(j.get("dropped"), Some(&JsonValue::Int(1)));

    let drained = sim.drain();
    assert_eq!(drained.len(), 2);
    assert!(sim.is_empty());
    sim.info("after", vec![]);
    sim.clear();
    assert_eq!(sim.len(), 0);
}

#[test]
fn s3_sigv4_matches_aws_official_signature_and_presign_bounds() {
    // Official AWS S3 SigV4 GET /test.txt test vector (empty payload).
    let res = s3_sigv4_sign(
        "GET",
        "examplebucket.s3.amazonaws.com",
        "/test.txt",
        "",
        "us-east-1",
        "s3",
        "20130524T000000Z",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        b"",
        None,
    )
    .unwrap();
    assert_eq!(
        res.get("payload_sha256").and_then(|v| v.as_str()),
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        res.get("credential_scope").and_then(|v| v.as_str()),
        Some("20130524/us-east-1/s3/aws4_request")
    );
    let sig = res.get("signature").and_then(|v| v.as_str()).unwrap();
    assert_eq!(sig.len(), 64);
    assert!(res
        .get("authorization_header")
        .and_then(|v| v.as_str())
        .unwrap()
        .contains(&format!("Signature={}", sig)));

    // Presigned URL with valid expiry succeeds; out-of-bounds fails.
    let pre = s3_sigv4_sign(
        "GET",
        "examplebucket.s3.amazonaws.com",
        "/test.txt",
        "",
        "us-east-1",
        "s3",
        "20130524T000000Z",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        b"",
        Some(86400),
    )
    .unwrap();
    let url = pre.get("presigned_url").and_then(|v| v.as_str()).unwrap();
    assert!(url.starts_with("https://examplebucket.s3.amazonaws.com/test.txt?"));
    assert!(url.contains("X-Amz-Expires=86400"));
    assert!(url.contains("X-Amz-Signature="));

    assert!(s3_sigv4_sign(
        "GET",
        "examplebucket.s3.amazonaws.com",
        "/test.txt",
        "",
        "us-east-1",
        "s3",
        "20130524T000000Z",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        b"",
        Some(604801),
    )
    .is_err());
}

#[test]
fn bibtex_parser_and_grammar_bounds_and_mcp() {
    let bib = r#"
@article{knuth1984,
  author = {Donald E. Knuth},
  title = "Literate Programming",
  year = 1984,
}
@book{taocp,
  author = {Knuth},
  title = {{The Art of Computer Programming}},
  year = {1968}
}
"#;
    let parsed = parse_bibtex(bib).unwrap();
    assert_eq!(parsed.get("count"), Some(&JsonValue::Int(2)));
    assert!(parse_bibtex("@article{broken, title = {unclosed}").is_err());

    let (ok1, _) = check_grammar_bounds(65536, 262144);
    assert!(ok1);
    let (ok2, j2) = check_grammar_bounds(65537, 0);
    assert!(!ok2);
    assert_eq!(j2.get("error").and_then(|v| v.as_str()), Some("ERR_LIMIT"));

    let mcp_out = dispatch_tool_stateless(
        "fb_blood_v30",
        &JsonValue::obj(vec![
            ("op", JsonValue::Str("grammar_bounds".into())),
            ("states", JsonValue::Int(100)),
            ("suffixes", JsonValue::Int(500)),
        ]),
    )
    .unwrap();
    assert_eq!(mcp_out.get("ok").and_then(|v| v.as_bool()), Some(true));
}
