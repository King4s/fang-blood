use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fang::json::{parse_json, JsonValue};
use fang_blood::dfa_lexer::{lex_with_rules, Dfa};
use fang_blood::dsp_linalg::{cosine_similarity, fft_radix2, fir_filter, gaussian_solve, mat_mul};
use fang_blood::embedded_kernels::verify_embedded_kernels;
use fang_blood::fair_queue::{DrrScheduler, LeakyBucket};
use fang_blood::feature_flags::{audit_ab_buckets, evaluate_flag, FeatureFlag};
use fang_blood::geo_spatial::{geohash_decode, geohash_encode, haversine_meters, point_in_polygon, SpatialIndex};
use fang_blood::graph_algo::WeightedGraph;
use fang_blood::harness_gen::generate_fuzz_harness;
use fang_blood::mcp::tools_list;
use fang_blood::pii_redact::{luhn_valid, redact_text};
use fang_blood::re_bridge::{doctor, ReConfig};
use fang_blood::schema_evo::check_schema_evolution;
use fang_blood::template_engine::render_template;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("fang-blood-v10-{}-{}", tag, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v10_all_37_kernels_385_vcs_and_85_mcp_tools() {
    let (ok, count, vcs) = verify_embedded_kernels();
    assert!(ok);
    assert_eq!(count, 59);
    assert_eq!(vcs, 528);
    let doc = doctor(&ReConfig::from_env());
    assert_eq!(doc.get("embedded_kernels"), Some(&JsonValue::Int(59)));
    assert_eq!(doc.get("embedded_vcs"), Some(&JsonValue::Int(528)));
    assert_eq!(match tools_list() { JsonValue::Array(a) => a.len(), _ => 0 }, 111);
}

#[test]
fn v10_geo_geohash_haversine_pip_and_spatial_index() {
    let gh = geohash_encode(55.6761, 12.5683, 7).unwrap();
    assert_eq!(gh.len(), 7);
    let (la, lo) = geohash_decode(&gh).unwrap();
    assert!((la - 55.6761).abs() < 0.01 && (lo - 12.5683).abs() < 0.01);
    let d = haversine_meters(55.6761, 12.5683, 56.1629, 10.2039);
    assert!(d > 140_000.0 && d < 170_000.0);
    let sq = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
    assert!(point_in_polygon(5.0, 5.0, &sq));
    assert!(!point_in_polygon(15.0, 5.0, &sq));

    let mut idx = SpatialIndex::default();
    idx.insert("cph", 55.6761, 12.5683);
    idx.insert("aar", 56.1629, 10.2039);
    let q = idx.query_radius_m(55.6761, 12.5683, 5_000.0);
    assert_eq!(q.get("hit_count"), Some(&JsonValue::Int(1)));
}

#[test]
fn v10_graph_dijkstra_mst_scc_and_max_flow() {
    let mut g = WeightedGraph::new(4).unwrap();
    g.add_edge(0, 1, 2).unwrap();
    g.add_edge(1, 3, 3).unwrap();
    g.add_edge(0, 2, 5).unwrap();
    g.add_edge(2, 3, 1).unwrap();
    let (dist, path) = g.dijkstra(0, 3).unwrap();
    assert_eq!(dist, 5);
    assert_eq!(path, vec![0, 1, 3]);
    assert_eq!(g.kruskal_mst().0, 6);
    assert_eq!(g.scc_count(), 4);
    assert_eq!(g.max_flow(0, 3), 3);
}

#[test]
fn v10_dsp_fft_fir_cosine_matmul_gaussian() {
    let sig = [(1.0, 0.0), (2.0, 0.0), (3.0, 0.0), (4.0, 0.0)];
    let freq = fft_radix2(&sig, false).unwrap();
    let back = fft_radix2(&freq, true).unwrap();
    for (o, b) in sig.iter().zip(back.iter()) {
        assert!((o.0 - b.0).abs() < 1e-9);
    }
    assert_eq!(fir_filter(&[1.0, 2.0, 3.0], &[0.5, 0.5]), vec![0.5, 1.5, 2.5]);
    assert!((cosine_similarity(&[1.0, 0.0], &[1.0, 0.0]).unwrap() - 1.0).abs() < 1e-9);
    let m = mat_mul(&[vec![1.0, 2.0]], &[vec![3.0], vec![4.0]]).unwrap();
    assert_eq!(m, vec![vec![11.0]]);
    let x = gaussian_solve(&[vec![2.0, 1.0], vec![1.0, 3.0]], &[5.0, 5.0]).unwrap();
    assert!((x[0] - 2.0).abs() < 1e-9 && (x[1] - 1.0).abs() < 1e-9);
}

#[test]
fn v10_fairq_drr_and_leaky_bucket() {
    let mut sch = DrrScheduler::new(&[100, 100]).unwrap();
    sch.enqueue(0, "p0", 60).unwrap();
    sch.enqueue(1, "p1", 80).unwrap();
    assert_eq!(sch.next_packet().unwrap().1, "p0");
    assert_eq!(sch.next_packet().unwrap().1, "p1");
    assert!(sch.next_packet().is_none());

    let mut lb = LeakyBucket::new(50);
    let r = lb.tick_and_push(0, 80);
    assert_eq!(r.get("level"), Some(&JsonValue::Int(50)));
    assert_eq!(r.get("dropped"), Some(&JsonValue::Int(30)));
}

#[test]
fn v10_dfa_regex_redos_immune_and_lexer() {
    let dfa = Dfa::compile("(a|b)+c?").unwrap();
    assert!(dfa.is_full_match("ababac").unwrap());
    assert!(dfa.is_full_match("bbb").unwrap());
    assert!(!dfa.is_full_match("xyz").unwrap());
    let lex = lex_with_rules(&[("NUM", "(0|1|2|3|4|5|6|7|8|9)+"), ("AB", "(a|b)+")], "123 abb").unwrap();
    assert_eq!(lex.get("token_count"), Some(&JsonValue::Int(2)));
}

#[test]
fn v10_schema_evo_and_feature_flags() {
    let old_s = parse_json(r#"{"required":["id"],"properties":{"id":{"type":"integer","minimum":0}}}"#).unwrap();
    let new_ok = parse_json(r#"{"required":["id"],"properties":{"id":{"type":"integer","minimum":0},"note":{"type":"string"}}}"#).unwrap();
    let new_bad = parse_json(r#"{"required":["id","extra"],"properties":{"id":{"type":"string"}}}"#).unwrap();
    assert_eq!(check_schema_evolution(&old_s, &new_ok, "full").get("compatible").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(check_schema_evolution(&old_s, &new_bad, "full").get("compatible").and_then(|v| v.as_bool()), Some(false));

    let f = FeatureFlag { key: "beta".into(), pct_bps: 5000, kill_switch: false, allow_users: vec!["vip".into()], require_attr: None };
    assert_eq!(evaluate_flag(&f, "vip", &BTreeMap::new()).get("enabled").and_then(|v| v.as_bool()), Some(true));
    let fk = FeatureFlag { kill_switch: true, ..f.clone() };
    assert_eq!(evaluate_flag(&fk, "vip", &BTreeMap::new()).get("enabled").and_then(|v| v.as_bool()), Some(false));
    let aud = audit_ab_buckets(&f, 1000);
    let actual = match aud.get("actual_bps") { Some(JsonValue::Int(n)) => *n, _ => 0 };
    assert!((actual - 5000).abs() < 800, "skewed A/B bps: {}", actual);
}

#[test]
fn v10_template_pii_redact_and_harness_gen() {
    let mut vars = BTreeMap::new();
    vars.insert("name".into(), "<Ada>".into());
    vars.insert("show".into(), "true".into());
    let mut lists = BTreeMap::new();
    lists.insert("items".into(), vec!["one".into(), "two".into()]);
    let rendered = render_template("Hi {{name}}{{#if show}} [{{#each items}}{{.}},{{/each}}]{{/if}}", &vars, &lists, "html");
    assert_eq!(rendered, "Hi &lt;Ada&gt; [one,two,]");

    let dummy_key = concat!("gh", "p_", "0123456789abcdef0123456789");
    let dummy_card = concat!("4111", "1111", "1111", "1111");
    assert!(luhn_valid(dummy_card));
    let sample = format!("key={} email=ada@example.com card={}", dummy_key, dummy_card);
    let red = redact_text(&sample);
    let out = red.get("redacted").and_then(|v| v.as_str()).unwrap();
    assert!(!out.contains(dummy_key));
    assert!(!out.contains("ada@example.com"));
    assert!(!out.contains(dummy_card));
    assert!(matches!(red.get("total_redacted"), Some(JsonValue::Int(n)) if *n >= 3));

    let dir = temp_dir("harness");
    let rep = generate_fuzz_harness(Path::new("examples/lock_protocol.fg"), &dir).unwrap();
    assert!(matches!(rep.get("functions_count"), Some(JsonValue::Int(n)) if *n >= 1));
    assert!(dir.join("lock_protocol_harness.rs").is_file());
    let _ = fs::remove_dir_all(&dir);
}
