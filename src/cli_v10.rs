use std::collections::BTreeMap;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::dfa_lexer::lex_with_rules;
use crate::dsp_linalg::cosine_similarity;
use crate::fair_queue::DrrScheduler;
use crate::feature_flags::{audit_ab_buckets, evaluate_flag, FeatureFlag};
use crate::geo_spatial::{geohash_encode, haversine_meters};
use crate::graph_algo::WeightedGraph;
use crate::harness_gen::generate_fuzz_harness;
use crate::pii_redact::redact_text;
use crate::schema_evo::check_schema_evolution;
use crate::template_engine::render_template;

/// Dispatches v0.10.0 CLI subcommands (#11–#20).
pub fn try_run_v10(cmd: &str, rest: &[String]) -> Option<Result<bool, String>> {
    match cmd {
        "geo" => Some(match rest.first().map(|s| s.as_str()) {
            Some("hash") => {
                let lat: f64 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(55.6761);
                let lon: f64 = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(12.5683);
                let p: usize = rest.get(3).and_then(|s| s.parse().ok()).unwrap_or(7);
                geohash_encode(lat, lon, p).map(|h| {
                    println!("{}", JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("geohash", JsonValue::Str(h))]).to_json());
                    true
                })
            }
            Some("dist") => {
                let lat1: f64 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(55.6761);
                let lon1: f64 = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(12.5683);
                let lat2: f64 = rest.get(3).and_then(|s| s.parse().ok()).unwrap_or(56.1629);
                let lon2: f64 = rest.get(4).and_then(|s| s.parse().ok()).unwrap_or(10.2039);
                let d = haversine_meters(lat1, lon1, lat2, lon2);
                println!("{}", JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("meters", JsonValue::Int(d.round() as i64))]).to_json());
                Ok(true)
            }
            _ => Err("usage: fang-blood geo hash <lat> <lon> [prec] | dist <lat1> <lon1> <lat2> <lon2>".into()),
        }),
        "graph" => Some(WeightedGraph::new(4).and_then(|mut g| {
            g.add_edge(0, 1, 2)?;
            g.add_edge(1, 3, 3)?;
            g.add_edge(0, 2, 5)?;
            g.add_edge(2, 3, 1)?;
            println!("{}", g.shortest_path_json(0, 3).to_json());
            Ok(true)
        })),
        "dsp" => Some(match (rest.first(), rest.get(1)) {
            (Some(a_csv), Some(b_csv)) => {
                let a: Vec<f64> = a_csv.split(',').filter_map(|s| s.trim().parse().ok()).collect();
                let b: Vec<f64> = b_csv.split(',').filter_map(|s| s.trim().parse().ok()).collect();
                cosine_similarity(&a, &b).map(|c| {
                    println!("{}", JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("cosine_x1000", JsonValue::Int((c * 1000.0).round() as i64))]).to_json());
                    true
                })
            }
            _ => Err("usage: fang-blood dsp <v1,v2,...> <w1,w2,...>".into()),
        }),
        "fairq" => Some(DrrScheduler::new(&[100, 100]).and_then(|mut sch| {
            sch.enqueue(0, "p0", 60)?;
            sch.enqueue(1, "p1", 80)?;
            let mut order = Vec::new();
            while let Some((q, id, _)) = sch.next_packet() {
                order.push(JsonValue::Str(format!("q{}:{}", q, id)));
            }
            println!("{}", JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("order", JsonValue::Array(order))]).to_json());
            Ok(true)
        })),
        "dfa-lex" => Some(match rest.first() {
            Some(input) => lex_with_rules(&[("NUM", "(0|1|2|3|4|5|6|7|8|9)+"), ("WORD", "(a|b|c|f|n|g)+")], input)
                .map(|j| { println!("{}", j.to_json()); true }),
            None => Err("usage: fang-blood dfa-lex <text>".into()),
        }),
        "schema-evo" => Some(match (rest.first(), rest.get(1)) {
            (Some(o), Some(n)) => parse_json(o).and_then(|oj| parse_json(n).map(|nj| (oj, nj))).map(|(oj, nj)| {
                let mode = rest.get(2).map(|s| s.as_str()).unwrap_or("full");
                let res = check_schema_evolution(&oj, &nj, mode);
                let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                println!("{}", res.to_json());
                ok
            }),
            _ => Err("usage: fang-blood schema-evo <old_json> <new_json> [backward|forward|full]".into()),
        }),
        "flags" => {
            let key = rest.first().map(|s| s.as_str()).unwrap_or("new_ui");
            let pct_bps: u64 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(5000);
            let flag = FeatureFlag { key: key.into(), pct_bps, kill_switch: false, allow_users: Vec::new(), require_attr: None };
            let out = if let Some(uid) = rest.get(2) {
                evaluate_flag(&flag, uid, &BTreeMap::new())
            } else {
                audit_ab_buckets(&flag, 500)
            };
            println!("{}", out.to_json());
            Some(Ok(true))
        }
        "template" => Some(match (rest.first(), rest.get(1)) {
            (Some(tpl), Some(vars_json)) => parse_json(vars_json).map(|j| {
                let mut vars = BTreeMap::new();
                if let JsonValue::Object(pairs) = j {
                    for (k, v) in pairs { vars.insert(k, v.as_str().map(String::from).unwrap_or_else(|| v.to_json())); }
                }
                let rendered = render_template(tpl, &vars, &BTreeMap::new(), "html");
                println!("{}", JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("rendered", JsonValue::Str(rendered))]).to_json());
                true
            }),
            _ => Err("usage: fang-blood template \"<tpl>\" '<vars_json>'".into()),
        }),
        "redact" => Some(match rest.first() {
            Some(raw) => { println!("{}", redact_text(raw).to_json()); Ok(true) }
            None => Err("usage: fang-blood redact <text>".into()),
        }),
        "harness-gen" => Some(match (rest.first(), rest.get(1)) {
            (Some(fg), Some(out_dir)) => generate_fuzz_harness(Path::new(fg), Path::new(out_dir))
                .map(|j| { println!("{}", j.to_json()); true }),
            _ => Err("usage: fang-blood harness-gen <file.fg> <out_dir>".into()),
        }),
        _ => None,
    }
}
