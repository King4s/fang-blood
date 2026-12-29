use std::collections::BTreeMap;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::dfa_lexer::{lex_with_rules, Dfa};
use crate::dsp_linalg::cosine_similarity;
use crate::fair_queue::LeakyBucket;
use crate::feature_flags::{audit_ab_buckets, evaluate_flag, FeatureFlag};
use crate::geo_spatial::{geohash_encode, haversine_meters};
use crate::graph_algo::WeightedGraph;
use crate::harness_gen::generate_fuzz_harness;
use crate::pii_redact::redact_text;
use crate::schema_evo::check_schema_evolution;
use crate::template_engine::render_template;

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
fn bool_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("boolean".into())), ("description", JsonValue::Str(desc.into()))])
}
fn int_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("integer".into())), ("description", JsonValue::Str(desc.into()))])
}

pub fn tools_list_v10() -> Vec<JsonValue> {
    vec![
        tool_def("fb_geo", "Geohash encode or Haversine distance calculator (geo_kernel).", vec![("op", str_prop("hash|dist")), ("lat1", str_prop("Latitude 1")), ("lon1", str_prop("Longitude 1")), ("lat2", str_prop("Latitude 2")), ("lon2", str_prop("Longitude 2"))], &["op", "lat1", "lon1"]),
        tool_def("fb_graph", "Weighted graph shortest-path Dijkstra + Mermaid route export (graph_kernel).", vec![("nodes", int_prop("Node count")), ("edges", str_prop("CSV u:v:w")), ("src", int_prop("Source node")), ("dst", int_prop("Target node"))], &["nodes", "edges", "src", "dst"]),
        tool_def("fb_dsp", "Cosine similarity & signal helpers (dsp_kernel).", vec![("a_csv", str_prop("Vector A")), ("b_csv", str_prop("Vector B"))], &["a_csv", "b_csv"]),
        tool_def("fb_fairq", "Leaky-bucket shaping step governed by fairq_kernel.", vec![("cap", int_prop("Bucket cap")), ("leaked", int_prop("Leak amount")), ("incoming", int_prop("Incoming packets"))], &["cap", "incoming"]),
        tool_def("fb_dfa_lex", "ReDoS-immune linear-time Thompson NFA->DFA matcher or lexer (automata_kernel).", vec![("pattern", str_prop("Regex pattern")), ("input", str_prop("Input text"))], &["input"]),
        tool_def("fb_schema_evo", "Check backward/forward/full JSON Schema evolution compatibility.", vec![("old_schema", str_prop("Old schema JSON")), ("new_schema", str_prop("New schema JSON")), ("mode", str_prop("backward|forward|full"))], &["old_schema", "new_schema"]),
        tool_def("fb_flags", "Evaluate deterministic SHA-256 feature flag rollout or audit A/B buckets (flags_kernel).", vec![("key", str_prop("Flag key")), ("pct_bps", int_prop("Rollout BPS 0..=10000")), ("user_id", str_prop("Optional user id")), ("kill_switch", bool_prop("Kill switch"))], &["key"]),
        tool_def("fb_template", "Render safe Mustache-lite template with HTML/JSON auto-escaping.", vec![("template", str_prop("Template string")), ("vars_json", str_prop("Variables JSON")), ("escape", str_prop("html|json|none"))], &["template", "vars_json"]),
        tool_def("fb_redact", "Redact API keys, JWTs, PEM private keys, emails & Luhn-valid cards.", vec![("text", str_prop("Raw text"))], &["text"]),
        tool_def("fb_harness_gen", "Generate a standalone deterministic Rust fuzz harness for a .fg file.", vec![("file", str_prop("Path to .fg")), ("out_dir", str_prop("Output directory"))], &["file", "out_dir"]),
    ]
}

pub fn try_dispatch_v10(name: &str, args: &JsonValue) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_geo" => Some(match args.get("op").and_then(|v| v.as_str()) {
            Some("hash") => {
                let lat: f64 = args.get("lat1").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()).unwrap_or(0.0);
                let lon: f64 = args.get("lon1").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()).unwrap_or(0.0);
                geohash_encode(lat, lon, 7).map(|h| JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("geohash", JsonValue::Str(h))]))
            }
            Some("dist") => {
                let la1: f64 = args.get("lat1").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()).unwrap_or(0.0);
                let lo1: f64 = args.get("lon1").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()).unwrap_or(0.0);
                let la2: f64 = args.get("lat2").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()).unwrap_or(0.0);
                let lo2: f64 = args.get("lon2").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()).unwrap_or(0.0);
                Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("meters", JsonValue::Int(haversine_meters(la1, lo1, la2, lo2).round() as i64))]))
            }
            _ => Err("invalid geo op".into()),
        }),
        "fb_graph" => Some({
            let n = match args.get("nodes") { Some(JsonValue::Int(x)) if *x > 0 => *x as usize, _ => 4 };
            let src = match args.get("src") { Some(JsonValue::Int(x)) if *x >= 0 => *x as usize, _ => 0 };
            let dst = match args.get("dst") { Some(JsonValue::Int(x)) if *x >= 0 => *x as usize, _ => 0 };
            let edges = args.get("edges").and_then(|v| v.as_str()).unwrap_or("");
            WeightedGraph::new(n).and_then(|mut g| {
                for part in edges.split(',').filter(|s| !s.trim().is_empty()) {
                    let cols: Vec<&str> = part.trim().split(':').collect();
                    if cols.len() == 3 {
                        let u: usize = cols[0].parse().map_err(|_| "bad u")?;
                        let v: usize = cols[1].parse().map_err(|_| "bad v")?;
                        let w: u64 = cols[2].parse().map_err(|_| "bad w")?;
                        g.add_edge(u, v, w)?;
                    }
                }
                Ok(g.shortest_path_json(src, dst))
            })
        }),
        "fb_dsp" => Some(match (args.get("a_csv").and_then(|v| v.as_str()), args.get("b_csv").and_then(|v| v.as_str())) {
            (Some(a_s), Some(b_s)) => {
                let a: Vec<f64> = a_s.split(',').filter_map(|s| s.trim().parse().ok()).collect();
                let b: Vec<f64> = b_s.split(',').filter_map(|s| s.trim().parse().ok()).collect();
                cosine_similarity(&a, &b).map(|c| JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("cosine_x1000", JsonValue::Int((c * 1000.0).round() as i64))]))
            }
            _ => Err("missing a_csv or b_csv".into()),
        }),
        "fb_fairq" => {
            let cap = match args.get("cap") { Some(JsonValue::Int(x)) if *x >= 0 => *x as u64, _ => 100 };
            let leaked = match args.get("leaked") { Some(JsonValue::Int(x)) if *x >= 0 => *x as u64, _ => 0 };
            let inc = match args.get("incoming") { Some(JsonValue::Int(x)) if *x >= 0 => *x as u64, _ => 0 };
            let mut lb = LeakyBucket::new(cap);
            Some(Ok(lb.tick_and_push(leaked, inc)))
        }
        "fb_dfa_lex" => Some(match args.get("input").and_then(|v| v.as_str()) {
            Some(input) => match args.get("pattern").and_then(|v| v.as_str()) {
                Some(pat) => Dfa::compile(pat).and_then(|d| Ok(JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("matched", JsonValue::Bool(d.is_full_match(input)?)),
                    ("dfa_states", JsonValue::Int(d.state_count() as i64)),
                ]))),
                None => lex_with_rules(&[("NUM", "(0|1|2|3|4|5|6|7|8|9)+"), ("WORD", "(a|b|c|f|n|g)+")], input),
            },
            None => Err("missing input".into()),
        }),
        "fb_schema_evo" => Some(match (args.get("old_schema").and_then(|v| v.as_str()), args.get("new_schema").and_then(|v| v.as_str())) {
            (Some(o), Some(n)) => parse_json(o).and_then(|oj| parse_json(n).map(|nj| {
                let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("full");
                check_schema_evolution(&oj, &nj, mode)
            })),
            _ => Err("missing old_schema or new_schema".into()),
        }),
        "fb_flags" => {
            let key = args.get("key").and_then(|v| v.as_str()).unwrap_or("flag");
            let pct = match args.get("pct_bps") { Some(JsonValue::Int(x)) if *x >= 0 => *x as u64, _ => 5000 };
            let kill = args.get("kill_switch").and_then(|v| v.as_bool()).unwrap_or(false);
            let flag = FeatureFlag { key: key.into(), pct_bps: pct, kill_switch: kill, allow_users: Vec::new(), require_attr: None };
            Some(Ok(match args.get("user_id").and_then(|v| v.as_str()) {
                Some(uid) => evaluate_flag(&flag, uid, &BTreeMap::new()),
                None => audit_ab_buckets(&flag, 500),
            }))
        }
        "fb_template" => Some(match (args.get("template").and_then(|v| v.as_str()), args.get("vars_json").and_then(|v| v.as_str())) {
            (Some(tpl), Some(raw)) => parse_json(raw).map(|j| {
                let mut vars = BTreeMap::new();
                if let JsonValue::Object(pairs) = j {
                    for (k, v) in pairs { vars.insert(k, v.as_str().map(String::from).unwrap_or_else(|| v.to_json())); }
                }
                let esc = args.get("escape").and_then(|v| v.as_str()).unwrap_or("html");
                JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("rendered", JsonValue::Str(render_template(tpl, &vars, &BTreeMap::new(), esc)))])
            }),
            _ => Err("missing template or vars_json".into()),
        }),
        "fb_redact" => Some(match args.get("text").and_then(|v| v.as_str()) {
            Some(t) => Ok(redact_text(t)),
            None => Err("missing text".into()),
        }),
        "fb_harness_gen" => Some(match (args.get("file").and_then(|v| v.as_str()), args.get("out_dir").and_then(|v| v.as_str())) {
            (Some(f), Some(o)) => generate_fuzz_harness(Path::new(f), Path::new(o)),
            _ => Err("missing file or out_dir".into()),
        }),
        _ => None,
    }
}
