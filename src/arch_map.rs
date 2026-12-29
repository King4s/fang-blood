use std::fs;
use std::path::Path;

use fang::json::JsonValue;

use crate::code_nav::{lint_dead_and_fix, map_workspace};
use crate::contract_advisor::advise_file;
use crate::dep_graph::analyze_workspace_dag;
use crate::workspace::discover_workspace_files;
use crate::xml_svg::render_svg_bar_chart;

/// Generates a zero-CDN offline interactive HTML+SVG Architecture Explorer combining
/// module DAG, function inventory, contract scores, and dead-code markers.
pub fn generate_arch_map(root: &Path, out_html: Option<&Path>) -> Result<JsonValue, String> {
    let files = discover_workspace_files(root);
    let (dag_ok, dag_json) = analyze_workspace_dag(root)?;
    let map_json = map_workspace(root, None, None, false)?;
    let sym_count = match map_json.get("count") { Some(JsonValue::Int(n)) => *n, _ => 0 };

    let mut chart_scores: Vec<(String, f64)> = Vec::new();
    let mut rows_html = String::new();
    let mut modules_json = Vec::new();
    let mut total_dead = 0i64;

    for fg in &files {
        let rel = fg
            .strip_prefix(root)
            .unwrap_or(fg)
            .display()
            .to_string()
            .replace('\\', "/");
        let score = advise_file(fg)
            .ok()
            .and_then(|j| match j.get("average_score") {
                Some(JsonValue::Int(n)) => Some(*n),
                _ => None,
            })
            .unwrap_or(0);
        let dead = lint_dead_and_fix(fg, true, None, false, true)
            .ok()
            .and_then(|(_, j)| match j.get("dead_count") {
                Some(JsonValue::Int(n)) => Some(*n),
                _ => None,
            })
            .unwrap_or(0);
        total_dead += dead;
        chart_scores.push((rel.clone(), score as f64));
        let cls = if score >= 80 { "hi" } else if score >= 50 { "mid" } else { "lo" };
        rows_html.push_str(&format!(
            "<tr><td>{}</td><td class=\"{}\">{}/100</td><td>{}</td></tr>\n",
            rel, cls, score, dead
        ));
        modules_json.push(JsonValue::obj(vec![
            ("file", JsonValue::Str(rel)),
            ("contract_score", JsonValue::Int(score)),
            ("dead_functions", JsonValue::Int(dead)),
        ]));
    }

    let svg = render_svg_bar_chart("Contract Score Heatmap (0-100)", &chart_scores);
    let dag_mermaid = dag_json.get("mermaid").and_then(|v| v.as_str()).unwrap_or("");
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>fang-blood Arch Map</title>\
        <style>body{{font-family:system-ui,sans-serif;background:#0b1020;color:#e5e7eb;padding:2rem;}}\
        .cards{{display:flex;gap:1rem;margin-bottom:1.5rem;}}\
        .card{{background:#141b33;border:1px solid #263159;border-radius:10px;padding:1rem 1.4rem;}}\
        table{{width:100%;border-collapse:collapse;background:#11172a;margin-top:1.5rem;}}\
        th,td{{padding:.6rem .9rem;text-align:left;border-bottom:1px solid #1f2a4d;}}\
        .hi{{color:#34d399;font-weight:600;}}.mid{{color:#fbbf24;}}.lo{{color:#f87171;font-weight:600;}}\
        pre{{background:#0f172a;padding:1rem;border-radius:8px;overflow:auto;}}</style></head>\
        <body><h1>fang-blood Architecture &amp; Contract Explorer</h1>\
        <div class=\"cards\">\
          <div class=\"card\"><div>Modules</div><h2>{}</h2></div>\
          <div class=\"card\"><div>Symbols</div><h2>{}</h2></div>\
          <div class=\"card\"><div>DAG Acyclic</div><h2>{}</h2></div>\
          <div class=\"card\"><div>Dead Fns</div><h2>{}</h2></div>\
        </div>\
        {}<table><thead><tr><th>Module</th><th>Contract Score</th><th>Dead Fns</th></tr></thead>\
        <tbody>{}</tbody></table><h3>DAG</h3><pre>{}</pre></body></html>\n",
        files.len(), sym_count, dag_ok, total_dead, svg, rows_html, dag_mermaid
    );

    if let Some(p) = out_html {
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(p, &html).map_err(|e| format!("failed writing '{}': {}", p.display(), e))?;
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("dag_ok", JsonValue::Bool(dag_ok)),
        ("modules_count", JsonValue::Int(files.len() as i64)),
        ("symbol_count", JsonValue::Int(sym_count)),
        ("dead_functions", JsonValue::Int(total_dead)),
        (
            "output_html",
            out_html
                .map(|p| JsonValue::Str(p.display().to_string().replace('\\', "/")))
                .unwrap_or(JsonValue::Null),
        ),
        ("modules", JsonValue::Array(modules_json)),
    ]))
}
