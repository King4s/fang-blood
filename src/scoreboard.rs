use std::fs;
use std::path::Path;

use fang::json::JsonValue;

use crate::crdt::verify_crdt_laws;
use crate::embedded_kernels::verify_embedded_kernels;
use crate::release_check::run_release_check;
use crate::xml_svg::render_svg_bar_chart;

/// Runs a unified Platform Health self-check suite and renders an offline HTML+SVG scoreboard.
pub fn generate_scoreboard(root: &Path, out_html: Option<&Path>) -> Result<(bool, JsonValue), String> {
    let (certs_ok, kernels, vcs) = verify_embedded_kernels();
    let crdt_ok = verify_crdt_laws().get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let (rel_ok, rel) = run_release_check(root)?;
    let max_lines = match rel.get("max_source_lines") { Some(JsonValue::Int(n)) => *n, _ => 0 };

    let score = (if certs_ok { 40 } else { 0 })
        + (if crdt_ok { 20 } else { 0 })
        + (if rel_ok { 40 } else { 0 });
    let chart_items = vec![
        ("Embedded Kernels".into(), kernels as f64),
        ("Proved VCs".into(), vcs as f64),
        ("Max Source Lines".into(), max_lines as f64),
        ("Health Score".into(), score as f64),
    ];
    let svg = render_svg_bar_chart("fang-blood Platform Scoreboard", &chart_items);
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>fang-blood Scoreboard</title>\
        <style>body{{font-family:system-ui,sans-serif;background:#0b1020;color:#e5e7eb;padding:2rem;}}\
        .cards{{display:flex;gap:1rem;margin-bottom:1.5rem;}}\
        .card{{background:#141b33;border:1px solid #263159;border-radius:10px;padding:1rem 1.4rem;}}</style></head>\
        <body><h1>fang-blood v{} Scoreboard</h1>\
        <div class=\"cards\">\
          <div class=\"card\"><div>Score</div><h2>{}/100</h2></div>\
          <div class=\"card\"><div>Kernels</div><h2>{}</h2></div>\
          <div class=\"card\"><div>Proved VCs</div><h2>{}</h2></div>\
          <div class=\"card\"><div>CRDT Laws</div><h2>{}</h2></div>\
        </div>{}</body></html>\n",
        env!("CARGO_PKG_VERSION"), score, kernels, vcs, crdt_ok, svg
    );

    if let Some(p) = out_html {
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(p, &html).map_err(|e| format!("failed writing scoreboard '{}': {}", p.display(), e))?;
    }
    let all_ok = certs_ok && crdt_ok && rel_ok;
    Ok((
        all_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("version", JsonValue::Str(env!("CARGO_PKG_VERSION").into())),
            ("score", JsonValue::Int(score)),
            ("embedded_kernels", JsonValue::Int(kernels as i64)),
            ("embedded_vcs", JsonValue::Int(vcs)),
            ("certs_ok", JsonValue::Bool(certs_ok)),
            ("crdt_laws_ok", JsonValue::Bool(crdt_ok)),
            ("release_ok", JsonValue::Bool(rel_ok)),
            ("output_html", out_html.map(|p| JsonValue::Str(p.display().to_string().replace('\\', "/"))).unwrap_or(JsonValue::Null)),
        ]),
    ))
}
