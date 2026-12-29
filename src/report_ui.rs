use std::fs;
use std::path::Path;

use fang::audit::audit_program;
use fang::json::JsonValue;
use fang::prover::SolverMode;

use crate::ledger::Ledger;
use crate::workspace::discover_workspace_files;
use crate::xml_svg::render_svg_bar_chart;

/// Generates a zero-dependency standalone dark-mode HTML dashboard + JSON summary
/// covering workspace `.fg` proofs, strict audit status, and optional `ledger.json`.
pub fn generate_report(root: &Path, out_html: Option<&Path>) -> Result<(bool, JsonValue), String> {
    let files = discover_workspace_files(root);
    let mut rows_html = String::new();
    let mut rows_json = Vec::new();
    let mut chart_items: Vec<(String, f64)> = Vec::new();
    let mut total_vcs = 0i64;
    let mut total_ok = 0i64;
    let mut all_ok = true;

    for fg in &files {
        let rel = fg
            .strip_prefix(root)
            .unwrap_or(fg)
            .display()
            .to_string()
            .replace('\\', "/");
        let (ok, proved, strict_ok, lines) = match fang::check_file(fg) {
            Ok((_, checked)) => {
                let vrep = fang::verify_program(&checked, SolverMode::Builtin);
                let aud = audit_program(&checked, SolverMode::Builtin);
                let lc = fs::read_to_string(fg).map(|s| s.lines().count()).unwrap_or(0);
                (vrep.is_ok(), vrep.proved as i64, aud.is_strict_clean(), lc)
            }
            Err(_) => (false, 0, false, 0),
        };
        if ok {
            total_ok += 1;
        } else {
            all_ok = false;
        }
        total_vcs += proved;
        let badge = if ok {
            "<span class=\"ok\">PROVED</span>"
        } else {
            "<span class=\"fail\">FAILED</span>"
        };
        rows_html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            rel,
            badge,
            proved,
            if strict_ok { "strict" } else { "standard" },
            lines
        ));
        chart_items.push((rel.clone(), proved as f64));
        rows_json.push(JsonValue::obj(vec![
            ("file", JsonValue::Str(rel)),
            ("ok", JsonValue::Bool(ok)),
            ("proved_vcs", JsonValue::Int(proved)),
            ("strict_ok", JsonValue::Bool(strict_ok)),
            ("lines", JsonValue::Int(lines as i64)),
        ]));
    }

    let svg_chart = render_svg_bar_chart("Proved VCs per Module", &chart_items);
    let ledger_pct = Ledger::load(&root.join("ledger.json"))
        .map(|l| l.coverage_pct(4) as i64)
        .unwrap_or(-1);
    let ledger_card = if ledger_pct >= 0 {
        format!("{}%", ledger_pct)
    } else {
        "n/a".into()
    };

    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>fang-blood Proof Report</title>\
        <style>body{{font-family:system-ui,sans-serif;background:#0b1020;color:#e5e7eb;padding:2rem;}}\
        .cards{{display:flex;gap:1rem;margin-bottom:1.5rem;}}\
        .card{{background:#141b33;border:1px solid #263159;border-radius:10px;padding:1rem 1.4rem;}}\
        .chart{{margin-bottom:1.5rem;max-width:720px;}}\
        table{{width:100%;border-collapse:collapse;background:#11172a;border-radius:8px;overflow:hidden;}}\
        th,td{{padding:.65rem .9rem;text-align:left;border-bottom:1px solid #1f2a4d;}}\
        .ok{{color:#34d399;font-weight:600;}}.fail{{color:#f87171;font-weight:600;}}</style></head>\
        <body><h1>fang-blood Proof &amp; Audit Report</h1>\
        <div class=\"cards\">\
          <div class=\"card\"><div>Modules</div><h2>{}/{}</h2></div>\
          <div class=\"card\"><div>Proved VCs</div><h2>{}</h2></div>\
          <div class=\"card\"><div>Ledger Certified</div><h2>{}</h2></div>\
        </div>\
        <div class=\"chart\">{}</div>\
        <table><thead><tr><th>Module</th><th>Status</th><th>VCs</th><th>Audit</th><th>Lines</th></tr></thead>\
        <tbody>{}</tbody></table></body></html>\n",
        total_ok,
        files.len(),
        total_vcs,
        ledger_card,
        svg_chart,
        rows_html
    );

    if let Some(p) = out_html {
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(p, &html).map_err(|e| format!("failed to write '{}': {}", p.display(), e))?;
    }

    Ok((
        all_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("files_total", JsonValue::Int(files.len() as i64)),
            ("files_ok", JsonValue::Int(total_ok)),
            ("total_proved_vcs", JsonValue::Int(total_vcs)),
            ("ledger_certified_pct", JsonValue::Int(ledger_pct)),
            (
                "output_html",
                out_html
                    .map(|p| JsonValue::Str(p.display().to_string().replace('\\', "/")))
                    .unwrap_or(JsonValue::Null),
            ),
            ("modules", JsonValue::Array(rows_json)),
        ]),
    ))
}
