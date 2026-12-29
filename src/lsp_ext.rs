use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use fang::json::{parse_json, JsonValue};
use fang::prover::SolverMode;

fn read_lsp_message(reader: &mut impl BufRead) -> Result<Option<String>, String> {
    let mut content_length: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some(val) = trimmed.strip_prefix("Content-Length:") {
            content_length = val.trim().parse::<usize>().ok();
        }
    }
    let Some(len) = content_length else {
        return Ok(None);
    };
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
    String::from_utf8(buf).map(Some).map_err(|e| e.to_string())
}

fn write_lsp_message(writer: &mut impl Write, json: &str) -> Result<(), String> {
    write!(writer, "Content-Length: {}\r\n\r\n{}", json.len(), json).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

fn build_code_lenses(source: &str) -> JsonValue {
    let mut lenses = Vec::new();
    let fn_names: Vec<String> = source
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            t.strip_prefix("pub fn ")
                .or_else(|| t.strip_prefix("fn "))
                .and_then(|r| r.split('(').next())
                .map(|s| s.trim().to_string())
        })
        .collect();

    if let Ok(checked) = fang::check_source(source) {
        let rep = fang::verify_program(&checked, SolverMode::Builtin);
        for f in &checked.program.functions {
            let line = f.span.line.saturating_sub(1) as i64;
            let info = rep.functions.iter().find(|r| r.name == f.name);
            let title = match info {
                Some(r) if r.failed == 0 && r.unknown == 0 => {
                    format!("fang-blood: ✓ {}/{} VCs proved", r.proved, r.proved)
                }
                Some(r) => format!(
                    "fang-blood: ✗ {} failed, {} unknown",
                    r.failed, r.unknown
                ),
                None => "fang-blood: unchecked".into(),
            };
            lenses.push(JsonValue::obj(vec![
                (
                    "range",
                    JsonValue::obj(vec![
                        ("start", JsonValue::obj(vec![("line", JsonValue::Int(line)), ("character", JsonValue::Int(0))])),
                        ("end", JsonValue::obj(vec![("line", JsonValue::Int(line)), ("character", JsonValue::Int(1))])),
                    ]),
                ),
                ("command", JsonValue::obj(vec![("title", JsonValue::Str(title)), ("command", JsonValue::Str("fang-blood.check".into()))])),
            ]));
        }
    }

    // Highlight Blood-style model-check triples (`*_init` / `*_step` / `*_invariant`).
    for name in &fn_names {
        if let Some(prefix) = name.strip_suffix("_init") {
            let has_step = fn_names.contains(&format!("{}_step", prefix));
            let has_inv = fn_names.contains(&format!("{}_invariant", prefix));
            if has_step && has_inv {
                if let Some((line_idx, _)) = source.lines().enumerate().find(|(_, l)| l.contains(&format!("fn {}(", name))) {
                    lenses.push(JsonValue::obj(vec![
                        (
                            "range",
                            JsonValue::obj(vec![
                                ("start", JsonValue::obj(vec![("line", JsonValue::Int(line_idx as i64)), ("character", JsonValue::Int(0))])),
                                ("end", JsonValue::obj(vec![("line", JsonValue::Int(line_idx as i64)), ("character", JsonValue::Int(1))])),
                            ]),
                        ),
                        ("command", JsonValue::obj(vec![("title", JsonValue::Str(format!("▶ model-check {} (init/step/invariant)", prefix))), ("command", JsonValue::Str("fang-blood.modelCheck".into()))])),
                    ]));
                }
            }
        }
    }

    JsonValue::Array(lenses)
}

fn build_hover_text(source: &str) -> String {
    let mut lines = Vec::new();
    for l in source.lines() {
        let t = l.trim();
        if t.starts_with("// Source binary:")
            || t.starts_with("// SHA-256 (binary_id):")
            || t.starts_with("// Address:")
            || t.starts_with("// Lift mode:")
        {
            lines.push(t.trim_start_matches("// ").to_string());
        }
    }
    if lines.is_empty() {
        "fang-blood verified module".to_string()
    } else {
        format!("**Zword Provenance**\n{}", lines.join("\n"))
    }
}

fn diag_entry(line_0: i64, severity: i64, message: String) -> JsonValue {
    JsonValue::obj(vec![
        (
            "range",
            JsonValue::obj(vec![
                ("start", JsonValue::obj(vec![("line", JsonValue::Int(line_0)), ("character", JsonValue::Int(0))])),
                ("end", JsonValue::obj(vec![("line", JsonValue::Int(line_0)), ("character", JsonValue::Int(80))])),
            ]),
        ),
        ("severity", JsonValue::Int(severity)),
        ("source", JsonValue::Str("fang-blood".into())),
        ("message", JsonValue::Str(message)),
    ])
}

/// Builds live LSP diagnostics (parse/typecheck errors + SMT failed/unknown VCs).
pub fn build_diagnostics(source: &str) -> JsonValue {
    let mut diags = Vec::new();
    match fang::check_source(source) {
        Err(errs) => {
            for d in errs {
                let line_0 = d.span.line.saturating_sub(1) as i64;
                diags.push(diag_entry(line_0, 1, d.message));
            }
        }
        Ok(checked) => {
            let rep = fang::verify_program(&checked, SolverMode::Builtin);
            for f in &rep.functions {
                if f.failed > 0 || f.unknown > 0 {
                    let line_0 = checked
                        .program
                        .functions
                        .iter()
                        .find(|pf| pf.name == f.name)
                        .map(|pf| pf.span.line.saturating_sub(1) as i64)
                        .unwrap_or(0);
                    let sev = if f.failed > 0 { 1 } else { 2 };
                    diags.push(diag_entry(
                        line_0,
                        sev,
                        format!(
                            "fn '{}': {} failed, {} unknown VC(s)",
                            f.name, f.failed, f.unknown
                        ),
                    ));
                }
            }
        }
    }
    JsonValue::Array(diags)
}

/// Builds LSP `documentSymbol` array for functions, structs, and constants.
pub fn build_document_symbols(source: &str) -> JsonValue {
    let mut syms = Vec::new();
    for (idx, line) in source.lines().enumerate() {
        let t = line.trim();
        let (kind, name_opt) = if let Some(rest) = t.strip_prefix("pub fn ").or_else(|| t.strip_prefix("fn ")) {
            (12i64, rest.split(&['(', '<'][..]).next().map(|s| s.trim()))
        } else if let Some(rest) = t.strip_prefix("pub struct ").or_else(|| t.strip_prefix("struct ")) {
            (23i64, rest.split(&['{', '<'][..]).next().map(|s| s.trim()))
        } else if let Some(rest) = t.strip_prefix("pub const ").or_else(|| t.strip_prefix("const ")) {
            (14i64, rest.split(':').next().map(|s| s.trim()))
        } else {
            (0, None)
        };
        if let Some(name) = name_opt.filter(|s| !s.is_empty()) {
            let line_0 = idx as i64;
            let range = JsonValue::obj(vec![
                ("start", JsonValue::obj(vec![("line", JsonValue::Int(line_0)), ("character", JsonValue::Int(0))])),
                ("end", JsonValue::obj(vec![("line", JsonValue::Int(line_0)), ("character", JsonValue::Int(line.len() as i64))])),
            ]);
            syms.push(JsonValue::obj(vec![
                ("name", JsonValue::Str(name.to_string())),
                ("kind", JsonValue::Int(kind)),
                ("range", range.clone()),
                ("selectionRange", range),
            ]));
        }
    }
    JsonValue::Array(syms)
}

fn publish_diagnostics(writer: &mut impl Write, uri: &str, src: &str) -> Result<(), String> {
    let diags = if uri.ends_with(".fbg") {
        crate::lsp_v10::build_fbg_diagnostics(src)
    } else {
        build_diagnostics(src)
    };
    let notif = JsonValue::obj(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("method", JsonValue::Str("textDocument/publishDiagnostics".into())),
        (
            "params",
            JsonValue::obj(vec![
                ("uri", JsonValue::Str(uri.to_string())),
                ("diagnostics", diags),
            ]),
        ),
    ]);
    write_lsp_message(writer, &notif.to_json())
}

/// Runs the enriched `fang-blood lsp` server (live publishDiagnostics,
/// documentSymbol, proof + model-check CodeLens, and Zword provenance hover).
pub fn run_lsp_ext_server() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut docs: HashMap<String, String> = HashMap::new();

    while let Some(raw) = read_lsp_message(&mut reader)? {
        let Ok(msg) = parse_json(&raw) else {
            continue;
        };
        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let id = msg.get("id").cloned();
        let params = msg.get("params");

        match method {
            "initialize" => {
                if let Some(id) = id {
                    let resp = JsonValue::obj(vec![
                        ("jsonrpc", JsonValue::Str("2.0".into())),
                        ("id", id),
                        (
                            "result",
                            JsonValue::obj(vec![
                                (
                                    "capabilities",
                                    JsonValue::obj(vec![
                                        ("textDocumentSync", JsonValue::Int(1)),
                                        ("hoverProvider", JsonValue::Bool(true)),
                                        ("definitionProvider", JsonValue::Bool(true)),
                                        ("codeActionProvider", JsonValue::Bool(true)),
                                        ("documentSymbolProvider", JsonValue::Bool(true)),
                                        ("codeLensProvider", JsonValue::obj(vec![("resolveProvider", JsonValue::Bool(false))])),
                                    ]),
                                ),
                                (
                                    "serverInfo",
                                    JsonValue::obj(vec![
                                        ("name", JsonValue::Str("fang-blood-lsp".into())),
                                        ("version", JsonValue::Str(env!("CARGO_PKG_VERSION").into())),
                                    ]),
                                ),
                            ]),
                        ),
                    ]);
                    write_lsp_message(&mut writer, &resp.to_json())?;
                }
            }
            "textDocument/didOpen" => {
                if let Some(td) = params.and_then(|p| p.get("textDocument")) {
                    if let (Some(uri), Some(text)) = (
                        td.get("uri").and_then(|v| v.as_str()),
                        td.get("text").and_then(|v| v.as_str()),
                    ) {
                        docs.insert(uri.to_string(), text.to_string());
                        publish_diagnostics(&mut writer, uri, text)?;
                    }
                }
            }
            "textDocument/didChange" => {
                if let (Some(uri), Some(JsonValue::Array(changes))) = (
                    params.and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(|v| v.as_str()),
                    params.and_then(|p| p.get("contentChanges")),
                ) {
                    if let Some(text) = changes.last().and_then(|c| c.get("text")).and_then(|v| v.as_str()) {
                        docs.insert(uri.to_string(), text.to_string());
                        publish_diagnostics(&mut writer, uri, text)?;
                    }
                }
            }
            "textDocument/documentSymbol" => {
                if let Some(id) = id {
                    let uri = params
                        .and_then(|p| p.get("textDocument"))
                        .and_then(|t| t.get("uri"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let src = docs.get(uri).map(|s| s.as_str()).unwrap_or("");
                    let resp = JsonValue::obj(vec![
                        ("jsonrpc", JsonValue::Str("2.0".into())),
                        ("id", id),
                        ("result", build_document_symbols(src)),
                    ]);
                    write_lsp_message(&mut writer, &resp.to_json())?;
                }
            }
            "textDocument/codeLens" => {
                if let Some(id) = id {
                    let uri = params
                        .and_then(|p| p.get("textDocument"))
                        .and_then(|t| t.get("uri"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let src = docs.get(uri).map(|s| s.as_str()).unwrap_or("");
                    let resp = JsonValue::obj(vec![
                        ("jsonrpc", JsonValue::Str("2.0".into())),
                        ("id", id),
                        ("result", build_code_lenses(src)),
                    ]);
                    write_lsp_message(&mut writer, &resp.to_json())?;
                }
            }
            "textDocument/hover" => {
                if let Some(id) = id {
                    let uri = params
                        .and_then(|p| p.get("textDocument"))
                        .and_then(|t| t.get("uri"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let line_0 = match params.and_then(|p| p.get("position")).and_then(|p| p.get("line")) {
                        Some(JsonValue::Int(n)) if *n >= 0 => *n as usize, _ => 0,
                    };
                    let col_0 = match params.and_then(|p| p.get("position")).and_then(|p| p.get("character")) {
                        Some(JsonValue::Int(n)) if *n >= 0 => *n as usize, _ => 0,
                    };
                    let src = docs.get(uri).map(|s| s.as_str()).unwrap_or("");
                    let fallback = build_hover_text(src);
                    let rich = crate::lsp_v10::build_rich_hover(src, line_0, col_0, &fallback);
                    let resp = JsonValue::obj(vec![
                        ("jsonrpc", JsonValue::Str("2.0".into())),
                        ("id", id),
                        (
                            "result",
                            JsonValue::obj(vec![(
                                "contents",
                                JsonValue::obj(vec![
                                    ("kind", JsonValue::Str("markdown".into())),
                                    ("value", JsonValue::Str(rich)),
                                ]),
                            )]),
                        ),
                    ]);
                    write_lsp_message(&mut writer, &resp.to_json())?;
                }
            }
            "textDocument/definition" => {
                if let Some(id) = id {
                    let uri = params.and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(|v| v.as_str()).unwrap_or("");
                    let line_0 = match params.and_then(|p| p.get("position")).and_then(|p| p.get("line")) {
                        Some(JsonValue::Int(n)) if *n >= 0 => *n as usize, _ => 0,
                    };
                    let col_0 = match params.and_then(|p| p.get("position")).and_then(|p| p.get("character")) {
                        Some(JsonValue::Int(n)) if *n >= 0 => *n as usize, _ => 0,
                    };
                    let src = docs.get(uri).map(|s| s.as_str()).unwrap_or("");
                    let resp = JsonValue::obj(vec![
                        ("jsonrpc", JsonValue::Str("2.0".into())),
                        ("id", id),
                        ("result", crate::lsp_v10::build_definition(uri, src, line_0, col_0)),
                    ]);
                    write_lsp_message(&mut writer, &resp.to_json())?;
                }
            }
            "textDocument/codeAction" => {
                if let Some(id) = id {
                    let uri = params.and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(|v| v.as_str()).unwrap_or("");
                    let src = docs.get(uri).map(|s| s.as_str()).unwrap_or("");
                    let resp = JsonValue::obj(vec![
                        ("jsonrpc", JsonValue::Str("2.0".into())),
                        ("id", id),
                        ("result", crate::lsp_v10::build_code_actions(uri, src)),
                    ]);
                    write_lsp_message(&mut writer, &resp.to_json())?;
                }
            }
            "shutdown" => {
                if let Some(id) = id {
                    let resp = JsonValue::obj(vec![
                        ("jsonrpc", JsonValue::Str("2.0".into())),
                        ("id", id),
                        ("result", JsonValue::Null),
                    ]);
                    write_lsp_message(&mut writer, &resp.to_json())?;
                }
            }
            "exit" => break,
            _ => {}
        }
    }
    Ok(())
}
