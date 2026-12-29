use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use fang::ast::{Expr, ExprKind, Function};
use fang::ast_visit::{walk_block, walk_expr};
use fang::json::JsonValue;

use crate::derive_gen::expand_derived_source;
use crate::fmt_lint::{format_fang_source, lint_file};
use crate::workspace::discover_workspace_files;

/// Simple glob matcher supporting `*` and `?` wildcards (case-insensitive on ASCII).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len()
            && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&t[ti]))
        {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn rel_display(root: &Path, path: &Path) -> String {
    let r = path.strip_prefix(root).unwrap_or(path);
    r.display().to_string().replace('\\', "/")
}

fn collect_fn_callees(f: &Function) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut visit = |e: &Expr| {
        if let ExprKind::Call { callee, .. } = &e.kind {
            out.insert(callee.clone());
        }
    };
    for req in &f.requires {
        walk_expr(req, &mut visit);
    }
    for ens in &f.ensures {
        walk_expr(ens, &mut visit);
    }
    walk_block(&f.body, &mut visit);
    out
}

fn doc_comments_above(lines: &[&str], line_1based: usize) -> Vec<String> {
    let mut docs = Vec::new();
    let mut idx = line_1based.saturating_sub(2);
    loop {
        if idx >= lines.len() {
            break;
        }
        let t = lines[idx].trim();
        if let Some(d) = t.strip_prefix("///").or_else(|| t.strip_prefix("//")) {
            docs.push(d.trim().to_string());
        } else if t.starts_with("#[") {
            // Skip attributes directly above the item.
        } else {
            break;
        }
        if idx == 0 {
            break;
        }
        idx -= 1;
    }
    docs.reverse();
    docs
}

fn extract_fn_sig_line(lines: &[&str], line_1based: usize) -> String {
    lines
        .get(line_1based.saturating_sub(1))
        .map(|s| s.trim().trim_end_matches('{').trim().to_string())
        .unwrap_or_default()
}

fn target_files(path: &Path) -> Vec<PathBuf> {
    if path.is_file() {
        vec![path.to_path_buf()]
    } else {
        discover_workspace_files(path)
    }
}

/// Blood `blood map`-style workspace symbol index with glob filters and doc comments.
pub fn map_workspace(
    root: &Path,
    path_glob: Option<&str>,
    sig_glob: Option<&str>,
    include_docs: bool,
) -> Result<JsonValue, String> {
    let files = target_files(root);
    let mut entries = Vec::new();
    for file in &files {
        let rel = rel_display(root, file);
        if let Some(pg) = path_glob {
            if !glob_match(pg, &rel) && !glob_match(&format!("*{}*", pg), &rel) {
                continue;
            }
        }
        let Ok(raw) = fs::read_to_string(file) else {
            continue;
        };
        let lines: Vec<&str> = raw.lines().collect();
        if let Ok((_f, checked)) = fang::check_file(file) {
            for f in &checked.program.functions {
                let sig = extract_fn_sig_line(&lines, f.span.line);
                if let Some(sg) = sig_glob {
                    if !glob_match(sg, &f.name) && !glob_match(sg, &sig) {
                        continue;
                    }
                }
                let mut obj = vec![
                    ("kind", JsonValue::Str("fn".into())),
                    ("name", JsonValue::Str(f.name.clone())),
                    ("file", JsonValue::Str(rel.clone())),
                    ("line", JsonValue::Int(f.span.line as i64)),
                    ("signature", JsonValue::Str(sig)),
                    ("public", JsonValue::Bool(f.is_pub)),
                    ("pure", JsonValue::Bool(f.attrs.pure)),
                    ("total", JsonValue::Bool(f.attrs.total)),
                    ("test", JsonValue::Bool(f.attrs.test)),
                    ("prop_test", JsonValue::Bool(f.attrs.prop_test)),
                    ("requires_count", JsonValue::Int(f.requires.len() as i64)),
                    ("ensures_count", JsonValue::Int(f.ensures.len() as i64)),
                ];
                if include_docs {
                    let docs = doc_comments_above(&lines, f.span.line);
                    obj.push(("doc", JsonValue::Str(docs.join(" "))));
                }
                entries.push(JsonValue::obj(obj));
            }
        }
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            let (kind, name_opt) = if let Some(rest) = t.strip_prefix("pub struct ").or_else(|| t.strip_prefix("struct ")) {
                ("struct", rest.split(&['{', '<'][..]).next().map(|s| s.trim()))
            } else if let Some(rest) = t.strip_prefix("pub const ").or_else(|| t.strip_prefix("const ")) {
                ("const", rest.split(':').next().map(|s| s.trim()))
            } else {
                ("", None)
            };
            if let Some(name) = name_opt.filter(|s| !s.is_empty()) {
                if let Some(sg) = sig_glob {
                    if !glob_match(sg, name) && !glob_match(sg, t) {
                        continue;
                    }
                }
                let mut obj = vec![
                    ("kind", JsonValue::Str(kind.into())),
                    ("name", JsonValue::Str(name.to_string())),
                    ("file", JsonValue::Str(rel.clone())),
                    ("line", JsonValue::Int((idx + 1) as i64)),
                    ("signature", JsonValue::Str(t.to_string())),
                ];
                if include_docs {
                    let docs = doc_comments_above(&lines, idx + 1);
                    obj.push(("doc", JsonValue::Str(docs.join(" "))));
                }
                entries.push(JsonValue::obj(obj));
            }
        }
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("files_scanned", JsonValue::Int(files.len() as i64)),
        ("count", JsonValue::Int(entries.len() as i64)),
        ("items", JsonValue::Array(entries)),
    ]))
}

/// Blood `blood show`-style definition inspector supporting `--docs`, `--callers`, and `--expanded`.
pub fn show_definitions(
    root: &Path,
    names: &[String],
    include_docs: bool,
    include_callers: bool,
    include_expanded: bool,
) -> Result<JsonValue, String> {
    if names.is_empty() {
        return Err("show requires at least one symbol name".into());
    }
    let files = target_files(root);
    let mut callers_map: HashMap<String, Vec<JsonValue>> = HashMap::new();
    let mut cached_sources: Vec<(String, String)> = Vec::new();

    for file in &files {
        let rel = rel_display(root, file);
        let Ok(raw) = fs::read_to_string(file) else {
            continue;
        };
        if include_callers {
            if let Ok((_f, checked)) = fang::check_file(file) {
                for f in &checked.program.functions {
                    for callee in collect_fn_callees(f) {
                        if names.iter().any(|n| n == &callee) {
                            callers_map.entry(callee).or_default().push(JsonValue::obj(vec![
                                ("file", JsonValue::Str(rel.clone())),
                                ("caller", JsonValue::Str(f.name.clone())),
                                ("line", JsonValue::Int(f.span.line as i64)),
                            ]));
                        }
                    }
                }
            }
        }
        cached_sources.push((rel, raw));
    }

    let mut found = Vec::new();
    for target in names {
        for (rel, raw) in &cached_sources {
            let lines: Vec<&str> = raw.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                let t = line.trim();
                let is_fn = t.starts_with(&format!("pub fn {}(", target))
                    || t.starts_with(&format!("fn {}(", target))
                    || t.starts_with(&format!("pub fn {}<", target))
                    || t.starts_with(&format!("fn {}<", target));
                let is_struct = t.starts_with(&format!("pub struct {}", target))
                    || t.starts_with(&format!("struct {}", target));
                let is_const = t.starts_with(&format!("pub const {}:", target))
                    || t.starts_with(&format!("const {}:", target));
                if !(is_fn || is_struct || is_const) {
                    continue;
                }
                let mut end = idx;
                if is_fn || is_struct {
                    let mut depth = 0i32;
                    let mut saw_body_brace = false;
                    let mut in_contract = false;
                    for (j, l) in lines.iter().enumerate().skip(idx) {
                        let lt = l.trim();
                        if is_fn && !saw_body_brace && j > idx {
                            let is_clause = lt.starts_with("requires ")
                                || lt.starts_with("requires{")
                                || lt.starts_with("ensures ")
                                || lt.starts_with("ensures{")
                                || lt.starts_with("decreases ")
                                || lt.starts_with("decreases{")
                                || lt.starts_with("invariant ")
                                || lt.starts_with("invariant{")
                                || lt.starts_with("needs ")
                                || lt.starts_with("needs{");
                            if is_clause {
                                in_contract = true;
                            }
                        }
                        if in_contract {
                            let mut cdepth = 0i32;
                            let mut saw_c = false;
                            for ch in lt.chars() {
                                if ch == '{' {
                                    cdepth += 1;
                                    saw_c = true;
                                } else if ch == '}' {
                                    cdepth -= 1;
                                }
                            }
                            end = j;
                            if saw_c && cdepth <= 0 {
                                in_contract = false;
                            }
                            continue;
                        }
                        for ch in l.chars() {
                            if ch == '{' {
                                depth += 1;
                                saw_body_brace = true;
                            } else if ch == '}' {
                                depth -= 1;
                            }
                        }
                        end = j;
                        if saw_body_brace && depth <= 0 {
                            break;
                        }
                    }
                }
                let snippet = lines[idx..=end.min(lines.len().saturating_sub(1))].join("\n");
                let mut fields = vec![
                    ("name", JsonValue::Str(target.clone())),
                    ("file", JsonValue::Str(rel.clone())),
                    ("line", JsonValue::Int((idx + 1) as i64)),
                    ("source", JsonValue::Str(snippet)),
                ];
                if include_docs {
                    let docs = doc_comments_above(&lines, idx + 1);
                    fields.push(("doc", JsonValue::Str(docs.join(" "))));
                }
                if include_callers {
                    let list = callers_map.get(target).cloned().unwrap_or_default();
                    fields.push(("callers", JsonValue::Array(list)));
                }
                if include_expanded && is_struct {
                    let expanded = expand_derived_source(raw);
                    fields.push(("expanded", JsonValue::Str(expanded)));
                }
                found.push(JsonValue::obj(fields));
            }
        }
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(!found.is_empty())),
        ("count", JsonValue::Int(found.len() as i64)),
        ("definitions", JsonValue::Array(found)),
    ]))
}

/// Extends `lint_file` with Blood-style `--dead [--entry FN]` reachability analysis
/// and `--fix [--dry-run]` auto-formatting fixes.
pub fn lint_dead_and_fix(
    path: &Path,
    check_dead: bool,
    entry_fn: Option<&str>,
    apply_fix: bool,
    dry_run: bool,
) -> Result<(bool, JsonValue), String> {
    let files = target_files(path);
    let mut reports = Vec::new();
    let mut all_ok = true;
    let mut fixed_files = Vec::new();

    if apply_fix {
        for f in &files {
            if let Ok(raw) = fs::read_to_string(f) {
                let formatted = format_fang_source(&raw);
                if formatted != raw {
                    fixed_files.push(rel_display(path, f));
                    if !dry_run {
                        fs::write(f, &formatted)
                            .map_err(|e| format!("failed to write '{}': {}", f.display(), e))?;
                    }
                }
            }
        }
    }

    let mut all_fns: HashMap<String, (String, usize, bool, bool, bool)> = HashMap::new();
    let mut graph: HashMap<String, BTreeSet<String>> = HashMap::new();

    for f in &files {
        let rel = rel_display(path, f);
        let (ok, rep) = lint_file(f)?;
        all_ok &= ok;
        reports.push(rep);

        if check_dead {
            if let Ok((_fl, checked)) = fang::check_file(f) {
                for func in &checked.program.functions {
                    all_fns.insert(
                        func.name.clone(),
                        (rel.clone(), func.span.line, func.is_pub, func.attrs.test, func.attrs.prop_test),
                    );
                    graph
                        .entry(func.name.clone())
                        .or_default()
                        .extend(collect_fn_callees(func));
                }
            }
        }
    }

    let mut dead_items = Vec::new();
    if check_dead {
        let mut reachable = BTreeSet::new();
        let mut queue = VecDeque::new();
        for (name, (_rel, _line, _is_pub, is_test, is_prop)) in &all_fns {
            let is_root = match entry_fn {
                Some(target) => name == target,
                None => name == "main" || *is_test || *is_prop,
            };
            if is_root && reachable.insert(name.clone()) {
                queue.push_back(name.clone());
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(callees) = graph.get(&cur) {
                for c in callees {
                    if all_fns.contains_key(c) && reachable.insert(c.clone()) {
                        queue.push_back(c.clone());
                    }
                }
            }
        }
        let mut dead_names: Vec<String> = all_fns
            .keys()
            .filter(|n| !reachable.contains(*n))
            .cloned()
            .collect();
        dead_names.sort();
        for dn in dead_names {
            if let Some((rel, line, is_pub, _, _)) = all_fns.get(&dn) {
                dead_items.push(JsonValue::obj(vec![
                    ("rule", JsonValue::Str("FB003_DEAD_CODE".into())),
                    ("function", JsonValue::Str(dn)),
                    ("file", JsonValue::Str(rel.clone())),
                    ("line", JsonValue::Int(*line as i64)),
                    ("public", JsonValue::Bool(*is_pub)),
                ]));
            }
        }
    }

    Ok((
        all_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("files_linted", JsonValue::Int(files.len() as i64)),
            ("fixed_files", JsonValue::Array(fixed_files.into_iter().map(JsonValue::Str).collect())),
            ("dry_run", JsonValue::Bool(dry_run)),
            ("dead_count", JsonValue::Int(dead_items.len() as i64)),
            ("dead", JsonValue::Array(dead_items)),
            ("reports", JsonValue::Array(reports)),
        ]),
    ))
}

/// Blood `blood rewrite`-style formatting & safe migration preview/apply tool.
pub fn rewrite_workspace(path: &Path, apply: bool) -> Result<JsonValue, String> {
    let files = target_files(path);
    let mut changes = Vec::new();
    for f in &files {
        let raw = fs::read_to_string(f)
            .map_err(|e| format!("failed reading '{}': {}", f.display(), e))?;
        let next = format_fang_source(&raw);
        if next != raw {
            let old_lines = raw.lines().count() as i64;
            let new_lines = next.lines().count() as i64;
            if apply {
                fs::write(f, &next)
                    .map_err(|e| format!("failed writing '{}': {}", f.display(), e))?;
            }
            changes.push(JsonValue::obj(vec![
                ("file", JsonValue::Str(rel_display(path, f))),
                ("line_delta", JsonValue::Int(new_lines - old_lines)),
                ("applied", JsonValue::Bool(apply)),
            ]));
        }
    }
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("apply", JsonValue::Bool(apply)),
        ("files_scanned", JsonValue::Int(files.len() as i64)),
        ("changed_count", JsonValue::Int(changes.len() as i64)),
        ("changes", JsonValue::Array(changes)),
    ]))
}

/// Transitive reverse call-graph impact analysis governed by `impact_kernel`.
pub fn impact_analysis(root: &Path, target_fn: &str) -> Result<JsonValue, String> {
    use crate::verified_kernel::impact_kernel;
    let files = target_files(root);
    let mut rev_graph: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut fn_meta: HashMap<String, (String, usize, bool, bool)> = HashMap::new();

    for f in &files {
        let rel = rel_display(root, f);
        if let Ok((_fl, checked)) = fang::check_file(f) {
            for func in &checked.program.functions {
                fn_meta.insert(
                    func.name.clone(),
                    (rel.clone(), func.span.line, func.attrs.test, func.attrs.prop_test),
                );
                for callee in collect_fn_callees(func) {
                    rev_graph.entry(callee).or_default().insert(func.name.clone());
                }
            }
        }
    }

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, u64)> = VecDeque::new();
    let mut count: u64 = 0;
    visited.insert(target_fn.to_string());
    queue.push_back((target_fn.to_string(), 0));

    while let Some((cur, depth)) = queue.pop_front() {
        if let Some(callers) = rev_graph.get(&cur) {
            for caller in callers {
                if visited.contains(caller) {
                    continue;
                }
                if !impact_kernel::impact_can_visit(count, depth + 1) {
                    break;
                }
                visited.insert(caller.clone());
                count = impact_kernel::impact_record(count);
                queue.push_back((caller.clone(), depth + 1));
            }
        }
    }

    let mut affected_fns = Vec::new();
    let mut affected_tests = Vec::new();
    let mut affected_props = Vec::new();
    for name in &visited {
        if name == target_fn {
            continue;
        }
        let Some((file, line, is_test, is_prop)) = fn_meta.get(name) else {
            continue;
        };
        let obj = JsonValue::obj(vec![
            ("name", JsonValue::Str(name.clone())),
            ("file", JsonValue::Str(file.clone())),
            ("line", JsonValue::Int(*line as i64)),
        ]);
        if *is_prop {
            affected_props.push(obj);
        } else if *is_test {
            affected_tests.push(obj);
        } else {
            affected_fns.push(obj);
        }
    }

    let total_nodes = (fn_meta.len() as u64).min(impact_kernel::MAX_IMPACT_NODES);
    let affected_total = ((affected_fns.len() + affected_tests.len() + affected_props.len()) as u64).min(total_nodes);
    let pct = impact_kernel::impact_pct(affected_total, total_nodes);

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("target", JsonValue::Str(target_fn.to_string())),
        ("total_functions", JsonValue::Int(total_nodes as i64)),
        ("affected_total", JsonValue::Int(affected_total as i64)),
        ("impact_pct", JsonValue::Int(pct as i64)),
        ("affected_functions", JsonValue::Array(affected_fns)),
        ("affected_tests", JsonValue::Array(affected_tests)),
        ("affected_prop_tests", JsonValue::Array(affected_props)),
    ]))
}
