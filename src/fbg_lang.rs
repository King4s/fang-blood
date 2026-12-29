use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use fang::interp::{eval_call, Value};
use fang::json::JsonValue;
use fang::prover::SolverMode;

use crate::batteries::{LoopbackHttp, MemKv, TapeRng};
use crate::effects_sandbox::MemFs;
use crate::sql_engine::MemSql;
use crate::verified_kernel;

#[derive(Debug, Clone)]
pub struct FbgLayer {
    pub full_name: String,
    pub service_name: String,
    pub methods: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct FbgProvideTest {
    pub name: String,
    pub providers: Vec<String>,
    pub stmts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedFbg {
    pub fang_source: String,
    pub services: Vec<String>,
    pub layers: BTreeMap<String, FbgLayer>,
    pub tests: Vec<FbgProvideTest>,
}

fn find_matching_brace(chars: &[char], open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_str = false;
    let mut i = open_idx;
    while i < chars.len() {
        let ch = chars[i];
        if in_str {
            if ch == '\\' && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn strip_quotes(s: &str) -> String {
    let t = s.trim();
    t.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t)
        .to_string()
}

fn parse_layer_methods(body: &str) -> BTreeMap<String, String> {
    let mut methods = BTreeMap::new();
    let mut rest = body;
    while let Some(pos) = rest.find("fn ") {
        let after_fn = &rest[pos + 3..];
        let name_end = after_fn
            .find('(')
            .unwrap_or(after_fn.len());
        let name = after_fn[..name_end].trim().to_string();
        if let Some(open_rel) = after_fn.find('{') {
            let chars: Vec<char> = after_fn.chars().collect();
            let open_char = after_fn[..open_rel].chars().count();
            if let Some(close_char) = find_matching_brace(&chars, open_char) {
                let inner: String = chars[open_char + 1..close_char].iter().collect();
                methods.insert(name, strip_quotes(inner.trim()));
                let byte_after: usize = chars[..=close_char].iter().map(|c| c.len_utf8()).sum();
                rest = &after_fn[byte_after..];
                continue;
            }
        }
        break;
    }
    methods
}

/// Parses a `.fbg` file containing pure Fang functions plus Blood-style
/// `service`, `layer`, and `provide_test` blocks.
pub fn parse_fbg(source: &str) -> Result<ParsedFbg, String> {
    let chars: Vec<char> = source.chars().collect();
    let mut fang_source = String::new();
    let mut services = Vec::new();
    let mut layers = BTreeMap::new();
    let mut tests = Vec::new();

    let mut i = 0usize;
    while i < chars.len() {
        let line_start = i;
        while i < chars.len() && chars[i] != '\n' {
            i += 1;
        }
        let line_end = i;
        if i < chars.len() {
            i += 1;
        }
        let line: String = chars[line_start..line_end].iter().collect();
        let trimmed = line.trim();

        if trimmed.starts_with("effect ") && trimmed.contains('{') {
            let open_offset = line.find('{').map(|b| line[..b].chars().count()).unwrap_or(0);
            let close = find_matching_brace(&chars, line_start + open_offset)
                .ok_or_else(|| "unclosed effect block".to_string())?;
            i = close + 1;
            continue;
        }

        if trimmed.starts_with("service ") && trimmed.contains('{') {
            let svc_name = trimmed
                .trim_start_matches("service ")
                .split('{')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let open_offset = line.find('{').map(|b| line[..b].chars().count()).unwrap_or(0);
            let close = find_matching_brace(&chars, line_start + open_offset)
                .ok_or_else(|| format!("unclosed service block '{}'", svc_name))?;
            services.push(svc_name);
            i = close + 1;
            continue;
        }

        if trimmed.starts_with("layer ") && trimmed.contains('{') {
            let header = trimmed
                .trim_start_matches("layer ")
                .split('{')
                .next()
                .unwrap_or("")
                .trim();
            let (full_name, service_name) = match header.split_once(':') {
                Some((l, s)) => (l.trim().to_string(), s.trim().to_string()),
                None => return Err(format!("layer header must be `layer Name.Variant: Service`: '{}'", header)),
            };
            let open_offset = line.find('{').map(|b| line[..b].chars().count()).unwrap_or(0);
            let close = find_matching_brace(&chars, line_start + open_offset)
                .ok_or_else(|| format!("unclosed layer block '{}'", full_name))?;
            let body: String = chars[line_start + open_offset + 1..close].iter().collect();
            let methods = parse_layer_methods(&body);
            layers.insert(
                full_name.clone(),
                FbgLayer {
                    full_name,
                    service_name,
                    methods,
                },
            );
            i = close + 1;
            continue;
        }

        if trimmed.starts_with("provide_test ") && trimmed.contains('{') {
            let name_part = trimmed
                .trim_start_matches("provide_test ")
                .split('{')
                .next()
                .unwrap_or("")
                .trim();
            let test_name = strip_quotes(name_part);
            let open_offset = line.find('{').map(|b| line[..b].chars().count()).unwrap_or(0);
            let close = find_matching_brace(&chars, line_start + open_offset)
                .ok_or_else(|| format!("unclosed provide_test '{}'", test_name))?;
            let outer_body: String = chars[line_start + open_offset + 1..close].iter().collect();
            let (providers, body_stmts) = parse_provide_block(&outer_body)?;
            tests.push(FbgProvideTest {
                name: test_name,
                providers,
                stmts: body_stmts,
            });
            i = close + 1;
            continue;
        }

        fang_source.push_str(&line);
        fang_source.push('\n');
    }

    Ok(ParsedFbg {
        fang_source,
        services,
        layers,
        tests,
    })
}

fn parse_provide_block(outer: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let trimmed = outer.trim();
    let Some(rest) = trimmed.strip_prefix("provide") else {
        return Err("provide_test body must start with `provide { ... } { ... }`".into());
    };
    let chars: Vec<char> = rest.chars().collect();
    let p_open = chars.iter().position(|c| *c == '{').ok_or("missing provider list '{'")?;
    let p_close = find_matching_brace(&chars, p_open).ok_or("unclosed provider list")?;
    let p_str: String = chars[p_open + 1..p_close].iter().collect();
    let providers: Vec<String> = p_str
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let b_open = chars[p_close + 1..]
        .iter()
        .position(|c| *c == '{')
        .map(|off| p_close + 1 + off)
        .ok_or("missing provide body '{'")?;
    let b_close = find_matching_brace(&chars, b_open).ok_or("unclosed provide body")?;
    let b_str: String = chars[b_open + 1..b_close].iter().collect();
    let stmts: Vec<String> = b_str
        .lines()
        .map(|l| l.trim().trim_end_matches(';').trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    Ok((providers, stmts))
}

fn parse_csv_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    for ch in raw.chars() {
        if ch == '"' {
            in_str = !in_str;
            cur.push(ch);
        } else if ch == ',' && !in_str {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_string());
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

struct ProvideCtx<'a> {
    vars: BTreeMap<String, String>,
    active_layers: BTreeMap<String, &'a FbgLayer>,
    checked: &'a fang::ast::CheckedProgram,
    memfs: MemFs,
    memkv: MemKv,
    memsql: MemSql,
    http: LoopbackHttp,
    tape: TapeRng,
    now_ms: u64,
    v3: crate::fbg_v3::FbgV3State,
}

fn resolve_expr_str(expr: &str, ctx: &mut ProvideCtx<'_>) -> Result<String, String> {
    let lhs = expr.trim();
    if let Some(val) = ctx.vars.get(lhs) {
        return Ok(val.clone());
    }
    if let Some(v3_val) = crate::fbg_v3::try_eval_v3_expr(&mut ctx.v3, lhs)? {
        return Ok(v3_val);
    }
    if (lhs.starts_with('"') && lhs.ends_with('"') && lhs.len() >= 2)
        || lhs.parse::<i128>().is_ok()
        || lhs == "true"
        || lhs == "false"
    {
        return Ok(strip_quotes(lhs));
    }
    if let Some(inner) = lhs.strip_prefix("fs.read(").and_then(|s| s.strip_suffix(')')) {
        Ok(ctx.memfs.read_text(&strip_quotes(inner)).unwrap_or_default())
    } else if let Some(inner) = lhs.strip_prefix("kv.get(").and_then(|s| s.strip_suffix(')')) {
        Ok(ctx.memkv.get(&strip_quotes(inner)).unwrap_or_default())
    } else if let Some(inner) = lhs
        .strip_prefix("table.query_gt_count(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let args = parse_csv_args(inner);
        if args.len() != 3 {
            return Err(format!("table.query_gt_count expects 3 args in '{}'", lhs));
        }
        let min_v = args[2]
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("invalid min value '{}'", args[2]))?;
        Ok(ctx
            .memkv
            .query_gt_i64(&strip_quotes(&args[0]), &strip_quotes(&args[1]), min_v)
            .len()
            .to_string())
    } else if let Some(inner) = lhs.strip_prefix("sql.query_count(").and_then(|s| s.strip_suffix(')')) {
        let res = ctx.memsql.exec(&strip_quotes(inner), &[])?;
        Ok(res.rows.len().to_string())
    } else if let Some(inner) = lhs.strip_prefix("sql.query_val(").and_then(|s| s.strip_suffix(')')) {
        let res = ctx.memsql.exec(&strip_quotes(inner), &[])?;
        Ok(res
            .rows
            .first()
            .and_then(|r| r.first())
            .map(|v| v.as_display())
            .unwrap_or_default())
    } else if let Some(inner) = lhs.strip_prefix("http.get(").and_then(|s| s.strip_suffix(')')) {
        Ok(ctx.http.request("GET", &strip_quotes(inner), "").body)
    } else if lhs == "clock.now()" {
        Ok(ctx.now_ms.to_string())
    } else if let Some(inner) = lhs.strip_prefix("tape.pick(").and_then(|s| s.strip_suffix(')')) {
        let max_v = inner
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid tape.pick bound '{}'", inner))?;
        Ok(ctx.tape.pick(max_v).to_string())
    } else if let Some(inner) = lhs.strip_prefix("race(").and_then(|s| s.strip_suffix(')')) {
        let mut best_name = "";
        let mut best_ms = u64::MAX;
        for part in inner.split(',') {
            if let Some((n, d)) = part.split_once(':') {
                let ms = d.trim().parse::<u64>().unwrap_or(u64::MAX);
                if best_ms == u64::MAX || verified_kernel::race_winner_index(best_ms, ms) == 1 {
                    best_ms = ms;
                    best_name = n.trim();
                }
            }
        }
        if best_ms != u64::MAX {
            ctx.now_ms = verified_kernel::clock_advance(ctx.now_ms, best_ms);
        }
        Ok(best_name.to_string())
    } else if let Some(call_part) = lhs.strip_prefix("call ") {
        let (fn_name, arg_str) = call_part
            .split_once('(')
            .ok_or_else(|| format!("bad call syntax '{}'", lhs))?;
        let arg_str = arg_str.trim_end_matches(')');
        let mut vals = Vec::new();
        for a in parse_csv_args(arg_str) {
            let resolved = ctx.vars.get(a.trim()).map(|s| s.as_str()).unwrap_or(a.trim());
            if let Ok(n) = resolved.parse::<i128>() {
                vals.push(Value::Int(n));
            } else if resolved == "true" || resolved == "false" {
                vals.push(Value::Bool(resolved == "true"));
            } else {
                vals.push(Value::Str(strip_quotes(resolved)));
            }
        }
        match eval_call(ctx.checked, fn_name.trim(), vals)? {
            Value::Int(n) => Ok(n.to_string()),
            Value::Bool(b) => Ok(b.to_string()),
            Value::Str(s) => Ok(s),
            other => Ok(format!("{:?}", other)),
        }
    } else if let Some(svc_part) = lhs.strip_prefix("service ") {
        let (svc_method, rest) = svc_part
            .split_once('(')
            .ok_or_else(|| format!("bad service syntax '{}'", lhs))?;
        let arg_str = rest.trim_end_matches(')');
        let call_args = parse_csv_args(arg_str);
        let (svc_name, method_name) = svc_method
            .trim()
            .split_once('.')
            .ok_or_else(|| format!("service call must be Service.method(): '{}'", svc_method))?;
        let override_key = format!("{}.{}", svc_name, method_name);
        if let Some(mocked) = ctx.v3.mock_overrides.get(&override_key) {
            return Ok(mocked.clone());
        }
        let layer = ctx
            .active_layers
            .get(svc_name)
            .ok_or_else(|| format!("no layer provided for service '{}'", svc_name))?;
        let mut rendered = layer
            .methods
            .get(method_name)
            .cloned()
            .ok_or_else(|| format!("method '{}' missing in layer '{}'", method_name, layer.full_name))?;
        for (idx, raw_arg) in call_args.iter().enumerate() {
            let val = ctx
                .vars
                .get(raw_arg.trim())
                .cloned()
                .unwrap_or_else(|| strip_quotes(raw_arg));
            rendered = rendered.replace(&format!("{{arg{}}}", idx), &val);
        }
        Ok(rendered)
    } else {
        Err(format!("unsupported assert/let expr '{}'", lhs))
    }
}

fn split_assert_cmp(cond: &str) -> Result<(&str, &str, &str), String> {
    for op in ["==", "!=", ">", "<"] {
        if let Some((l, r)) = cond.split_once(op) {
            return Ok((l.trim(), op, r.trim()));
        }
    }
    Err(format!("assert requires `==`, `!=`, `>`, or `<` in '{}'", cond))
}

fn run_single_provide_test(
    test: &FbgProvideTest,
    parsed: &ParsedFbg,
    checked: &fang::ast::CheckedProgram,
) -> Result<(bool, Option<String>), String> {
    let mut active_layers: BTreeMap<String, &FbgLayer> = BTreeMap::new();
    for prov in &test.providers {
        if let Some(layer) = parsed.layers.get(prov) {
            active_layers.insert(layer.service_name.clone(), layer);
        }
    }
    let mut ctx = ProvideCtx {
        vars: BTreeMap::new(),
        active_layers,
        checked,
        memfs: MemFs::new(verified_kernel::MAX_MEMFS_BYTES),
        memkv: MemKv::new(),
        memsql: MemSql::new(),
        http: LoopbackHttp::new(),
        tape: TapeRng::from_seed(42),
        now_ms: 0,
        v3: crate::fbg_v3::FbgV3State::default(),
    };

    let mut resume_count = 0u64;
    for stmt in &test.stmts {
        if crate::fbg_effects::try_exec_handle_stmt(stmt, &mut resume_count)?.is_some() {
            continue;
        }
        if crate::fbg_v3::try_exec_v3_stmt(&mut ctx.v3, stmt)? {
            continue;
        }
        if crate::fbg_v4::try_exec_v4_stmt(ctx.checked, stmt)? {
            continue;
        }
        if let Some(rest) = stmt.strip_prefix("let ") {
            let (name, expr) = rest
                .split_once('=')
                .ok_or_else(|| format!("let binding requires `=` in '{}'", stmt))?;
            let val = resolve_expr_str(expr, &mut ctx)?;
            ctx.vars.insert(name.trim().to_string(), val);
        } else if let Some(inner) = stmt.strip_prefix("fs.write(").and_then(|s| s.strip_suffix(')')) {
            let args = parse_csv_args(inner);
            if args.len() != 2 {
                return Err(format!("fs.write expects 2 args in '{}'", stmt));
            }
            ctx.memfs.write_text(&strip_quotes(&args[0]), &strip_quotes(&args[1]))?;
        } else if let Some(inner) = stmt.strip_prefix("kv.put(").and_then(|s| s.strip_suffix(')')) {
            let args = parse_csv_args(inner);
            if args.len() != 2 {
                return Err(format!("kv.put expects 2 args in '{}'", stmt));
            }
            ctx.memkv.put(&strip_quotes(&args[0]), &strip_quotes(&args[1]));
        } else if let Some(inner) = stmt
            .strip_prefix("table.insert(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let args = parse_csv_args(inner);
            if args.len() != 3 {
                return Err(format!("table.insert expects 3 args in '{}'", stmt));
            }
            let mut row = BTreeMap::new();
            row.insert(strip_quotes(&args[1]), strip_quotes(&args[2]));
            ctx.memkv.insert_row(&strip_quotes(&args[0]), row);
        } else if let Some(inner) = stmt
            .strip_prefix("sql.exec(")
            .and_then(|s| s.strip_suffix(')'))
        {
            ctx.memsql.exec(&strip_quotes(inner), &[])?;
        } else if let Some(inner) = stmt.strip_prefix("http.route(").and_then(|s| s.strip_suffix(')')) {
            let args = parse_csv_args(inner);
            if args.len() != 4 {
                return Err(format!("http.route expects 4 args in '{}'", stmt));
            }
            let status = args[2].parse::<u16>().unwrap_or(200);
            ctx.http.route(&strip_quotes(&args[0]), &strip_quotes(&args[1]), status, &strip_quotes(&args[3]));
        } else if let Some(inner) = stmt.strip_prefix("clock.advance(").and_then(|s| s.strip_suffix(')')) {
            let delta = inner.trim().parse::<u64>().unwrap_or(0);
            ctx.now_ms = verified_kernel::clock_advance(ctx.now_ms, delta);
        } else if let Some(cond) = stmt.strip_prefix("assert ") {
            let (lhs, op, rhs) = split_assert_cmp(cond)?;
            let actual = resolve_expr_str(lhs, &mut ctx)?;
            let exp = ctx
                .vars
                .get(rhs)
                .cloned()
                .unwrap_or_else(|| strip_quotes(rhs));
            let ok = match op {
                "==" => actual == exp,
                "!=" => actual != exp,
                ">" => {
                    let a = actual.parse::<i128>().map_err(|_| format!("non-integer lhs '{}' in `{}`", actual, stmt))?;
                    let b = exp.parse::<i128>().map_err(|_| format!("non-integer rhs '{}' in `{}`", exp, stmt))?;
                    a > b
                }
                "<" => {
                    let a = actual.parse::<i128>().map_err(|_| format!("non-integer lhs '{}' in `{}`", actual, stmt))?;
                    let b = exp.parse::<i128>().map_err(|_| format!("non-integer rhs '{}' in `{}`", exp, stmt))?;
                    a < b
                }
                _ => false,
            };
            if !ok {
                return Ok((false, Some(format!("assertion failed (`{}` {} `{}`) in `{}`", actual, op, exp, stmt))));
            }
        } else {
            return Err(format!("unsupported provide_test statement '{}'", stmt));
        }
    }

    Ok((true, None))
}

pub fn run_fbg_file(path: &Path) -> Result<(bool, JsonValue), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let expanded = crate::fbg_v4::expand_fbg_imports(&raw, base_dir)?;
    let parsed = parse_fbg(&expanded)?;
    let checked = fang::check_source(&parsed.fang_source).map_err(|diags| {
        diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; ")
    })?;
    let report = fang::verify_program(&checked, SolverMode::Builtin);
    let mut all_ok = report.is_ok();
    let mut test_results = Vec::new();
    for t in &parsed.tests {
        let (ok, err_opt) = run_single_provide_test(t, &parsed, &checked)?;
        all_ok &= ok;
        let mut fields = vec![
            ("name", JsonValue::Str(t.name.clone())),
            ("status", JsonValue::Str(if ok { "passed" } else { "failed" }.into())),
            (
                "providers",
                JsonValue::Array(t.providers.iter().map(|p| JsonValue::Str(p.clone())).collect()),
            ),
        ];
        if let Some(e) = err_opt {
            fields.push(("error", JsonValue::Str(e)));
        }
        test_results.push(JsonValue::obj(fields));
    }

    Ok((
        all_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(all_ok)),
            ("verified", JsonValue::Bool(report.is_ok())),
            ("proved_vcs", JsonValue::Int(report.proved as i64)),
            ("services", JsonValue::Int(parsed.services.len() as i64)),
            ("layers", JsonValue::Int(parsed.layers.len() as i64)),
            ("tests", JsonValue::Array(test_results)),
        ]),
    ))
}
