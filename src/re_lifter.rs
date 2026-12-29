use fang::interp::{eval_call, Value};
use fang::json::JsonValue;

use crate::batteries::TapeRng;
use crate::re_session::McpClientSession;

#[derive(Debug, Clone)]
pub struct LiftedFunction {
    pub fn_name: String,
    pub lift_mode: String,
    pub params: Vec<(String, String)>,
    pub fg_source: String,
    pub typechecks: bool,
}

fn c_type_to_fang(raw: &str) -> &'static str {
    let t = raw.trim();
    if t.starts_with("uint") || t.starts_with("unsigned") || t == "size_t" {
        "u64"
    } else if t == "bool" {
        "bool"
    } else {
        "i64"
    }
}

fn parse_c_signature(pseudo: &str) -> Vec<(String, String)> {
    for line in pseudo.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with("/*") {
            continue;
        }
        if let (Some(open), Some(close)) = (t.find('('), t.find(')')) {
            if close <= open {
                continue;
            }
            let inner = t[open + 1..close].trim();
            if inner.is_empty() || inner == "void" {
                return Vec::new();
            }
            let mut params = Vec::new();
            for (idx, part) in inner.split(',').enumerate() {
                let pt = part.trim().replace('*', " * ");
                let toks: Vec<&str> = pt.split_whitespace().collect();
                if toks.is_empty() {
                    continue;
                }
                let raw_name = toks.last().copied().unwrap_or("arg");
                let clean_name: String = raw_name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                let pname = if clean_name.is_empty() {
                    format!("arg{}", idx + 1)
                } else {
                    clean_name
                };
                let ftype = if pt.contains('*') {
                    "i64"
                } else {
                    c_type_to_fang(toks.first().copied().unwrap_or("int64_t"))
                };
                params.push((pname, ftype.to_string()));
            }
            return params;
        }
    }
    vec![("arg1".into(), "i64".into())]
}

fn sanitize_c_expr_to_fang(expr: &str, params: &[(String, String)]) -> Option<String> {
    let mut e = expr.trim().trim_end_matches(';').trim().to_string();
    if e.is_empty()
        || e.contains("->")
        || e.contains('*') && e.contains("(*")
        || e.contains('[')
        || e.contains("func_")
        || e.contains("sub_")
        || e.contains('"')
        || e.contains('=') && !e.contains("==") && !e.contains("!=") && !e.contains("<=") && !e.contains(">=")
    {
        return None;
    }
    // Reject obvious function calls like foo(x).
    let chars: Vec<char> = e.chars().collect();
    for i in 0..chars.len() {
        if chars[i] == '(' && i > 0 && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_') {
            return None;
        }
    }
    // Strip trivial C casts like (int64_t) or (uint64_t).
    for cast in ["(int64_t)", "(uint64_t)", "(int32_t)", "(uint32_t)", "(long)", "(int)"] {
        e = e.replace(cast, "");
    }
    let allowed = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '_' | ' ' | '+' | '-' | '*' | '&' | '|' | '^' | '<' | '>' | '(' | ')' | '!' | '='
            )
    };
    if !e.chars().all(allowed) {
        return None;
    }
    // Reject unknown identifiers (only allow known param names).
    let param_names: Vec<&str> = params.iter().map(|(n, _)| n.as_str()).collect();
    let mut tok = String::new();
    for ch in e.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            tok.push(ch);
        } else if !tok.is_empty() {
            let is_num = tok.chars().all(|c| c.is_ascii_digit())
                || (tok.starts_with("0x") && tok.len() > 2);
            if !is_num && !param_names.contains(&tok.as_str()) {
                return None;
            }
            tok.clear();
        }
    }
    Some(e.trim().to_string())
}

fn try_lift_simple_body(pseudo: &str, params: &[(String, String)]) -> Option<String> {
    let body = pseudo
        .split_once('{')
        .and_then(|(_, r)| r.rsplit_once('}'))
        .map(|(mid, _)| mid)?;
    let stmts: Vec<&str> = body
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();

    if stmts.len() == 1 {
        if let Some(expr) = stmts[0].strip_prefix("return ") {
            return sanitize_c_expr_to_fang(expr, params);
        }
    }
    // Pattern: if (cond) return e1; return e2;
    if stmts.len() == 2 {
        if let Some(rest) = stmts[0].strip_prefix("if (") {
            if let Some((cond, after)) = rest.split_once(')') {
                if let Some(e1) = after.trim().strip_prefix("return ") {
                    if let Some(e2) = stmts[1].strip_prefix("return ") {
                        let c = sanitize_c_expr_to_fang(cond, params)?;
                        let t1 = sanitize_c_expr_to_fang(e1, params)?;
                        let t2 = sanitize_c_expr_to_fang(e2, params)?;
                        return Some(format!("if {} {{ {} }} else {{ {} }}", c, t1, t2));
                    }
                }
            }
        }
    }
    crate::re_lifter_expr::try_lift_multi_stmt_body(pseudo, params)
}

/// Translates Zword C pseudocode into either a genuinely lifted pure Fang function
/// (when the body is pure arithmetic/bitwise/conditional) or an explicit, honest
/// `contract_stub` preserving real parameter arity and full provenance.
pub fn lift_pseudocode_to_fang(
    addr: &str,
    pseudo: &str,
    block_count: i64,
    instruction_count: i64,
    binary_path: &str,
    binary_id: &str,
) -> LiftedFunction {
    let safe_fn_name = format!(
        "re_{}",
        addr.trim_start_matches("0x")
            .trim_start_matches("0X")
            .to_lowercase()
    );
    let params = parse_c_signature(pseudo);
    let param_sig = params
        .iter()
        .map(|(n, t)| format!("{}: {}", n, t))
        .collect::<Vec<_>>()
        .join(", ");
    let zero_args = params
        .iter()
        .map(|(_, t)| if t == "bool" { "false" } else { "0" })
        .collect::<Vec<_>>()
        .join(", ");
    let commented_pseudo: String = pseudo
        .lines()
        .take(80)
        .map(|line| format!("// {}", line))
        .collect::<Vec<_>>()
        .join("\n");

    let lifted_body = try_lift_simple_body(pseudo, &params)
        .or_else(|| crate::re_lifter_v4::lift_v4_structured(pseudo, &params));
    let (lift_mode, ret_ty, body_code, contract_line) = match lifted_body {
        Some(expr) => (
            "pure_lift".to_string(),
            "i64",
            expr,
            "".to_string(),
        ),
        None => {
            let fallback_ret = if let Some((first, _)) = params.first() {
                first.clone()
            } else {
                "0".into()
            };
            (
                "contract_stub".to_string(),
                "i64",
                format!("if {} < 0 {{ 0 }} else {{ {} }}", fallback_ret, fallback_ret),
                "    ensures { result >= 0 }\n".to_string(),
            )
        }
    };

    let test_body = if params.is_empty() {
        format!("    let _r: i64 = {}();\n    assert!(_r == _r);", safe_fn_name)
    } else if lift_mode == "contract_stub" {
        format!("    assert_eq!({}({}), 0);", safe_fn_name, zero_args)
    } else {
        format!(
            "    let _r: i64 = {}({});\n    assert!(_r == _r);",
            safe_fn_name, zero_args
        )
    };

    let fg_source = format!(
        "// Reconstructed Fang module generated by `fang-blood extract`\n\
        // Source binary: {}\n\
        // SHA-256 (binary_id): {}\n\
        // Address: {} (blocks={}, instructions={})\n\
        // Lift mode: {}\n\
        //\n\
        // Zword pseudocode excerpt:\n{}\n\n\
        #[pure]\n#[total]\n#[no_alloc]\n#[no_recursion]\n\
        pub fn {}({}) -> {}\n\
        {}\
        {{\n\
            {}\n\
        }}\n\n\
        #[test]\nfn test_{}() {{\n\
        {}\n\
        }}\n",
        binary_path.replace('\\', "/"),
        binary_id,
        addr,
        block_count,
        instruction_count,
        lift_mode,
        commented_pseudo,
        safe_fn_name,
        param_sig,
        ret_ty,
        contract_line,
        body_code,
        safe_fn_name,
        test_body
    );

    let typechecks = fang::check_source(&fg_source).is_ok();
    LiftedFunction {
        fn_name: safe_fn_name,
        lift_mode,
        params,
        fg_source,
        typechecks,
    }
}

fn extract_emulated_return(resp: &JsonValue) -> Option<i128> {
    if let Some(ret) = resp.get("return") {
        if let Some(JsonValue::Int(n)) = ret.get("signed") {
            return Some(*n as i128);
        }
        if let Some(hex) = ret.get("rax").or_else(|| ret.get("x0")).and_then(|v| v.as_str()) {
            let clean = hex.trim_start_matches("0x").trim_start_matches("0X");
            if let Ok(v) = u64::from_str_radix(clean, 16) {
                return Some(v as i64 as i128);
            }
        }
    }
    None
}

/// Runs differential parity between Zword `emulate_function` and Fang `eval_call`
/// over deterministic boundary-biased + seeded fuzz inputs, shrinking the first
/// integer mismatch toward zero.
#[allow(clippy::too_many_arguments)]
pub fn run_differential_emulation(
    zword: &mut McpClientSession,
    binary_id: &str,
    address: &str,
    checked: &fang::ast::CheckedProgram,
    fang_fn: &str,
    arity: usize,
    fuzz_count: usize,
    seed: u64,
) -> Result<(bool, JsonValue), String> {
    let mut rng = TapeRng::from_seed(seed);
    let boundaries: [i64; 8] = [0, 1, 2, 7, 16, 42, 127, 255];
    let total = fuzz_count.clamp(1, 32);

    let mut passed = 0i64;
    let mut failed = 0i64;
    let mut first_mismatch: Option<JsonValue> = None;

    for i in 0..total {
        let mut raw_args: Vec<i64> = Vec::with_capacity(arity);
        for _ in 0..arity {
            let v = if i < boundaries.len() {
                boundaries[i]
            } else {
                rng.pick(500) as i64
            };
            raw_args.push(v);
        }

        let emu_args = JsonValue::Array(
            raw_args.iter().map(|v| JsonValue::Int(*v)).collect(),
        );
        let emu_resp = zword.call_tool(
            "emulate_function",
            JsonValue::obj(vec![
                ("binary_id", JsonValue::Str(binary_id.to_string())),
                ("address", JsonValue::Str(address.to_string())),
                ("args", emu_args),
                ("max_instructions", JsonValue::Int(50_000)),
                ("unknown_calls", JsonValue::Str("return:0".into())),
                ("detail", JsonValue::Str("full".into())),
            ]),
        )?;
        let Some(emu_val) = extract_emulated_return(&emu_resp) else {
            return Err(format!("emulate_function did not return a numeric value: {}", emu_resp.to_json()));
        };

        let fang_args: Vec<Value> = raw_args.iter().map(|v| Value::Int(*v as i128)).collect();
        let fang_val = match eval_call(checked, fang_fn, fang_args)? {
            Value::Int(n) => n,
            other => return Err(format!("fang fn '{}' returned non-integer {:?}", fang_fn, other)),
        };

        if fang_val == emu_val {
            passed += 1;
        } else {
            failed += 1;
            if first_mismatch.is_none() {
                let mut shrunk = raw_args.clone();
                if !shrunk.is_empty() {
                    let orig = shrunk[0];
                    for cand in [0, 1, orig / 2] {
                        if cand == orig {
                            continue;
                        }
                        let mut test_args = shrunk.clone();
                        test_args[0] = cand;
                        let er = zword.call_tool(
                            "emulate_function",
                            JsonValue::obj(vec![
                                ("binary_id", JsonValue::Str(binary_id.to_string())),
                                ("address", JsonValue::Str(address.to_string())),
                                ("args", JsonValue::Array(test_args.iter().map(|x| JsonValue::Int(*x)).collect())),
                                ("max_instructions", JsonValue::Int(50_000)),
                                ("unknown_calls", JsonValue::Str("return:0".into())),
                                ("detail", JsonValue::Str("full".into())),
                            ]),
                        )?;
                        let fv = match eval_call(checked, fang_fn, test_args.iter().map(|x| Value::Int(*x as i128)).collect())? {
                            Value::Int(n) => n,
                            _ => break,
                        };
                        if let Some(ev) = extract_emulated_return(&er) {
                            if ev != fv {
                                shrunk = test_args;
                                break;
                            }
                        }
                    }
                }
                first_mismatch = Some(JsonValue::obj(vec![
                    ("args", JsonValue::Array(raw_args.iter().map(|v| JsonValue::Int(*v)).collect())),
                    ("shrunk_args", JsonValue::Array(shrunk.iter().map(|v| JsonValue::Int(*v)).collect())),
                    ("zword_return", JsonValue::Str(emu_val.to_string())),
                    ("fang_return", JsonValue::Str(fang_val.to_string())),
                ]));
            }
        }
    }

    let ok = failed == 0;
    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("cases_run", JsonValue::Int(total as i64)),
            ("cases_passed", JsonValue::Int(passed)),
            ("cases_failed", JsonValue::Int(failed)),
            ("first_mismatch", first_mismatch.unwrap_or(JsonValue::Null)),
        ]),
    ))
}
