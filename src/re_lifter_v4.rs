use crate::verified_kernel::ir_lifter;

fn clean_cast_hex(raw: &str) -> String {
    let mut e = raw.trim().trim_end_matches(';').trim().to_string();
    for cast in [
        "(int64_t)", "(uint64_t)", "(int32_t)", "(uint32_t)",
        "(long)", "(unsigned long)", "(int)",
    ] {
        e = e.replace(cast, "");
    }
    e.trim().to_string()
}

fn try_lift_for_loop(pseudo: &str, params: &[(String, String)]) -> Option<String> {
    let lines: Vec<&str> = pseudo.lines().map(str::trim).collect();
    let for_idx = lines.iter().position(|l| l.starts_with("for ") || l.starts_with("for("))?;
    let header_line = lines[for_idx];
    let lp = header_line.find('(')?;
    let rp = header_line.rfind(')')?;
    if rp <= lp {
        return None;
    }
    let parts: Vec<&str> = header_line[lp + 1..rp].split(';').map(str::trim).collect();
    if parts.len() != 3 {
        return None;
    }
    // Init: e.g. "int64_t i = 0" or "i = 0".
    let (init_lhs, init_rhs) = parts[0].split_once('=')?;
    let idx_var = init_lhs.split_whitespace().last()?.trim().to_string();
    let init_val = clean_cast_hex(init_rhs);
    // Cond: e.g. "i < n".
    let cond = clean_cast_hex(parts[1]);
    let bound = cond.split_once('<').map(|(_, r)| r.trim().to_string())?;
    // Step: supports i++, ++i, i += 1, i = i + 1.
    let step_stmt = if parts[2].contains("++") {
        format!("{} = {} + 1;", idx_var, idx_var)
    } else if let Some((l, r)) = parts[2].split_once("+=") {
        format!("{} = {} + {};", l.trim(), l.trim(), clean_cast_hex(r))
    } else {
        format!("{};", clean_cast_hex(parts[2]))
    };

    // Collect accumulator let bindings before `for`.
    let mut lets = Vec::new();
    let mut ret_var = idx_var.clone();
    for l in &lines[..for_idx] {
        if l.starts_with("int") || l.starts_with("uint") || l.starts_with("long") {
            if let Some((lhs, rhs)) = l.trim_end_matches(';').split_once('=') {
                let v = lhs.split_whitespace().last()?.trim();
                lets.push(format!("let mut {}: i64 = {};", v, clean_cast_hex(rhs)));
                ret_var = v.to_string();
            }
        }
    }

    // Collect simple body statements inside `{ ... }` after `for`.
    let mut body_stmts = Vec::new();
    let mut in_body = header_line.contains('{');
    for l in &lines[for_idx + 1..] {
        if !in_body {
            if l.contains('{') {
                in_body = true;
            }
            continue;
        }
        if *l == "}" {
            break;
        }
        let stmt = l.trim_end_matches(';').trim();
        if stmt.is_empty() {
            continue;
        }
        if let Some((lhs, rhs)) = stmt.split_once("+=") {
            body_stmts.push(format!("{} = {} + {};", lhs.trim(), lhs.trim(), clean_cast_hex(rhs)));
        } else if let Some((lhs, rhs)) = stmt.split_once("-=") {
            body_stmts.push(format!("{} = {} - {};", lhs.trim(), lhs.trim(), clean_cast_hex(rhs)));
        } else if let Some((lhs, rhs)) = stmt.split_once('=') {
            body_stmts.push(format!("{} = {};", lhs.trim(), clean_cast_hex(rhs)));
        } else {
            return None;
        }
    }
    if let Some(rl) = lines.iter().rev().find(|l| l.starts_with("return ")) {
        ret_var = clean_cast_hex(rl.trim_start_matches("return "));
    }
    // Sanity check param / paren balance.
    let mut out = String::new();
    for l in lets {
        out.push_str(&l);
        out.push('\n');
    }
    out.push_str(&format!("    let mut {}: i64 = {};\n", idx_var, init_val));
    out.push_str(&format!(
        "    while {} < {} decreases {{ {} - {} }} {{\n",
        idx_var, bound, bound, idx_var
    ));
    for bs in body_stmts {
        out.push_str(&format!("        {}\n", bs));
    }
    out.push_str(&format!("        {}\n", step_stmt));
    out.push_str("    }\n");
    out.push_str(&format!("    {}", ret_var));
    if !ir_lifter::paren_balance_ok(out.as_bytes()) || params.is_empty() {
        return None;
    }
    Some(out)
}

fn try_lift_switch(pseudo: &str) -> Option<String> {
    let sw_pos = pseudo.find("switch")?;
    let after_sw = &pseudo[sw_pos + 6..];
    let lp = after_sw.find('(')?;
    let rp = after_sw.find(')')?;
    let disc = clean_cast_hex(&after_sw[lp + 1..rp]);
    let brace_start = after_sw[rp..].find('{')? + rp + 1;
    let body = &after_sw[brace_start..];
    let brace_end = body.find('}')?;
    let inner = &body[..brace_end];

    let mut cases: Vec<(String, String)> = Vec::new();
    let mut default_val: Option<String> = None;
    let mut cur_case: Option<String> = None;
    let mut is_default = false;

    for raw in inner.lines() {
        let l = raw.trim();
        if let Some(rest) = l.strip_prefix("case ") {
            let (val, tail) = rest.split_once(':')?;
            cur_case = Some(clean_cast_hex(val));
            is_default = false;
            if let Some(ret) = tail.trim().strip_prefix("return ") {
                cases.push((cur_case.take()?, clean_cast_hex(ret)));
            }
        } else if let Some(rest) = l.strip_prefix("default:") {
            is_default = true;
            cur_case = None;
            if let Some(ret) = rest.trim().strip_prefix("return ") {
                default_val = Some(clean_cast_hex(ret));
                is_default = false;
            }
        } else if let Some(ret) = l.strip_prefix("return ") {
            let r = clean_cast_hex(ret);
            if is_default {
                default_val = Some(r);
                is_default = false;
            } else if let Some(k) = cur_case.take() {
                cases.push((k, r));
            }
        }
    }
    if cases.is_empty() {
        return None;
    }
    let def = default_val.unwrap_or_else(|| "0".into());
    let mut expr = String::new();
    for (i, (k, v)) in cases.iter().enumerate() {
        if i == 0 {
            expr.push_str(&format!("if {} == {} {{ {} }}", disc, k, v));
        } else {
            expr.push_str(&format!(" else if {} == {} {{ {} }}", disc, k, v));
        }
    }
    expr.push_str(&format!(" else {{ {} }}", def));
    ir_lifter::paren_balance_ok(expr.as_bytes()).then_some(expr)
}

fn try_lift_bitfield(pseudo: &str) -> Option<String> {
    for raw in pseudo.lines() {
        let l = raw.trim();
        if let Some(ret) = l.strip_prefix("return ") {
            let cleaned = clean_cast_hex(ret);
            if (cleaned.contains(">>") || cleaned.contains("<<")) && cleaned.contains('&') {
                // Convert simple `0x...` tokens to decimal so older Fang lexers accept them cleanly.
                let mut out = String::new();
                let mut tok = String::new();
                for ch in cleaned.chars().chain(std::iter::once(' ')) {
                    if ch.is_ascii_alphanumeric() || ch == '_' {
                        tok.push(ch);
                    } else {
                        if !tok.is_empty() {
                            if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
                                if let Ok(v) = u64::from_str_radix(hex, 16) {
                                    out.push_str(&v.to_string());
                                } else {
                                    return None;
                                }
                            } else {
                                out.push_str(&tok);
                            }
                            tok.clear();
                        }
                        out.push(ch);
                    }
                }
                let final_expr = out.trim().to_string();
                if ir_lifter::paren_balance_ok(final_expr.as_bytes()) {
                    return Some(final_expr);
                }
            }
        }
    }
    None
}

/// Lifter v4: handles pure C `for`-loops (desugared to `while` + `decreases`),
/// `switch/case/default`, and bitfield shift+mask expressions.
pub fn lift_v4_structured(pseudo: &str, params: &[(String, String)]) -> Option<String> {
    try_lift_switch(pseudo)
        .or_else(|| try_lift_for_loop(pseudo, params))
        .or_else(|| try_lift_bitfield(pseudo))
}
