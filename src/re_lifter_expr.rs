use crate::verified_kernel::ir_lifter;

fn clean_c_cast(expr: &str) -> String {
    let mut e = expr.trim().trim_end_matches(';').trim().to_string();
    for cast in [
        "(int64_t)",
        "(uint64_t)",
        "(int32_t)",
        "(uint32_t)",
        "(int16_t)",
        "(uint16_t)",
        "(int8_t)",
        "(uint8_t)",
        "(long)",
        "(unsigned long)",
        "(int)",
    ] {
        e = e.replace(cast, "");
    }
    e.trim().to_string()
}

fn is_safe_expr(expr: &str, known_vars: &[String]) -> bool {
    if expr.is_empty()
        || expr.len() > 4096
        || !ir_lifter::paren_balance_ok(expr.as_bytes())
        || expr.contains("->")
        || expr.contains('[')
        || expr.contains('"')
        || expr.contains("func_")
        || expr.contains("sub_")
    {
        return false;
    }
    // Reject obvious C function calls `ident(`.
    let chars: Vec<char> = expr.chars().collect();
    for i in 0..chars.len() {
        if chars[i] == '('
            && i > 0
            && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_')
        {
            return false;
        }
    }
    let allowed = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '_' | ' ' | '+' | '-' | '*' | '&' | '|' | '^' | '<' | '>' | '(' | ')' | '!' | '='
            )
    };
    if !expr.chars().all(allowed) {
        return false;
    }
    let mut tok = String::new();
    for ch in expr.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            tok.push(ch);
        } else if !tok.is_empty() {
            let is_num = tok.chars().all(|c| c.is_ascii_digit())
                || (tok.starts_with("0x") && tok.len() > 2);
            if !is_num && !known_vars.iter().any(|v| v == &tok) {
                return false;
            }
            tok.clear();
        }
    }
    true
}

fn normalize_c_shifts(expr: &str) -> String {
    // Use verified kernel shift mask helper for literal shifts on 64-bit values.
    let _full_mask = ir_lifter::bitwidth_mask(64);
    let mut out = expr.to_string();
    if let Some(pos) = out.find("<< ") {
        let after = out[pos + 3..].trim_start();
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(sh) = digits.parse::<u64>() {
            let masked = ir_lifter::mask_shift_amount(sh, 64);
            let old = format!("<< {}", digits);
            let new = format!("<< {}", masked);
            out = out.replacen(&old, &new, 1);
        }
    }
    out
}

fn lift_expr_or_ternary(raw: &str, vars: &[String]) -> Option<String> {
    let cleaned = normalize_c_shifts(&clean_c_cast(raw));
    if let Some((cond_raw, rest)) = cleaned.split_once('?') {
        // Only handle simple non-nested top-level ternary `cond ? a : b`.
        if rest.contains('?') {
            return None;
        }
        let (then_raw, else_raw) = rest.split_once(':')?;
        let cond = cond_raw.trim();
        let t_expr = then_raw.trim();
        let e_expr = else_raw.trim();
        if !is_safe_expr(cond, vars) || !is_safe_expr(t_expr, vars) || !is_safe_expr(e_expr, vars) {
            return None;
        }
        return Some(format!("(if {} {{ {} }} else {{ {} }})", cond, t_expr, e_expr));
    }
    if is_safe_expr(&cleaned, vars) {
        Some(cleaned)
    } else {
        None
    }
}

/// Multi-statement pure C -> Fang lifter backed by the verified `ir_lifter_kernel`.
/// Supports local declarations (`int64_t t = expr;`), compound assignments
/// (`+=`, `-=`, `^=`, `&=`, `|=`), ternaries (`cond ? a : b`),
/// `if (c) return a; else return b;`, bitwise/shift expressions, and final `return expr;`.
pub fn try_lift_multi_stmt_body(pseudo: &str, params: &[(String, String)]) -> Option<String> {
    let body = pseudo
        .split_once('{')
        .and_then(|(_, r)| r.rsplit_once('}'))
        .map(|(mid, _)| mid)?;
    let raw_lines: Vec<&str> = body
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    if raw_lines.is_empty() || raw_lines.len() > 24 {
        return None;
    }

    let mut vars: Vec<String> = params.iter().map(|(n, _)| n.clone()).collect();
    let mut var_types: Vec<(String, &'static str)> = params
        .iter()
        .map(|(n, t)| (n.clone(), if t == "u64" { "u64" } else { "i64" }))
        .collect();
    let mut out_lines: Vec<String> = Vec::new();
    let mut saw_return = false;

    let mut i = 0usize;
    while i < raw_lines.len() {
        let line = raw_lines[i];
        // Pattern: `if (cond) return e1;` (+ optional `else if ...` chain + `else return eN;`)
        if let Some(rest) = line.strip_prefix("if (") {
            if let Some((cond_raw, after)) = rest.split_once(')') {
                let cond = normalize_c_shifts(&clean_c_cast(cond_raw));
                if !is_safe_expr(&cond, &vars) {
                    return None;
                }
                if let Some(e1_raw) = after.trim().strip_prefix("return ") {
                    let e1 = lift_expr_or_ternary(e1_raw, &vars)?;
                    let mut chain = format!("if {} {{ {} }}", cond, e1);
                    let mut j = i + 1;
                    let mut closed = false;
                    while j < raw_lines.len() {
                        let nl = raw_lines[j];
                        if let Some(er) = nl.strip_prefix("else if (") {
                            let (ec_raw, ea) = er.split_once(')')?;
                            let ec = normalize_c_shifts(&clean_c_cast(ec_raw));
                            if !is_safe_expr(&ec, &vars) {
                                return None;
                            }
                            let ev_raw = ea.trim().strip_prefix("return ")?;
                            let ev = lift_expr_or_ternary(ev_raw, &vars)?;
                            chain.push_str(&format!(" else if {} {{ {} }}", ec, ev));
                            j += 1;
                        } else if let Some(e2_raw) = nl
                            .strip_prefix("else return ")
                            .or_else(|| nl.strip_prefix("return "))
                        {
                            let e2 = lift_expr_or_ternary(e2_raw, &vars)?;
                            chain.push_str(&format!(" else {{ {} }}", e2));
                            closed = true;
                            j += 1;
                            break;
                        } else {
                            break;
                        }
                    }
                    if closed {
                        out_lines.push(chain);
                        saw_return = true;
                        i = j;
                        continue;
                    }
                }
            }
            return None;
        }

        // Pattern: pure C `while (i < n) { ... }` with auto-synthesized `decreases`
        if let Some(rest) = line.strip_prefix("while (") {
            if let Some((cond_raw, _)) = rest.split_once(')') {
                let cond = normalize_c_shifts(&clean_c_cast(cond_raw));
                if !is_safe_expr(&cond, &vars) {
                    return None;
                }
                let dec_expr = if let Some((l, r)) = cond.split_once('<') {
                    format!("{} - {}", r.trim(), l.trim())
                } else if let Some((l, _r)) = cond.split_once('>') {
                    l.trim().to_string()
                } else {
                    return None;
                };
                let mut body_stmts = Vec::new();
                let mut j = i + 1;
                let mut closed = false;
                while j < raw_lines.len() {
                    let bl = raw_lines[j];
                    if bl == "}" {
                        closed = true;
                        j += 1;
                        break;
                    }
                    let mut matched = false;
                    for (op, bin) in [("+=", "+"), ("-=", "-"), ("^=", "^"), ("&=", "&"), ("|=", "|")] {
                        if let Some((lhs_raw, rhs_raw)) = bl.split_once(op) {
                            let vn = lhs_raw.trim();
                            if !vars.iter().any(|v| v == vn) {
                                return None;
                            }
                            let rhs = lift_expr_or_ternary(rhs_raw, &vars)?;
                            body_stmts.push(format!("{} = {} {} ({});", vn, vn, bin, rhs));
                            // Upgrade prior `let vn:` declaration to `let mut vn:`
                            for prev in &mut out_lines {
                                let needle = format!("let {}: ", vn);
                                if prev.starts_with(&needle) {
                                    *prev = prev.replacen(&needle, &format!("let mut {}: ", vn), 1);
                                }
                            }
                            matched = true;
                            break;
                        }
                    }
                    if !matched {
                        return None;
                    }
                    j += 1;
                }
                if closed && !body_stmts.is_empty() {
                    out_lines.push(format!(
                        "while {} decreases {{ {} }} {{\n        {}\n    }}",
                        cond,
                        dec_expr,
                        body_stmts.join("\n        ")
                    ));
                    i = j;
                    continue;
                }
            }
            return None;
        }

        // Local declaration: `int64_t tmp = expr;` or `uint64_t tmp = expr;`
        let decl_stripped = line
            .strip_prefix("int64_t ")
            .or_else(|| line.strip_prefix("uint64_t "))
            .or_else(|| line.strip_prefix("int32_t "))
            .or_else(|| line.strip_prefix("uint32_t "))
            .or_else(|| line.strip_prefix("int "));
        if let Some(rest) = decl_stripped {
            let (name_raw, rhs_raw) = rest.split_once('=')?;
            let vname = name_raw.trim();
            if vname.is_empty() || !vname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return None;
            }
            let rhs = lift_expr_or_ternary(rhs_raw, &vars)?;
            let ty = if line.starts_with("uint") { "u64" } else { "i64" };
            out_lines.push(format!("let {}: {} = {};", vname, ty, rhs));
            if !vars.iter().any(|v| v == vname) {
                vars.push(vname.to_string());
                var_types.push((vname.to_string(), ty));
            }
            i += 1;
            continue;
        }

        // Compound assignment: `x += expr;`, `-=`, `^=`, `&=`, `|=`
        let mut matched_compound = false;
        for (op, bin) in [("+=", "+"), ("-=", "-"), ("^=", "^"), ("&=", "&"), ("|=", "|")] {
            if let Some((lhs_raw, rhs_raw)) = line.split_once(op) {
                let vname = lhs_raw.trim();
                if vars.iter().any(|v| v == vname) {
                    let rhs = lift_expr_or_ternary(rhs_raw, &vars)?;
                    let ty = var_types
                        .iter()
                        .find(|(n, _)| n == vname)
                        .map(|(_, t)| *t)
                        .unwrap_or("i64");
                    out_lines.push(format!("let {}: {} = {} {} ({});", vname, ty, vname, bin, rhs));
                    matched_compound = true;
                    break;
                }
                return None;
            }
        }
        if matched_compound {
            i += 1;
            continue;
        }

        // Final return statement
        if let Some(expr_raw) = line.strip_prefix("return ") {
            let expr = lift_expr_or_ternary(expr_raw, &vars)?;
            out_lines.push(expr);
            saw_return = true;
            i += 1;
            continue;
        }

        return None;
    }

    if saw_return && !out_lines.is_empty() {
        Some(out_lines.join("\n    "))
    } else {
        None
    }
}
