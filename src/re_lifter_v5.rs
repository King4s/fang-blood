use fang::json::JsonValue;
use fang::prover::SolverMode;

use crate::re_lifter::lift_pseudocode_to_fang;
use crate::verified_kernel::ir_lifter;

/// Lifter v5: flattens simple C struct member reads (`ctx->x`, `s.field`) and
/// constant-index array accesses (`arr[0]`) into clean, verifiable Fang identifiers.
pub fn lift_v5_struct_array(pseudo: &str, _params: &[(String, String)]) -> Option<String> {
    let mut ret_expr = None;
    for seg in pseudo.split(['\n', ';', '{', '}']) {
        let t = seg.trim();
        if let Some(expr) = t.strip_prefix("return ") {
            ret_expr = Some(expr.trim().to_string());
        }
    }
    let mut e = ret_expr?;
    if !e.contains("->") && !e.contains('[') {
        return None;
    }
    e = e.replace("->", "_");
    e = e.replace('.', "_");
    // Replace simple `arr[0]` -> `arr_0`.
    let mut out = String::with_capacity(e.len());
    let chars: Vec<char> = e.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '[' {
            let mut j = i + 1;
            let mut idx = String::new();
            while j < chars.len() && chars[j] != ']' {
                if !chars[j].is_ascii_digit() {
                    return None;
                }
                idx.push(chars[j]);
                j += 1;
            }
            if j >= chars.len() || idx.is_empty() {
                return None;
            }
            out.push('_');
            out.push_str(&idx);
            i = j + 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    ir_lifter::paren_balance_ok(out.as_bytes()).then_some(out)
}

/// Lifts a list of `(address, c_pseudocode)` callees + caller into one multi-function
/// Fang `.fg` module, typechecks it, and verifies all generated VCs.
pub fn lift_call_graph_module(funcs: &[(&str, &str)]) -> JsonValue {
    let mut module_src = String::from("// Multi-function call-graph module lifted by fang-blood v1.0.0\n\n");
    let mut lifted_count = 0i64;
    for (addr, pseudo) in funcs {
        let l = lift_pseudocode_to_fang(addr, pseudo, 1, 4, "binary", "callgraph");
        // Keep only the function declaration (skip duplicated tests).
        if let Some(pos) = l.fg_source.find("#[pure]") {
            let body = &l.fg_source[pos..];
            let trimmed = body.split("#[test]").next().unwrap_or(body).trim();
            module_src.push_str(trimmed);
            module_src.push_str("\n\n");
            lifted_count += 1;
        }
    }
    let (typechecks, proved_vcs) = match fang::check_source(&module_src) {
        Ok(checked) => {
            let rep = fang::verify_program(&checked, SolverMode::Builtin);
            (true, rep.proved as i64)
        }
        Err(_) => (false, 0),
    };
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(typechecks)),
        ("functions_lifted", JsonValue::Int(lifted_count)),
        ("typechecks", JsonValue::Bool(typechecks)),
        ("proved_vcs", JsonValue::Int(proved_vcs)),
        ("fg_source", JsonValue::Str(module_src)),
    ])
}
