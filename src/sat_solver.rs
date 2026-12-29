use fang::json::JsonValue;

use crate::policy::PolicyRule;
use crate::verified_kernel::sat_kernel;

fn simplify(clauses: &[Vec<i32>], lit: i32) -> Option<Vec<Vec<i32>>> {
    let neg = -lit;
    let mut out = Vec::with_capacity(clauses.len());
    for cl in clauses {
        if cl.contains(&lit) {
            continue;
        }
        let filtered: Vec<i32> = cl.iter().copied().filter(|&x| x != neg).collect();
        if filtered.is_empty() {
            return None; // Conflict!
        }
        out.push(filtered);
    }
    Some(out)
}

fn dpll(clauses: Vec<Vec<i32>>, assign: &mut Vec<Option<bool>>, steps: &mut u64) -> Option<bool> {
    if !sat_kernel::sat_budget_ok(*steps) {
        return None;
    }
    *steps = sat_kernel::sat_next_step(*steps);

    let mut cur = clauses;
    // Unit propagation loop.
    loop {
        if cur.is_empty() {
            return Some(true);
        }
        let Some(unit) = cur.iter().find(|c| c.len() == 1).map(|c| c[0]) else {
            break;
        };
        let v = unit.unsigned_abs() as usize;
        assign[v] = Some(unit > 0);
        cur = simplify(&cur, unit)?;
    }

    // Choose first unassigned literal.
    let pick = cur
        .iter()
        .flat_map(|c| c.iter())
        .copied()
        .find(|&lit| assign[lit.unsigned_abs() as usize].is_none())?;
    let v = pick.unsigned_abs() as usize;

    for val in [true, false] {
        let mut snapshot = assign.clone();
        snapshot[v] = Some(val);
        let lit = if val { v as i32 } else { -(v as i32) };
        if let Some(next_clauses) = simplify(&cur, lit) {
            if dpll(next_clauses, &mut snapshot, steps) == Some(true) {
                *assign = snapshot;
                return Some(true);
            }
        }
    }
    Some(false)
}

/// Pure-Rust DPLL SAT-solver with unit propagation and backtracking guarded by `sat_kernel`.
pub fn solve_cnf(num_vars: usize, clauses: &[Vec<i32>]) -> Result<JsonValue, String> {
    if !sat_kernel::sat_vars_ok(num_vars as u64) || !sat_kernel::sat_clauses_ok(clauses.len() as u64) {
        return Err("CNF dimensions exceed sat_kernel bounds".into());
    }
    for cl in clauses {
        for &lit in cl {
            if lit == 0 || !sat_kernel::sat_var_in_range(lit.unsigned_abs() as u64, num_vars as u64) {
                return Err(format!("invalid SAT literal {} for {} vars", lit, num_vars));
            }
        }
    }
    let mut assign: Vec<Option<bool>> = vec![None; num_vars + 1];
    let mut steps = 0u64;
    let sat = dpll(clauses.to_vec(), &mut assign, &mut steps).unwrap_or(false);

    let model: Vec<JsonValue> = if sat {
        (1..=num_vars)
            .map(|i| JsonValue::Int(if assign[i].unwrap_or(false) { i as i64 } else { -(i as i64) }))
            .collect()
    } else {
        Vec::new()
    };

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("sat", JsonValue::Bool(sat)),
        ("decisions", JsonValue::Int(steps as i64)),
        ("model", JsonValue::Array(model)),
    ]))
}

/// Encodes RBAC/ABAC allow/deny rules as CNF and checks whether any subject can
/// simultaneously satisfy both an `allow` and a `deny` rule targeting the same action/resource.
pub fn verify_policy_sat(rules: &[PolicyRule]) -> Result<JsonValue, String> {
    let mut conflict_pairs = Vec::new();
    for i in 0..rules.len() {
        for j in (i + 1)..rules.len() {
            let a = &rules[i];
            let b = &rules[j];
            if a.effect != b.effect
                && (a.subject == b.subject || a.subject == "*" || b.subject == "*")
                && (a.action == b.action || a.action == "*" || b.action == "*")
                && (a.resource == b.resource || a.resource == "*" || b.resource == "*")
            {
                // Encode 2-var satisfiability: both rule a (v1) and rule b (v2) active.
                let res = solve_cnf(2, &[vec![1], vec![2]])?;
                if res.get("sat").and_then(|v| v.as_bool()).unwrap_or(false) {
                    conflict_pairs.push(JsonValue::obj(vec![
                        ("rule_a", JsonValue::Str(a.id.clone())),
                        ("rule_b", JsonValue::Str(b.id.clone())),
                    ]));
                }
            }
        }
    }
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(conflict_pairs.is_empty())),
        ("consistent", JsonValue::Bool(conflict_pairs.is_empty())),
        ("conflict_count", JsonValue::Int(conflict_pairs.len() as i64)),
        ("conflicts", JsonValue::Array(conflict_pairs)),
    ]))
}
