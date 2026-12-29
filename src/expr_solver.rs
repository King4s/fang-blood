use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fang::json::JsonValue;

use crate::verified_kernel::solver_kernel;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    env: &'a BTreeMap<String, i64>,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn parse_expr(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_term()?;
        loop {
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b'+') => { self.pos += 1; lhs = lhs.checked_add(self.parse_term()?).ok_or("overflow")?; }
                Some(b'-') => { self.pos += 1; lhs = lhs.checked_sub(self.parse_term()?).ok_or("underflow")?; }
                _ => return Ok(lhs),
            }
        }
    }
    fn parse_term(&mut self) -> Result<i64, String> {
        let mut lhs = self.parse_factor()?;
        loop {
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b'*') => { self.pos += 1; lhs = lhs.checked_mul(self.parse_factor()?).ok_or("mul overflow")?; }
                Some(b'/') => {
                    self.pos += 1;
                    let rhs = self.parse_factor()?;
                    if rhs == 0 { return Err("division by zero".into()); }
                    lhs /= rhs;
                }
                _ => return Ok(lhs),
            }
        }
    }
    fn parse_factor(&mut self) -> Result<i64, String> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b'(') => {
                self.pos += 1;
                let v = self.parse_expr()?;
                self.skip_ws();
                if self.bytes.get(self.pos).copied() != Some(b')') {
                    return Err("unclosed '('".into());
                }
                self.pos += 1;
                Ok(v)
            }
            Some(b'-') => { self.pos += 1; Ok(-self.parse_factor()?) }
            Some(b'0'..=b'9') => {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|e| e.to_string())?
                    .parse::<i64>()
                    .map_err(|e| e.to_string())
            }
            Some(c) if c.is_ascii_alphabetic() || c == b'_' => {
                let start = self.pos;
                while self.pos < self.bytes.len() && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_') {
                    self.pos += 1;
                }
                let name = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
                self.env.get(name).copied().ok_or_else(|| format!("unknown cell '{}'", name))
            }
            _ => Err("unexpected token in formula".into()),
        }
    }
}

fn extract_refs(expr: &str) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    let mut cur = String::new();
    for ch in expr.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            if cur.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false) {
                refs.insert(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    refs
}

/// Evaluates a formula DAG (spreadsheet-style) with cycle detection via Kahn sort (`solver_kernel`).
pub fn eval_formula_dag(formulas: &BTreeMap<String, String>) -> Result<JsonValue, String> {
    if !solver_kernel::cell_count_ok(formulas.len() as u64) {
        return Err("formula DAG exceeds MAX_CELLS (512)".into());
    }
    let mut indeg: BTreeMap<String, usize> = BTreeMap::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, expr) in formulas {
        indeg.entry(k.clone()).or_insert(0);
        for r in extract_refs(expr) {
            if formulas.contains_key(&r) {
                adj.entry(r).or_default().push(k.clone());
                *indeg.entry(k.clone()).or_insert(0) += 1;
            }
        }
    }
    let mut q: VecDeque<String> = indeg.iter().filter(|(_, &d)| d == 0).map(|(k, _)| k.clone()).collect();
    let mut order = Vec::new();
    while let Some(u) = q.pop_front() {
        order.push(u.clone());
        if let Some(nbrs) = adj.get(&u) {
            for v in nbrs {
                if let Some(d) = indeg.get_mut(v) {
                    *d -= 1;
                    if *d == 0 {
                        q.push_back(v.clone());
                    }
                }
            }
        }
    }
    if order.len() != formulas.len() {
        return Err("cycle detected in formula DAG".into());
    }
    let mut env: BTreeMap<String, i64> = BTreeMap::new();
    for cell in &order {
        let expr = &formulas[cell];
        let mut p = Parser { bytes: expr.as_bytes(), pos: 0, env: &env };
        env.insert(cell.clone(), p.parse_expr()?);
    }
    let out = env.into_iter().map(|(k, v)| (k, JsonValue::Int(v))).collect();
    Ok(JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("values", JsonValue::Object(out))]))
}

/// Bounded integer constraint solver (`lo <= hi` domains + linear sum constraint `a*x + b*y <= max`).
pub fn solve_int_constraints(
    domains: &[(String, i64, i64)],
    max_sum: Option<i64>,
    min_sum: Option<i64>,
) -> JsonValue {
    let mut narrowed: Vec<(String, i64, i64)> = domains
        .iter()
        .map(|(n, lo, hi)| {
            let mut nlo = *lo;
            let mut nhi = *hi;
            if let Some(ms) = max_sum {
                if domains.len() == 1 {
                    nhi = solver_kernel::narrow_upper(nhi, ms);
                }
            }
            if let Some(mn) = min_sum {
                if domains.len() == 1 {
                    nlo = solver_kernel::narrow_lower(nlo, mn);
                }
            }
            (n.clone(), nlo, nhi)
        })
        .collect();
    if narrowed.iter().any(|(_, lo, hi)| !solver_kernel::domain_nonempty(*lo, *hi)) {
        return JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("sat", JsonValue::Bool(false))]);
    }

    fn backtrack(
        idx: usize,
        vars: &[(String, i64, i64)],
        cur: &mut Vec<i64>,
        max_sum: Option<i64>,
        min_sum: Option<i64>,
        steps: &mut usize,
    ) -> bool {
        if *steps >= solver_kernel::MAX_SOLVER_STEPS as usize {
            return false;
        }
        if idx == vars.len() {
            let s: i64 = cur.iter().sum();
            let ok_max = max_sum.map(|m| s <= m).unwrap_or(true);
            let ok_min = min_sum.map(|m| s >= m).unwrap_or(true);
            return ok_max && ok_min;
        }
        let (_, lo, hi) = &vars[idx];
        let mut v = *lo;
        while v <= *hi {
            *steps += 1;
            cur.push(v);
            if backtrack(idx + 1, vars, cur, max_sum, min_sum, steps) {
                return true;
            }
            cur.pop();
            if *steps >= solver_kernel::MAX_SOLVER_STEPS as usize {
                break;
            }
            v += 1;
        }
        false
    }

    narrowed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut cur = Vec::new();
    let mut steps = 0usize;
    let sat = backtrack(0, &narrowed, &mut cur, max_sum, min_sum, &mut steps);
    let sol = if sat {
        JsonValue::Object(narrowed.iter().zip(cur.iter()).map(|((k, _, _), &v)| (k.clone(), JsonValue::Int(v))).collect())
    } else {
        JsonValue::Null
    };
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("sat", JsonValue::Bool(sat)),
        ("steps", JsonValue::Int(steps as i64)),
        ("solution", sol),
    ])
}
