use std::collections::{BTreeMap, BTreeSet};

use crate::sql_engine::{SqlResult, SqlTable, SqlValue};
use crate::verified_kernel::sql_kernel;

fn split_csv(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_sq = false;
    for ch in s.chars() {
        if ch == '\'' {
            in_sq = !in_sq;
            cur.push(ch);
        } else if !in_sq && ch == '(' {
            depth += 1;
            cur.push(ch);
        } else if !in_sq && ch == ')' {
            depth -= 1;
            cur.push(ch);
        } else if !in_sq && depth == 0 && ch == ',' {
            let t = cur.trim().to_string();
            if !t.is_empty() {
                out.push(t);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

fn find_kw(s: &str, kw: &str) -> Option<(usize, usize)> {
    let up = s.to_ascii_uppercase();
    let k = kw.to_ascii_uppercase();
    let bytes = up.as_bytes();
    let mut i = 0usize;
    while i + k.len() <= bytes.len() {
        if &up[i..i + k.len()] == k.as_str() {
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')';
            let end = i + k.len();
            let next_ok = end == bytes.len() || bytes[end].is_ascii_whitespace() || bytes[end] == b'(';
            if prev_ok && next_ok {
                return Some((i, end));
            }
        }
        i += 1;
    }
    None
}

fn col_idx(cols: &[String], name: &str) -> Option<usize> {
    let clean = name.trim();
    if let Some(i) = cols.iter().position(|c| c.eq_ignore_ascii_case(clean)) {
        return Some(i);
    }
    let short = clean.rsplit('.').next().unwrap_or(clean);
    cols.iter()
        .position(|c| c.rsplit('.').next().unwrap_or(c).eq_ignore_ascii_case(short))
}

fn eval_agg(rows: &[Vec<SqlValue>], cols: &[String], expr: &str) -> Result<(String, SqlValue), String> {
    let up = expr.trim().to_ascii_uppercase();
    if up == "COUNT(*)" {
        return Ok(("count".into(), SqlValue::Int(rows.len() as i64)));
    }
    for (prefix, label) in [("SUM(", "sum"), ("MIN(", "min"), ("MAX(", "max"), ("AVG(", "avg")] {
        if let Some(inner) = up.strip_prefix(prefix).and_then(|s| s.strip_suffix(')')) {
            let cidx = col_idx(cols, inner).ok_or_else(|| format!("unknown column '{}'", inner))?;
            let nums: Vec<i64> = rows.iter().filter_map(|r| r[cidx].as_i64()).collect();
            let val = match label {
                "sum" => SqlValue::Int(nums.iter().sum()),
                "min" => nums.into_iter().min().map(SqlValue::Int).unwrap_or(SqlValue::Null),
                "max" => nums.into_iter().max().map(SqlValue::Int).unwrap_or(SqlValue::Null),
                "avg" => {
                    if nums.is_empty() {
                        SqlValue::Null
                    } else {
                        SqlValue::Int(nums.iter().sum::<i64>() / (nums.len() as i64))
                    }
                }
                _ => SqlValue::Null,
            };
            return Ok((format!("{}({})", label, inner.to_ascii_lowercase()), val));
        }
    }
    let cidx = col_idx(cols, expr).ok_or_else(|| format!("unknown column '{}'", expr))?;
    let val = rows.first().map(|r| r[cidx].clone()).unwrap_or(SqlValue::Null);
    Ok((expr.trim().to_string(), val))
}

fn eval_having(group_rows: &[Vec<SqlValue>], cols: &[String], having: &str) -> Result<bool, String> {
    for (sym, op) in [("!=", 1u64), ("<>", 1), (">=", 4), ("<=", 5), ("=", 0), (">", 2), ("<", 3)] {
        if let Some((lhs, rhs)) = having.split_once(sym) {
            let (_, val) = eval_agg(group_rows, cols, lhs)?;
            let rhs_n = rhs.trim().parse::<i64>().map_err(|_| format!("invalid HAVING number '{}'", rhs))?;
            let lhs_n = val.as_i64().unwrap_or(0);
            return Ok(sql_kernel::sql_cmp_i64(lhs_n, rhs_n, op));
        }
    }
    Err(format!("unsupported HAVING clause '{}'", having))
}

/// Executes `SELECT ... FROM t1 INNER JOIN t2 ON t1.a = t2.b [ORDER BY ...] [LIMIT ...]`.
pub fn exec_inner_join(
    tables: &BTreeMap<String, SqlTable>,
    stmt: &str,
) -> Result<SqlResult, String> {
    let (from_s, from_e) = find_kw(stmt, "FROM").ok_or("JOIN missing FROM")?;
    let proj_raw = stmt[7..from_s].trim();
    let rest = stmt[from_e..].trim();
    let (join_s, join_e) = find_kw(rest, "INNER JOIN").ok_or("missing INNER JOIN")?;
    let t1_name = rest[..join_s].trim().to_ascii_lowercase();
    let after_join = rest[join_e..].trim();
    let (on_s, on_e) = find_kw(after_join, "ON").ok_or("INNER JOIN missing ON")?;
    let t2_name = after_join[..on_s].trim().to_ascii_lowercase();
    let after_on = after_join[on_e..].trim();

    let (cond_part, limit_val) = if let Some((lp, le)) = find_kw(after_on, "LIMIT") {
        (&after_on[..lp], after_on[le..].trim().parse::<u64>().unwrap_or(0))
    } else {
        (after_on, 0)
    };
    let (cond_part, where_opt) = if let Some((wp, we)) = find_kw(cond_part, "WHERE") {
        (&cond_part[..wp], Some(&cond_part[we..]))
    } else {
        (cond_part, None)
    };
    let (left_col, right_col) = cond_part
        .split_once('=')
        .ok_or("JOIN ON clause requires '='")?;

    let t1 = tables.get(&t1_name).ok_or_else(|| format!("table '{}' not found", t1_name))?;
    let t2 = tables.get(&t2_name).ok_or_else(|| format!("table '{}' not found", t2_name))?;

    let mut joined_cols = Vec::new();
    for c in &t1.columns {
        joined_cols.push(format!("{}.{}", t1_name, c));
    }
    for c in &t2.columns {
        joined_cols.push(format!("{}.{}", t2_name, c));
    }

    let l_idx = col_idx(&t1.columns, left_col).ok_or_else(|| format!("unknown left join col '{}'", left_col))?;
    let r_idx = col_idx(&t2.columns, right_col).ok_or_else(|| format!("unknown right join col '{}'", right_col))?;

    let mut rows = Vec::new();
    for r1 in &t1.rows {
        for r2 in &t2.rows {
            if r1[l_idx].as_display() == r2[r_idx].as_display() {
                let mut combined = r1.clone();
                combined.extend(r2.clone());
                rows.push(combined);
            }
        }
    }

    if let Some(w) = where_opt {
        for (sym, op) in [("!=", 1u64), (">=", 4), ("<=", 5), ("=", 0), (">", 2), ("<", 3)] {
            if let Some((wl, wr)) = w.split_once(sym) {
                if let Some(wi) = col_idx(&joined_cols, wl) {
                    let rhs_s = wr.trim().trim_matches('\'').trim_matches('"');
                    rows.retain(|r| match (r[wi].as_i64(), rhs_s.parse::<i64>().ok()) {
                        (Some(a), Some(b)) => sql_kernel::sql_cmp_i64(a, b, op),
                        _ => match op {
                            0 => r[wi].as_display() == rhs_s,
                            1 => r[wi].as_display() != rhs_s,
                            _ => false,
                        },
                    });
                }
                break;
            }
        }
    }

    let eff = sql_kernel::sql_effective_limit(rows.len() as u64, limit_val) as usize;
    rows.truncate(eff);
    if proj_raw == "*" {
        return Ok(SqlResult { columns: joined_cols, rows, rows_affected: 0 });
    }
    let proj_cols = split_csv(proj_raw);
    let idxs: Vec<usize> = proj_cols
        .iter()
        .map(|c| col_idx(&joined_cols, c).ok_or_else(|| format!("unknown column '{}'", c)))
        .collect::<Result<_, _>>()?;
    let projected = rows
        .into_iter()
        .map(|r| idxs.iter().map(|&i| r[i].clone()).collect())
        .collect();
    Ok(SqlResult { columns: proj_cols, rows: projected, rows_affected: 0 })
}

/// Executes `SELECT ... FROM tbl GROUP BY col [HAVING ...]`.
pub fn exec_group_by(
    tables: &BTreeMap<String, SqlTable>,
    stmt: &str,
) -> Result<SqlResult, String> {
    let (from_s, from_e) = find_kw(stmt, "FROM").ok_or("GROUP BY missing FROM")?;
    let proj_raw = stmt[7..from_s].trim();
    let rest = stmt[from_e..].trim();
    let (gb_s, gb_e) = find_kw(rest, "GROUP BY").ok_or("missing GROUP BY")?;
    let tbl_name = rest[..gb_s].trim().to_ascii_lowercase();
    let after_gb = rest[gb_e..].trim();
    let (gb_col, having_opt) = if let Some((hs, he)) = find_kw(after_gb, "HAVING") {
        (after_gb[..hs].trim(), Some(after_gb[he..].trim()))
    } else {
        (after_gb, None)
    };
    let table = tables.get(&tbl_name).ok_or_else(|| format!("table '{}' not found", tbl_name))?;
    let gidx = col_idx(&table.columns, gb_col).ok_or_else(|| format!("unknown GROUP BY column '{}'", gb_col))?;

    let mut groups: BTreeMap<String, Vec<Vec<SqlValue>>> = BTreeMap::new();
    for r in &table.rows {
        groups.entry(r[gidx].as_display()).or_default().push(r.clone());
    }

    let proj_items = split_csv(proj_raw);
    let mut out_cols = Vec::new();
    let mut out_rows = Vec::new();
    for (_key, grows) in groups {
        if let Some(h) = having_opt {
            if !eval_having(&grows, &table.columns, h)? {
                continue;
            }
        }
        let mut out_row = Vec::new();
        let mut cur_cols = Vec::new();
        for p in &proj_items {
            let (cname, val) = eval_agg(&grows, &table.columns, p)?;
            cur_cols.push(cname);
            out_row.push(val);
        }
        if out_cols.is_empty() {
            out_cols = cur_cols;
        }
        out_rows.push(out_row);
    }

    Ok(SqlResult { columns: out_cols, rows: out_rows, rows_affected: 0 })
}

/// Deduplicates rows in-place while preserving first-seen order (`SELECT DISTINCT`).
pub fn dedup_rows(mut res: SqlResult) -> SqlResult {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    res.rows.retain(|r| {
        let key = r.iter().map(|v| v.as_display()).collect::<Vec<_>>().join("\x1f");
        seen.insert(key)
    });
    res
}
