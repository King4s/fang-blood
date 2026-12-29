use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::sql_engine::{MemSql, SqlResult, SqlTable, SqlValue};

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

/// Handles `CREATE INDEX <name> ON <table>(<col>)`.
pub fn exec_create_index(
    tables: &BTreeMap<String, SqlTable>,
    indexes: &mut BTreeMap<String, (String, String)>,
    stmt: &str,
) -> Result<SqlResult, String> {
    let rest = stmt[12..].trim();
    let (on_s, on_e) = find_kw(rest, "ON").ok_or("CREATE INDEX missing ON")?;
    let idx_name = rest[..on_s].trim().to_ascii_lowercase();
    let target = rest[on_e..].trim();
    let lp = target.find('(').ok_or("CREATE INDEX missing '('")?;
    let rp = target.rfind(')').ok_or("CREATE INDEX missing ')'")?;
    let tbl = target[..lp].trim().to_ascii_lowercase();
    let col = target[lp + 1..rp].trim().to_ascii_lowercase();
    let table = tables.get(&tbl).ok_or_else(|| format!("table '{}' not found", tbl))?;
    if !table.columns.iter().any(|c| c.eq_ignore_ascii_case(&col)) {
        return Err(format!("column '{}' not found on table '{}'", col, tbl));
    }
    indexes.insert(idx_name, (tbl, col));
    Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: 0 })
}

/// Handles `ALTER TABLE <table> ADD COLUMN <col> <type>`.
pub fn exec_alter_add_column(
    tables: &mut BTreeMap<String, SqlTable>,
    stmt: &str,
) -> Result<SqlResult, String> {
    let rest = stmt[11..].trim();
    let (add_s, add_e) = find_kw(rest, "ADD COLUMN").ok_or("only ALTER TABLE ... ADD COLUMN is supported")?;
    let tbl = rest[..add_s].trim().to_ascii_lowercase();
    let col_def = rest[add_e..].trim();
    let col_name = col_def.split_whitespace().next().ok_or("missing column name")?.to_string();
    let table = tables.get_mut(&tbl).ok_or_else(|| format!("table '{}' not found", tbl))?;
    if table.columns.iter().any(|c| c.eq_ignore_ascii_case(&col_name)) {
        return Err(format!("column '{}' already exists on '{}'", col_name, tbl));
    }
    table.columns.push(col_name);
    for row in &mut table.rows {
        row.push(SqlValue::Null);
    }
    Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: 0 })
}

/// Executes `SELECT ... FROM t1 LEFT JOIN t2 ON t1.a = t2.b`.
pub fn exec_left_join(
    tables: &BTreeMap<String, SqlTable>,
    stmt: &str,
) -> Result<SqlResult, String> {
    let (from_s, from_e) = find_kw(stmt, "FROM").ok_or("LEFT JOIN missing FROM")?;
    let proj_raw = stmt[7..from_s].trim();
    let rest = stmt[from_e..].trim();
    let (join_s, join_e) = find_kw(rest, "LEFT JOIN").ok_or("missing LEFT JOIN")?;
    let t1_name = rest[..join_s].trim().to_ascii_lowercase();
    let after_join = rest[join_e..].trim();
    let (on_s, on_e) = find_kw(after_join, "ON").ok_or("LEFT JOIN missing ON")?;
    let t2_name = after_join[..on_s].trim().to_ascii_lowercase();
    let on_clause = after_join[on_e..].trim();
    let (lhs_col, rhs_col) = on_clause.split_once('=').ok_or("LEFT JOIN ON missing '='")?;

    let t1 = tables.get(&t1_name).ok_or_else(|| format!("table '{}' not found", t1_name))?;
    let t2 = tables.get(&t2_name).ok_or_else(|| format!("table '{}' not found", t2_name))?;

    let mut qual_cols: Vec<String> = Vec::with_capacity(t1.columns.len() + t2.columns.len());
    for c in &t1.columns { qual_cols.push(format!("{}.{}", t1_name, c)); }
    for c in &t2.columns { qual_cols.push(format!("{}.{}", t2_name, c)); }

    let l_idx = col_idx(&qual_cols, lhs_col).ok_or_else(|| format!("unknown join column '{}'", lhs_col.trim()))?;
    let r_idx = col_idx(&qual_cols, rhs_col).ok_or_else(|| format!("unknown join column '{}'", rhs_col.trim()))?;
    let r_local = r_idx.saturating_sub(t1.columns.len());

    let mut joined_rows = Vec::new();
    for r1 in &t1.rows {
        let mut matched = false;
        for r2 in &t2.rows {
            if r1.get(l_idx) == r2.get(r_local) {
                let mut row = r1.clone();
                row.extend(r2.iter().cloned());
                joined_rows.push(row);
                matched = true;
            }
        }
        if !matched {
            let mut row = r1.clone();
            row.extend(std::iter::repeat_n(SqlValue::Null, t2.columns.len()));
            joined_rows.push(row);
        }
    }

    if proj_raw == "*" {
        return Ok(SqlResult { columns: qual_cols, rows: joined_rows, rows_affected: 0 });
    }
    let req_cols: Vec<&str> = proj_raw.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    let mut idxs = Vec::new();
    let mut out_cols = Vec::new();
    for rc in req_cols {
        let i = col_idx(&qual_cols, rc).ok_or_else(|| format!("unknown column '{}'", rc))?;
        idxs.push(i);
        out_cols.push(rc.to_string());
    }
    let rows = joined_rows.into_iter().map(|r| idxs.iter().map(|&i| r[i].clone()).collect()).collect();
    Ok(SqlResult { columns: out_cols, rows, rows_affected: 0 })
}

/// Executes `EXPLAIN <select>` reporting `INDEX_LOOKUP` vs `FULL_TABLE_SCAN`.
pub fn exec_explain(
    tables: &BTreeMap<String, SqlTable>,
    indexes: &BTreeMap<String, (String, String)>,
    inner_sql: &str,
) -> Result<SqlResult, String> {
    let (_fs, fe) = find_kw(inner_sql, "FROM").ok_or("EXPLAIN query missing FROM")?;
    let after_from = inner_sql[fe..].trim();
    let tbl = after_from
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let row_est = tables.get(&tbl).map(|t| t.rows.len()).unwrap_or(0);
    let mut idx_used = String::from("none");
    if let Some((_ws, we)) = find_kw(inner_sql, "WHERE") {
        let where_col = inner_sql[we..]
            .trim()
            .split(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '<' | '>' | '!'))
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        for (iname, (itbl, icol)) in indexes {
            if itbl == &tbl && icol == &where_col {
                idx_used = iname.clone();
                break;
            }
        }
    }
    let plan = if idx_used != "none" { "INDEX_LOOKUP" } else { "FULL_TABLE_SCAN" };
    let cost = if idx_used != "none" { 1i64 } else { (row_est.max(1)) as i64 };
    Ok(SqlResult {
        columns: vec!["plan".into(), "table".into(), "index_used".into(), "estimated_cost".into()],
        rows: vec![vec![
            SqlValue::Text(plan.into()),
            SqlValue::Text(tbl),
            SqlValue::Text(idx_used),
            SqlValue::Int(cost),
        ]],
        rows_affected: 0,
    })
}

/// Runs deterministic up -> down -> up migration verification on a fresh `MemSql`.
pub fn verify_migrations(up_sql: &[String], down_sql: &[String]) -> Result<JsonValue, String> {
    let mut db = MemSql::new();
    for s in up_sql {
        db.exec(s, &[])?;
    }
    let tables_after_up: Vec<String> = db.tables.keys().cloned().collect();
    for s in down_sql {
        db.exec(s, &[])?;
    }
    let tables_after_down = db.tables.len();
    for s in up_sql {
        db.exec(s, &[])?;
    }
    let tables_after_reup: Vec<String> = db.tables.keys().cloned().collect();
    let repeatable = tables_after_up == tables_after_reup;
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(repeatable)),
        ("repeatable", JsonValue::Bool(repeatable)),
        ("tables_after_up", JsonValue::Int(tables_after_up.len() as i64)),
        ("tables_after_down", JsonValue::Int(tables_after_down as i64)),
        ("up_statements", JsonValue::Int(up_sql.len() as i64)),
        ("down_statements", JsonValue::Int(down_sql.len() as i64)),
    ]))
}
