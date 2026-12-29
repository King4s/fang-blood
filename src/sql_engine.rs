use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::verified_kernel::sql_kernel;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlValue {
    Int(i64),
    Text(String),
    Bool(bool),
    Null,
}

impl SqlValue {
    pub fn as_display(&self) -> String {
        match self {
            SqlValue::Int(n) => n.to_string(),
            SqlValue::Text(s) => s.clone(),
            SqlValue::Bool(b) => b.to_string(),
            SqlValue::Null => "NULL".into(),
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            SqlValue::Int(n) => Some(*n),
            SqlValue::Text(s) => s.parse::<i64>().ok(),
            SqlValue::Bool(b) => Some(if *b { 1 } else { 0 }),
            SqlValue::Null => None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            SqlValue::Int(n) => JsonValue::Int(*n),
            SqlValue::Text(s) => JsonValue::Str(s.clone()),
            SqlValue::Bool(b) => JsonValue::Bool(*b),
            SqlValue::Null => JsonValue::Null,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SqlTable {
    pub name: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqlValue>>,
}

#[derive(Debug, Clone)]
pub struct SqlResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqlValue>>,
    pub rows_affected: usize,
}

impl SqlResult {
    pub fn to_json(&self) -> JsonValue {
        let rows_json = self
            .rows
            .iter()
            .map(|r| {
                let mut pairs = Vec::new();
                for (col, val) in self.columns.iter().zip(r.iter()) {
                    pairs.push((col.clone(), val.to_json()));
                }
                JsonValue::Object(pairs)
            })
            .collect();
        JsonValue::obj(vec![
            ("columns", JsonValue::Array(self.columns.iter().cloned().map(JsonValue::Str).collect())),
            ("rows", JsonValue::Array(rows_json)),
            ("row_count", JsonValue::Int(self.rows.len() as i64)),
            ("rows_affected", JsonValue::Int(self.rows_affected as i64)),
        ])
    }
}

#[derive(Debug, Clone)]
struct WhereCond {
    col: String,
    op: u64,
    rhs: SqlValue,
}

fn split_top_level(s: &str, delim: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut depth = 0i32;
    for ch in s.chars() {
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            cur.push(ch);
        } else if ch == '"' && !in_sq {
            in_dq = !in_dq;
            cur.push(ch);
        } else if !in_sq && !in_dq {
            if ch == '(' {
                depth += 1;
                cur.push(ch);
            } else if ch == ')' {
                depth -= 1;
                cur.push(ch);
            } else if ch == delim && depth == 0 {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            } else {
                cur.push(ch);
            }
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

fn parse_literal(raw: &str, params: &[SqlValue], param_idx: &mut usize) -> Result<SqlValue, String> {
    let t = raw.trim();
    if t == "?" {
        let v = params
            .get(*param_idx)
            .cloned()
            .ok_or_else(|| format!("missing SQL parameter at index {}", *param_idx))?;
        *param_idx += 1;
        return Ok(v);
    }
    if (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
        || (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
    {
        return Ok(SqlValue::Text(t[1..t.len() - 1].to_string()));
    }
    if t.eq_ignore_ascii_case("null") {
        return Ok(SqlValue::Null);
    }
    if t.eq_ignore_ascii_case("true") {
        return Ok(SqlValue::Bool(true));
    }
    if t.eq_ignore_ascii_case("false") {
        return Ok(SqlValue::Bool(false));
    }
    if let Ok(n) = t.parse::<i64>() {
        return Ok(SqlValue::Int(n));
    }
    Ok(SqlValue::Text(t.to_string()))
}

fn parse_where(clause: &str, params: &[SqlValue], param_idx: &mut usize) -> Result<Vec<WhereCond>, String> {
    let mut conds = Vec::new();
    // Split on uppercase/lowercase AND outside quotes
    let mut parts = Vec::new();
    let mut cur = String::new();
    for tok in clause.split_whitespace() {
        if tok.eq_ignore_ascii_case("AND") && !cur.trim().is_empty() {
            parts.push(cur.trim().to_string());
            cur.clear();
        } else {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(tok);
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }

    for part in parts {
        let mut matched = false;
        for (sym, op_code) in [("!=", 1u64), ("<>", 1), (">=", 4), ("<=", 5), ("=", 0), (">", 2), ("<", 3)] {
            if let Some((l, r)) = part.split_once(sym) {
                let rhs = parse_literal(r, params, param_idx)?;
                conds.push(WhereCond {
                    col: l.trim().to_string(),
                    op: op_code,
                    rhs,
                });
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(format!("unsupported WHERE predicate '{}'", part));
        }
    }
    Ok(conds)
}

fn row_matches(table: &SqlTable, row: &[SqlValue], conds: &[WhereCond]) -> bool {
    for c in conds {
        let Some(idx) = table.columns.iter().position(|col| col.eq_ignore_ascii_case(&c.col)) else {
            return false;
        };
        let lhs = &row[idx];
        let ok = if let (Some(a), Some(b)) = (lhs.as_i64(), c.rhs.as_i64()) {
            sql_kernel::sql_cmp_i64(a, b, c.op)
        } else {
            match c.op {
                0 => lhs.as_display() == c.rhs.as_display(),
                1 => lhs.as_display() != c.rhs.as_display(),
                2 => lhs.as_display() > c.rhs.as_display(),
                3 => lhs.as_display() < c.rhs.as_display(),
                4 => lhs.as_display() >= c.rhs.as_display(),
                5 => lhs.as_display() <= c.rhs.as_display(),
                _ => false,
            }
        };
        if !ok {
            return false;
        }
    }
    true
}

fn find_keyword_ci(s: &str, kw: &str) -> Option<(usize, usize)> {
    let up = s.to_ascii_uppercase();
    let k = kw.to_ascii_uppercase();
    let klen = k.len();
    let bytes = up.as_bytes();
    let mut i = 0usize;
    while i + klen <= bytes.len() {
        if &up[i..i + klen] == k.as_str() {
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')';
            let next_pos = i + klen;
            let next_ok = next_pos == bytes.len()
                || bytes[next_pos].is_ascii_whitespace()
                || bytes[next_pos] == b'(';
            if prev_ok && next_ok {
                return Some((i, next_pos));
            }
        }
        i += 1;
    }
    None
}

/// Blood `bsqlite`-style zero-dependency in-memory SQL engine governed by
/// the formally verified `sql_kernel` Fang module.
#[derive(Debug, Clone, Default)]
pub struct MemSql {
    pub tables: BTreeMap<String, SqlTable>,
    pub indexes: BTreeMap<String, (String, String)>,
    tx_stack: Vec<BTreeMap<String, SqlTable>>,
    pub log: Vec<String>,
}

impl MemSql {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn exec(&mut self, sql: &str, params: &[SqlValue]) -> Result<SqlResult, String> {
        let stmt = sql.trim().trim_end_matches(';').trim();
        if stmt.is_empty() {
            return Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: 0 });
        }
        self.log.push(stmt.to_string());
        let upper = stmt.to_ascii_uppercase();
        if upper == "BEGIN" || upper == "BEGIN TRANSACTION" {
            self.tx_stack.push(self.tables.clone());
            Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: 0 })
        } else if upper == "COMMIT" {
            self.tx_stack.pop().ok_or("no active transaction to COMMIT")?;
            Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: 0 })
        } else if upper == "ROLLBACK" {
            let snap = self.tx_stack.pop().ok_or("no active transaction to ROLLBACK")?;
            self.tables = snap;
            Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: 0 })
        } else if upper.starts_with("CREATE TABLE") {
            self.exec_create(stmt)
        } else if upper.starts_with("DROP TABLE ") {
            let tbl = stmt[11..].trim().to_ascii_lowercase();
            self.tables.remove(&tbl);
            Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: 0 })
        } else if upper.starts_with("CREATE INDEX ") {
            crate::sql_v3::exec_create_index(&self.tables, &mut self.indexes, stmt)
        } else if upper.starts_with("ALTER TABLE ") {
            crate::sql_v3::exec_alter_add_column(&mut self.tables, stmt)
        } else if upper.starts_with("EXPLAIN ") {
            crate::sql_v3::exec_explain(&self.tables, &self.indexes, stmt[8..].trim())
        } else if upper.starts_with("INSERT INTO") {
            self.exec_insert(stmt, params)
        } else if upper.starts_with("SELECT ") {
            if upper.starts_with("SELECT DISTINCT ") {
                let rewritten = format!("SELECT {}", &stmt[16..]);
                let res = self.dispatch_select(&rewritten, params)?;
                Ok(crate::sql_ext::dedup_rows(res))
            } else {
                self.dispatch_select(stmt, params)
            }
        } else if upper.starts_with("UPDATE ") {
            self.exec_update(stmt, params)
        } else if upper.starts_with("DELETE FROM ") {
            self.exec_delete(stmt, params)
        } else {
            Err(format!("unsupported SQL statement '{}'", stmt))
        }
    }

    fn dispatch_select(&self, stmt: &str, params: &[SqlValue]) -> Result<SqlResult, String> {
        let up = stmt.to_ascii_uppercase();
        if up.contains(" INNER JOIN ") {
            crate::sql_ext::exec_inner_join(&self.tables, stmt)
        } else if up.contains(" LEFT JOIN ") {
            crate::sql_v3::exec_left_join(&self.tables, stmt)
        } else if up.contains(" GROUP BY ") {
            crate::sql_ext::exec_group_by(&self.tables, stmt)
        } else {
            self.exec_select(stmt, params)
        }
    }

    pub fn exec_script(&mut self, script: &str) -> Result<Vec<SqlResult>, String> {
        let mut results = Vec::new();
        for stmt in split_top_level(script, ';') {
            if !stmt.trim().is_empty() {
                results.push(self.exec(&stmt, &[])?);
            }
        }
        Ok(results)
    }

    fn exec_create(&mut self, stmt: &str) -> Result<SqlResult, String> {
        let open = stmt.find('(').ok_or("CREATE TABLE missing '('")?;
        let close = stmt.rfind(')').ok_or("CREATE TABLE missing ')'")?;
        let header = stmt[..open].trim();
        let name = header
            .split_whitespace()
            .last()
            .ok_or("CREATE TABLE missing table name")?
            .to_ascii_lowercase();
        if stmt.to_ascii_uppercase().contains("IF NOT EXISTS") && self.tables.contains_key(&name) {
            return Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: 0 });
        }
        let col_defs = split_top_level(&stmt[open + 1..close], ',');
        let columns: Vec<String> = col_defs
            .iter()
            .filter_map(|d| d.split_whitespace().next().map(|c| c.to_string()))
            .collect();
        if !sql_kernel::sql_col_count_ok(columns.len() as u64) {
            return Err(format!("column count {} exceeds sql_kernel limit {}", columns.len(), sql_kernel::MAX_SQL_COLS));
        }
        self.tables.insert(
            name.clone(),
            SqlTable {
                name,
                columns,
                rows: Vec::new(),
            },
        );
        Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: 0 })
    }

    fn exec_insert(&mut self, stmt: &str, params: &[SqlValue]) -> Result<SqlResult, String> {
        let after = stmt[11..].trim();
        let (val_start, val_end) = find_keyword_ci(after, "VALUES").ok_or("INSERT missing VALUES")?;
        let head = after[..val_start].trim();
        let values_part = after[val_end..].trim();
        let (tbl_raw, opt_cols) = if let Some(open) = head.find('(') {
            let close = head.rfind(')').ok_or("INSERT missing ')' in column list")?;
            (&head[..open], Some(split_top_level(&head[open + 1..close], ',')))
        } else {
            (head, None)
        };
        let tbl_key = tbl_raw.trim().to_ascii_lowercase();
        let table = self
            .tables
            .get_mut(&tbl_key)
            .ok_or_else(|| format!("table '{}' not found", tbl_key))?;

        let tuples = split_top_level(values_part, ',');
        let mut param_idx = 0usize;
        let mut inserted = 0usize;
        for tup in tuples {
            let inner = tup
                .trim()
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
                .ok_or_else(|| format!("INSERT tuple must be parenthesized: '{}'", tup))?;
            let raw_vals = split_top_level(inner, ',');
            if !sql_kernel::sql_can_insert(table.rows.len() as u64, sql_kernel::MAX_SQL_ROWS) {
                return Err("table row limit reached (sql_kernel)".into());
            }
            let mut row = vec![SqlValue::Null; table.columns.len()];
            if let Some(cols) = &opt_cols {
                for (col, rv) in cols.iter().zip(raw_vals.iter()) {
                    let c_idx = table
                        .columns
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case(col))
                        .ok_or_else(|| format!("unknown column '{}'", col))?;
                    row[c_idx] = parse_literal(rv, params, &mut param_idx)?;
                }
            } else {
                for (idx, rv) in raw_vals.iter().enumerate() {
                    if idx < row.len() {
                        row[idx] = parse_literal(rv, params, &mut param_idx)?;
                    }
                }
            }
            table.rows.push(row);
            inserted += 1;
        }
        Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: inserted })
    }

    fn exec_select(&self, stmt: &str, params: &[SqlValue]) -> Result<SqlResult, String> {
        let (from_start, from_end) = find_keyword_ci(stmt, "FROM").ok_or("SELECT missing FROM")?;
        let proj_raw = stmt[7..from_start].trim();
        let rest = stmt[from_end..].trim();

        let (tbl_and_where, limit_val) = if let Some((lp, le)) = find_keyword_ci(rest, "LIMIT") {
            let lim = rest[le..].trim().parse::<u64>().unwrap_or(0);
            (&rest[..lp], lim)
        } else {
            (rest, 0)
        };
        let (tbl_and_where, order_spec) = if let Some((op, oe)) = find_keyword_ci(tbl_and_where, "ORDER BY") {
            let o_raw = tbl_and_where[oe..].trim();
            let mut parts = o_raw.split_whitespace();
            let col = parts.next().unwrap_or("").to_string();
            let desc = parts.next().map(|s| s.eq_ignore_ascii_case("DESC")).unwrap_or(false);
            (&tbl_and_where[..op], Some((col, desc)))
        } else {
            (tbl_and_where, None)
        };
        let (tbl_part, where_opt) = if let Some((wp, we)) = find_keyword_ci(tbl_and_where, "WHERE") {
            (&tbl_and_where[..wp], Some(&tbl_and_where[we..]))
        } else {
            (tbl_and_where, None)
        };
        let tbl_key = tbl_part.trim().to_ascii_lowercase();
        let table = self
            .tables
            .get(&tbl_key)
            .ok_or_else(|| format!("table '{}' not found", tbl_key))?;
        let mut param_idx = 0usize;
        let conds = match where_opt {
            Some(w) => parse_where(w, params, &mut param_idx)?,
            None => Vec::new(),
        };
        let mut matched: Vec<Vec<SqlValue>> = table
            .rows
            .iter()
            .filter(|r| row_matches(table, r, &conds))
            .cloned()
            .collect();

        if let Some((ocol, desc)) = order_spec {
            if let Some(cidx) = table.columns.iter().position(|c| c.eq_ignore_ascii_case(&ocol)) {
                matched.sort_by(|a, b| {
                    let ord = match (a[cidx].as_i64(), b[cidx].as_i64()) {
                        (Some(x), Some(y)) => x.cmp(&y),
                        _ => a[cidx].as_display().cmp(&b[cidx].as_display()),
                    };
                    if desc { ord.reverse() } else { ord }
                });
            }
        }

        let proj_upper = proj_raw.to_ascii_uppercase();
        if proj_upper == "COUNT(*)" {
            return Ok(SqlResult {
                columns: vec!["count".into()],
                rows: vec![vec![SqlValue::Int(matched.len() as i64)]],
                rows_affected: 0,
            });
        }
        for (prefix, mode) in [("SUM(", "sum"), ("MIN(", "min"), ("MAX(", "max")] {
            if let Some(col_raw) = proj_upper.strip_prefix(prefix).and_then(|s| s.strip_suffix(')')) {
                let cidx = table
                    .columns
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(col_raw.trim()))
                    .ok_or_else(|| format!("unknown aggregate column '{}'", col_raw))?;
                let nums: Vec<i64> = matched.iter().filter_map(|r| r[cidx].as_i64()).collect();
                let val = match mode {
                    "sum" => SqlValue::Int(nums.iter().sum()),
                    "min" => nums.into_iter().min().map(SqlValue::Int).unwrap_or(SqlValue::Null),
                    "max" => nums.into_iter().max().map(SqlValue::Int).unwrap_or(SqlValue::Null),
                    _ => SqlValue::Null,
                };
                return Ok(SqlResult {
                    columns: vec![mode.into()],
                    rows: vec![vec![val]],
                    rows_affected: 0,
                });
            }
        }

        let eff = sql_kernel::sql_effective_limit(matched.len() as u64, limit_val) as usize;
        matched.truncate(eff);
        if proj_raw == "*" {
            return Ok(SqlResult { columns: table.columns.clone(), rows: matched, rows_affected: 0 });
        }
        let cols = split_top_level(proj_raw, ',');
        let idxs: Vec<usize> = cols
            .iter()
            .map(|c| {
                table
                    .columns
                    .iter()
                    .position(|tc| tc.eq_ignore_ascii_case(c))
                    .ok_or_else(|| format!("unknown column '{}'", c))
            })
            .collect::<Result<_, _>>()?;
        let projected = matched
            .into_iter()
            .map(|r| idxs.iter().map(|&i| r[i].clone()).collect())
            .collect();
        Ok(SqlResult { columns: cols, rows: projected, rows_affected: 0 })
    }

    fn exec_update(&mut self, stmt: &str, params: &[SqlValue]) -> Result<SqlResult, String> {
        let rest = stmt[7..].trim();
        let (set_start, set_end) = find_keyword_ci(rest, "SET").ok_or("UPDATE missing SET")?;
        let tbl_key = rest[..set_start].trim().to_ascii_lowercase();
        let after_set = rest[set_end..].trim();
        let (assign_raw, where_opt) = if let Some((wp, we)) = find_keyword_ci(after_set, "WHERE") {
            (&after_set[..wp], Some(&after_set[we..]))
        } else {
            (after_set, None)
        };
        let table = self
            .tables
            .get_mut(&tbl_key)
            .ok_or_else(|| format!("table '{}' not found", tbl_key))?;
        let mut param_idx = 0usize;
        let mut updates = Vec::new();
        for assign in split_top_level(assign_raw, ',') {
            let (col, rv) = assign.split_once('=').ok_or("UPDATE assignment missing '='")?;
            let cidx = table
                .columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case(col.trim()))
                .ok_or_else(|| format!("unknown column '{}'", col.trim()))?;
            updates.push((cidx, parse_literal(rv, params, &mut param_idx)?));
        }
        let conds = match where_opt {
            Some(w) => parse_where(w, params, &mut param_idx)?,
            None => Vec::new(),
        };
        let mut affected = 0usize;
        let cols_snapshot = table.columns.clone();
        let snap = SqlTable { name: table.name.clone(), columns: cols_snapshot, rows: Vec::new() };
        for row in &mut table.rows {
            if row_matches(&snap, row, &conds) {
                for (cidx, val) in &updates {
                    row[*cidx] = val.clone();
                }
                affected += 1;
            }
        }
        Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: affected })
    }

    fn exec_delete(&mut self, stmt: &str, params: &[SqlValue]) -> Result<SqlResult, String> {
        let rest = stmt[12..].trim();
        let (tbl_part, where_opt) = if let Some((wp, we)) = find_keyword_ci(rest, "WHERE") {
            (&rest[..wp], Some(&rest[we..]))
        } else {
            (rest, None)
        };
        let tbl_key = tbl_part.trim().to_ascii_lowercase();
        let table = self
            .tables
            .get_mut(&tbl_key)
            .ok_or_else(|| format!("table '{}' not found", tbl_key))?;
        let mut param_idx = 0usize;
        let conds = match where_opt {
            Some(w) => parse_where(w, params, &mut param_idx)?,
            None => Vec::new(),
        };
        let before = table.rows.len();
        let snap = SqlTable { name: table.name.clone(), columns: table.columns.clone(), rows: Vec::new() };
        table.rows.retain(|r| !row_matches(&snap, r, &conds));
        Ok(SqlResult { columns: Vec::new(), rows: Vec::new(), rows_affected: before - table.rows.len() })
    }
}

/// Runs a semicolon-separated SQL script against a fresh `MemSql` instance and returns JSON.
pub fn run_sql_script(script: &str) -> Result<JsonValue, String> {
    let mut db = MemSql::new();
    let results = db.exec_script(script)?;
    let last = results
        .last()
        .map(|r| r.to_json())
        .unwrap_or(JsonValue::Null);
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("statements", JsonValue::Int(results.len() as i64)),
        ("last_result", last),
        ("all_results", JsonValue::Array(results.iter().map(|r| r.to_json()).collect())),
    ]))
}
