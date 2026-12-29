use std::collections::{BTreeMap, VecDeque};

use crate::verified_kernel::actor_router;

/// `.fbg` v3 runtime state for bounded channels and `mock_service` overrides.
#[derive(Debug, Default)]
pub struct FbgV3State {
    pub channels: BTreeMap<String, (usize, VecDeque<String>)>,
    pub mock_overrides: BTreeMap<String, String>,
}

fn strip_q(s: &str) -> String {
    let t = s.trim();
    t.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t)
        .to_string()
}

fn split_args(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for ch in inner.chars() {
        if ch == '"' {
            in_q = !in_q;
            cur.push(ch);
        } else if ch == ',' && !in_q {
            out.push(cur.trim().to_string());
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

/// Attempts to handle a `.fbg` v3 statement (`channel.create`, `channel.send`, `mock_service`).
/// Returns `Ok(true)` if handled, `Ok(false)` if not a v3 statement.
pub fn try_exec_v3_stmt(state: &mut FbgV3State, stmt: &str) -> Result<bool, String> {
    if let Some(inner) = stmt.strip_prefix("channel.create(").and_then(|s| s.strip_suffix(')')) {
        let args = split_args(inner);
        if args.len() != 2 {
            return Err(format!("channel.create expects 2 args in '{}'", stmt));
        }
        let name = strip_q(&args[0]);
        let cap: usize = args[1].parse().map_err(|_| "invalid channel capacity")?;
        if cap == 0 || cap > 4096 {
            return Err("channel capacity must be in 1..=4096".into());
        }
        state.channels.insert(name, (cap, VecDeque::new()));
        return Ok(true);
    }
    if let Some(inner) = stmt.strip_prefix("channel.send(").and_then(|s| s.strip_suffix(')')) {
        let args = split_args(inner);
        if args.len() != 2 {
            return Err(format!("channel.send expects 2 args in '{}'", stmt));
        }
        let name = strip_q(&args[0]);
        let msg = strip_q(&args[1]);
        let (cap, q) = state
            .channels
            .get_mut(&name)
            .ok_or_else(|| format!("channel '{}' not created", name))?;
        if !actor_router::mailbox_can_enqueue(q.len() as u64, *cap as u64) {
            return Err(format!("channel '{}' full (backpressure cap={})", name, cap));
        }
        q.push_back(msg);
        return Ok(true);
    }
    if let Some(inner) = stmt.strip_prefix("mock_service(").and_then(|s| s.strip_suffix(')')) {
        let args = split_args(inner);
        if args.len() != 2 {
            return Err(format!("mock_service expects 2 args in '{}'", stmt));
        }
        state.mock_overrides.insert(strip_q(&args[0]), strip_q(&args[1]));
        return Ok(true);
    }
    Ok(false)
}

/// Attempts to evaluate a `.fbg` v3 expression (`channel.recv`, `channel.len`, `pipeline.*`).
pub fn try_eval_v3_expr(state: &mut FbgV3State, expr: &str) -> Result<Option<String>, String> {
    if let Some(inner) = expr.strip_prefix("channel.recv(").and_then(|s| s.strip_suffix(')')) {
        let name = strip_q(inner);
        let (_, q) = state
            .channels
            .get_mut(&name)
            .ok_or_else(|| format!("channel '{}' not created", name))?;
        let msg = q.pop_front().ok_or_else(|| format!("channel '{}' empty", name))?;
        return Ok(Some(msg));
    }
    if let Some(inner) = expr.strip_prefix("channel.len(").and_then(|s| s.strip_suffix(')')) {
        let name = strip_q(inner);
        let len = state.channels.get(&name).map(|(_, q)| q.len()).unwrap_or(0);
        return Ok(Some(len.to_string()));
    }
    if let Some(inner) = expr.strip_prefix("pipeline.sum(").and_then(|s| s.strip_suffix(')')) {
        let csv = strip_q(inner);
        let sum: i64 = csv.split(',').filter_map(|x| x.trim().parse::<i64>().ok()).sum();
        return Ok(Some(sum.to_string()));
    }
    if let Some(inner) = expr.strip_prefix("pipeline.filter_pos(").and_then(|s| s.strip_suffix(')')) {
        let csv = strip_q(inner);
        let out: Vec<String> = csv
            .split(',')
            .filter_map(|x| x.trim().parse::<i64>().ok())
            .filter(|&n| n > 0)
            .map(|n| n.to_string())
            .collect();
        return Ok(Some(out.join(",")));
    }
    if let Some(inner) = expr.strip_prefix("pipeline.double(").and_then(|s| s.strip_suffix(')')) {
        let csv = strip_q(inner);
        let out: Vec<String> = csv
            .split(',')
            .filter_map(|x| x.trim().parse::<i64>().ok())
            .map(|n| (n * 2).to_string())
            .collect();
        return Ok(Some(out.join(",")));
    }
    Ok(None)
}
