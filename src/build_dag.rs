use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fang::cert::sha256_hex;
use fang::json::JsonValue;

use crate::verified_kernel::build_dag_kernel;

#[derive(Debug, Clone)]
pub struct BuildAction {
    pub id: String,
    pub deps: Vec<String>,
    pub command: String,
    pub duration_ms: u64,
}

/// Content-addressed build-DAG planner computing SHA-256 keys, Kahn order, cache hits & critical path.
pub fn plan_build_dag(actions: &[BuildAction], cached_keys: &BTreeSet<String>) -> Result<JsonValue, String> {
    if !build_dag_kernel::action_count_ok(actions.len() as u64) {
        return Err("build DAG exceeds MAX_BUILD_ACTIONS (512)".into());
    }
    let by_id: BTreeMap<&str, &BuildAction> = actions.iter().map(|a| (a.id.as_str(), a)).collect();
    let mut indeg: BTreeMap<&str, usize> = BTreeMap::new();
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for a in actions {
        indeg.entry(a.id.as_str()).or_insert(0);
        for d in &a.deps {
            if by_id.contains_key(d.as_str()) {
                adj.entry(d.as_str()).or_default().push(a.id.as_str());
                *indeg.entry(a.id.as_str()).or_insert(0) += 1;
            }
        }
    }
    let mut q: VecDeque<&str> = indeg.iter().filter(|(_, &d)| d == 0).map(|(&k, _)| k).collect();
    let mut order: Vec<&str> = Vec::new();
    while let Some(u) = q.pop_front() {
        order.push(u);
        if let Some(nbrs) = adj.get(u) {
            for &v in nbrs {
                if let Some(d) = indeg.get_mut(v) {
                    *d -= 1;
                    if *d == 0 {
                        q.push_back(v);
                    }
                }
            }
        }
    }
    if order.len() != actions.len() {
        return Err("cycle detected in build DAG".into());
    }

    let mut digests: BTreeMap<&str, String> = BTreeMap::new();
    let mut finish_ms: BTreeMap<&str, u64> = BTreeMap::new();
    let mut cache_hits = 0usize;
    let mut critical_ms = 0u64;
    let mut plan_items = Vec::new();

    for id in &order {
        let a = by_id[id];
        let mut key_in = format!("{}|{}", a.id, a.command);
        let mut start_ms = 0u64;
        for d in &a.deps {
            if let Some(dg) = digests.get(d.as_str()) {
                key_in.push('|');
                key_in.push_str(dg);
            }
            if let Some(&fm) = finish_ms.get(d.as_str()) {
                start_ms = start_ms.max(fm);
            }
        }
        let key = sha256_hex(key_in.as_bytes());
        let hit = cached_keys.contains(&key);
        if hit { cache_hits += 1; }
        let dur = if hit { 0 } else { a.duration_ms.min(1_000_000_000) };
        let done = build_dag_kernel::critical_path_update(start_ms.min(1_000_000_000), dur, 0);
        critical_ms = build_dag_kernel::critical_path_update(0, done.min(1_000_000_000), critical_ms.min(2_000_000_000));
        digests.insert(id, key.clone());
        finish_ms.insert(id, done);
        plan_items.push(JsonValue::obj(vec![
            ("id", JsonValue::Str(a.id.clone())),
            ("content_key", JsonValue::Str(key[..16].to_string())),
            ("cache_hit", JsonValue::Bool(hit)),
            ("finish_ms", JsonValue::Int(done as i64)),
        ]));
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("action_count", JsonValue::Int(order.len() as i64)),
        ("cache_hits", JsonValue::Int(cache_hits as i64)),
        ("critical_path_ms", JsonValue::Int(critical_ms as i64)),
        ("plan", JsonValue::Array(plan_items)),
    ]))
}
