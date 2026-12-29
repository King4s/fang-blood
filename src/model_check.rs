use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use fang::interp::{eval_call, Value};
use fang::json::JsonValue;

use crate::verified_kernel::{self, bfs_parent};

#[derive(Debug, Clone)]
pub struct ModelCheckConfig {
    pub init_fn: String,
    pub step_fn: String,
    pub invariant_fn: String,
    pub actions: Vec<i128>,
    pub max_states: u64,
    pub max_depth: u64,
    pub check_deadlocks: bool,
    pub terminal_fn: Option<String>,
    pub eventually_fn: Option<String>,
    pub action_names: Vec<String>,
    pub emit_mermaid: bool,
    pub extra_invariants: Vec<String>,
    pub leads_to: Option<(String, String)>,
    pub emit_html_path: Option<std::path::PathBuf>,
}

impl ModelCheckConfig {
    pub fn basic(
        init_fn: String,
        step_fn: String,
        invariant_fn: String,
        actions: Vec<i128>,
        max_states: u64,
        max_depth: u64,
    ) -> Self {
        Self {
            init_fn,
            step_fn,
            invariant_fn,
            actions,
            max_states,
            max_depth,
            check_deadlocks: false,
            terminal_fn: None,
            eventually_fn: None,
            action_names: Vec::new(),
            emit_mermaid: false,
            extra_invariants: Vec::new(),
            leads_to: None,
            emit_html_path: None,
        }
    }
}

#[derive(Debug, Clone)]
struct Transition {
    state: String,
    action: i128,
    next_state: String,
}

/// Deterministic canonical key for any Fang runtime value (`Int`, `Bool`, `Str`,
/// `Unit`, `Array`, `Struct` with sorted fields, `Enum` recursively).
pub fn canonical_value_key(val: &Value) -> String {
    match val {
        Value::Int(n) => format!("i:{}", n),
        Value::Float(f) => format!("f:{:016x}", f.to_bits()),
        Value::Bool(b) => if *b { "b:1".into() } else { "b:0".into() },
        Value::Str(s) => format!("s:{}:{}", s.len(), s),
        Value::Unit => "u".into(),
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_value_key).collect();
            format!("a:[{}]", inner.join(","))
        }
        Value::Struct(fields) => {
            let mut keys: Vec<&String> = fields.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}={}", k, canonical_value_key(&fields[k])))
                .collect();
            format!("st:{{{}}}", inner.join(","))
        }
        Value::Enum {
            enum_name,
            variant,
            payload,
        } => match payload {
            Some(p) => format!("e:{}::{}({})", enum_name, variant, canonical_value_key(p)),
            None => format!("e:{}::{}", enum_name, variant),
        },
    }
}

fn value_as_bool(val: &Value, ctx: &str) -> Result<bool, String> {
    match val {
        Value::Bool(b) => Ok(*b),
        other => Err(format!("{} must return bool, got {:?}", ctx, other)),
    }
}

fn action_label(action: i128, actions: &[i128], names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    actions
        .iter()
        .position(|a| *a == action)
        .and_then(|idx| names.get(idx))
        .cloned()
}

fn reconstruct_trace(
    target: &str,
    init_key: &str,
    parent: &BTreeMap<String, (String, i128)>,
    max_depth: u64,
) -> Vec<Transition> {
    let mut rev = Vec::new();
    let mut cur = target.to_string();
    let mut steps: u64 = 0;
    let cap = max_depth.min(bfs_parent::MAX_TRACE_LEN);
    while cur != init_key && bfs_parent::trace_can_step(steps, cap) {
        let Some((prev, action)) = parent.get(&cur) else {
            break;
        };
        rev.push(Transition {
            state: prev.clone(),
            action: *action,
            next_state: cur.clone(),
        });
        cur = prev.clone();
        steps = bfs_parent::trace_next_step(steps, cap);
    }
    rev.reverse();
    rev
}

fn trace_to_json(trace: &[Transition], actions: &[i128], names: &[String]) -> JsonValue {
    JsonValue::Array(
        trace
            .iter()
            .map(|t| {
                let mut fields = vec![
                    ("state", JsonValue::Str(t.state.clone())),
                    ("action", JsonValue::Str(t.action.to_string())),
                    ("next_state", JsonValue::Str(t.next_state.clone())),
                ];
                if let Some(lbl) = action_label(t.action, actions, names) {
                    fields.push(("action_label", JsonValue::Str(lbl)));
                }
                JsonValue::obj(fields)
            })
            .collect(),
    )
}

fn write_html_state_graph(
    path: &Path,
    init_key: &str,
    edges: &[(String, i128, String)],
    bad_trace: &[Transition],
    actions: &[i128],
    names: &[String],
) {
    let mut nodes: Vec<String> = vec![init_key.to_string()];
    for (s, _, d) in edges.iter().take(64) {
        if !nodes.contains(s) { nodes.push(s.clone()); }
        if !nodes.contains(d) { nodes.push(d.clone()); }
    }
    let bad_nodes: BTreeSet<String> = bad_trace
        .iter()
        .flat_map(|t| [t.state.clone(), t.next_state.clone()])
        .collect();
    let n = nodes.len().max(1);
    let cx = 260.0f64;
    let cy = 200.0f64;
    let r = if n == 1 { 0.0 } else { 145.0 };
    let mut pos: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    for (i, k) in nodes.iter().enumerate() {
        let ang = (i as f64) * std::f64::consts::TAU / (n as f64);
        pos.insert(k.clone(), (cx + r * ang.cos(), cy + r * ang.sin()));
    }
    let mut svg = String::from("<svg viewBox='0 0 520 400' width='100%' height='400' style='background:#0f172a;border-radius:10px'>");
    for (s, act, d) in edges.iter().take(128) {
        if let (Some(&(x1, y1)), Some(&(x2, y2))) = (pos.get(s), pos.get(d)) {
            let is_bad = bad_trace.iter().any(|t| t.state == *s && t.next_state == *d && t.action == *act);
            let col = if is_bad { "#ef4444" } else { "#64748b" };
            let lbl = action_label(*act, actions, names).unwrap_or_else(|| act.to_string());
            svg.push_str(&format!("<line x1='{:.1}' y1='{:.1}' x2='{:.1}' y2='{:.1}' stroke='{}' stroke-width='2'/><text x='{:.1}' y='{:.1}' fill='#cbd5e1' font-size='10'>{}</text>", x1, y1, x2, y2, col, (x1 + x2) / 2.0, (y1 + y2) / 2.0, lbl));
        }
    }
    for (i, k) in nodes.iter().enumerate() {
        let (x, y) = pos[k];
        let fill = if bad_nodes.contains(k) { "#dc2626" } else if k == init_key { "#22c55e" } else { "#3b82f6" };
        let esc = k.replace('\'', "");
        svg.push_str(&format!("<circle cx='{:.1}' cy='{:.1}' r='20' fill='{}' onclick=\"document.getElementById('info').textContent='{}'\" style='cursor:pointer'/><text x='{:.1}' y='{:.1}' fill='white' font-size='11' text-anchor='middle'>S{}</text>", x, y, fill, esc, x, y + 4.0, i));
    }
    svg.push_str("</svg>");
    let html = format!("<!doctype html><html><head><meta charset='utf-8'><title>fang-blood State Graph</title></head><body style='font-family:system-ui;background:#020617;color:#e2e8f0;padding:24px'><h2>fang-blood Interactive State Graph</h2>{}<pre id='info' style='background:#0f172a;padding:12px;border-radius:8px'>Click any node to inspect its canonical state key.</pre></body></html>", svg);
    let _ = std::fs::write(path, html);
}

fn render_mermaid_graph(
    init_key: &str,
    edges: &[(String, i128, String)],
    actions: &[i128],
    names: &[String],
) -> String {
    let mut ids: BTreeMap<String, String> = BTreeMap::new();
    let mut next_id = |key: &str| -> String {
        if let Some(existing) = ids.get(key) {
            return existing.clone();
        }
        let id = format!("S{}", ids.len());
        ids.insert(key.to_string(), id.clone());
        id
    };
    let init_id = next_id(init_key);
    let mut lines = vec![
        "stateDiagram-v2".to_string(),
        format!("    [*] --> {}", init_id),
    ];
    for (src, act, dst) in edges.iter().take(256) {
        let s_id = next_id(src);
        let d_id = next_id(dst);
        let lbl = action_label(*act, actions, names).unwrap_or_else(|| act.to_string());
        lines.push(format!("    {} --> {} : {}", s_id, d_id, lbl.replace(':', "_")));
    }
    for (raw, id) in &ids {
        let clean = raw.replace('"', "'");
        lines.push(format!("    {} : {}", id, clean));
    }
    lines.join("\n")
}

/// Blood `pkg/verify`-style bounded BFS finite-state model checker supporting
/// arbitrary `Int`/`Struct`/`Enum`/`Array` Fang states, parent-pointer trace
/// reconstruction, deadlock detection, and `eventually` liveness checking via reverse BFS.
pub fn run_model_check(file: &Path, cfg: &ModelCheckConfig) -> Result<(bool, JsonValue), String> {
    if cfg.actions.is_empty() {
        return Err("model-check requires at least one action".into());
    }
    let max_states = cfg.max_states.clamp(1, verified_kernel::MAX_MODEL_STATES);
    let max_depth = cfg.max_depth.min(verified_kernel::MAX_MODEL_DEPTH);

    let (_files, checked) = fang::check_file(file).map_err(|(_, diags)| {
        diags
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    })?;

    let init_val = eval_call(&checked, &cfg.init_fn, Vec::new())
        .map_err(|e| format!("init function '{}' failed: {}", cfg.init_fn, e))?;
    let init_key = canonical_value_key(&init_val);

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut state_vals: BTreeMap<String, Value> = BTreeMap::new();
    let mut parent: BTreeMap<String, (String, i128)> = BTreeMap::new();
    let mut reverse_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut mermaid_edges: Vec<(String, i128, String)> = Vec::new();
    let mut queue: VecDeque<(Value, String, u64)> = VecDeque::new();
    let mut visited_count: u64 = 0;
    let mut transitions_explored: u64 = 0;
    let mut max_depth_reached: u64 = 0;
    let mut budget_hit = false;

    if !verified_kernel::mc_can_explore(visited_count, max_states, 0, max_depth) {
        return Err("model-check budget refused initial state".into());
    }
    visited.insert(init_key.clone());
    state_vals.insert(init_key.clone(), init_val.clone());
    visited_count = verified_kernel::mc_record_visit(visited_count, max_states);
    queue.push_back((init_val, init_key.clone(), 0));

    let maybe_add_mermaid = |fields: &mut Vec<(&str, JsonValue)>, edges: &[(String, i128, String)]| {
        if cfg.emit_mermaid {
            fields.push((
                "mermaid",
                JsonValue::Str(render_mermaid_graph(&init_key, edges, &cfg.actions, &cfg.action_names)),
            ));
        }
    };

    while let Some((state, state_key, depth)) = queue.pop_front() {
        if depth > max_depth_reached {
            max_depth_reached = depth;
        }
        let inv_val = eval_call(&checked, &cfg.invariant_fn, vec![state.clone()])
            .map_err(|e| format!("invariant '{}' failed at {}: {}", cfg.invariant_fn, state_key, e))?;
        let mut violated_inv_name: Option<String> = if !value_as_bool(&inv_val, &cfg.invariant_fn)? {
            Some(cfg.invariant_fn.clone())
        } else {
            None
        };
        if violated_inv_name.is_none() {
            for ex in &cfg.extra_invariants {
                let ev = eval_call(&checked, ex, vec![state.clone()])
                    .map_err(|e| format!("extra invariant '{}' failed at {}: {}", ex, state_key, e))?;
                if !value_as_bool(&ev, ex)? {
                    violated_inv_name = Some(ex.clone());
                    break;
                }
            }
        }
        if let Some(inv_name) = violated_inv_name {
            let trace = reconstruct_trace(&state_key, &init_key, &parent, max_depth);
            if let Some(hp) = &cfg.emit_html_path {
                write_html_state_graph(hp, &init_key, &mermaid_edges, &trace, &cfg.actions, &cfg.action_names);
            }
            let mut fields = vec![
                ("ok", JsonValue::Bool(false)),
                ("status", JsonValue::Str("invariant_violated".into())),
                ("violated_invariant", JsonValue::Str(inv_name)),
                ("violated_state", JsonValue::Str(state_key)),
                ("states_explored", JsonValue::Int(visited_count as i64)),
                ("transitions_explored", JsonValue::Int(transitions_explored as i64)),
                ("max_depth_reached", JsonValue::Int(max_depth_reached as i64)),
                ("exhausted", JsonValue::Bool(false)),
                ("trace", trace_to_json(&trace, &cfg.actions, &cfg.action_names)),
            ];
            maybe_add_mermaid(&mut fields, &mermaid_edges);
            return Ok((false, JsonValue::obj(fields)));
        }

        if depth >= max_depth {
            continue;
        }
        let next_depth = verified_kernel::mc_next_depth(depth, max_depth);
        let mut made_progress = false;

        for &action in &cfg.actions {
            if !bfs_parent::graph_edge_budget_ok(transitions_explored, bfs_parent::MAX_MODEL_EDGES) {
                budget_hit = true;
                break;
            }
            let next_val = eval_call(
                &checked,
                &cfg.step_fn,
                vec![state.clone(), Value::Int(action)],
            )
            .map_err(|e| {
                format!(
                    "step '{}' failed at {} action {}: {}",
                    cfg.step_fn, state_key, action, e
                )
            })?;
            transitions_explored += 1;
            let next_key = canonical_value_key(&next_val);
            if next_key != state_key {
                made_progress = true;
            }
            reverse_edges
                .entry(next_key.clone())
                .or_default()
                .push(state_key.clone());
            if (cfg.emit_mermaid || cfg.emit_html_path.is_some()) && mermaid_edges.len() < 256 {
                mermaid_edges.push((state_key.clone(), action, next_key.clone()));
            }

            if visited.contains(&next_key) {
                continue;
            }
            if !verified_kernel::mc_can_explore(visited_count, max_states, next_depth, max_depth) {
                budget_hit = true;
                break;
            }
            visited.insert(next_key.clone());
            state_vals.insert(next_key.clone(), next_val.clone());
            parent.insert(next_key.clone(), (state_key.clone(), action));
            visited_count = verified_kernel::mc_record_visit(visited_count, max_states);
            queue.push_back((next_val, next_key, next_depth));
        }

        if cfg.check_deadlocks && !made_progress {
            let is_terminal = match &cfg.terminal_fn {
                Some(tfn) => {
                    let tv = eval_call(&checked, tfn, vec![state.clone()])?;
                    value_as_bool(&tv, tfn)?
                }
                None => false,
            };
            if !is_terminal {
                let trace = reconstruct_trace(&state_key, &init_key, &parent, max_depth);
                let mut fields = vec![
                    ("ok", JsonValue::Bool(false)),
                    ("status", JsonValue::Str("deadlock".into())),
                    ("deadlocked_state", JsonValue::Str(state_key)),
                    ("states_explored", JsonValue::Int(visited_count as i64)),
                    ("transitions_explored", JsonValue::Int(transitions_explored as i64)),
                    ("max_depth_reached", JsonValue::Int(max_depth_reached as i64)),
                    ("exhausted", JsonValue::Bool(false)),
                    ("trace", trace_to_json(&trace, &cfg.actions, &cfg.action_names)),
                ];
                maybe_add_mermaid(&mut fields, &mermaid_edges);
                return Ok((false, JsonValue::obj(fields)));
            }
        }

        if budget_hit {
            break;
        }
    }

    if let Some(ev_fn) = &cfg.eventually_fn {
        let mut can_reach_goal: BTreeSet<String> = BTreeSet::new();
        let mut rq: VecDeque<String> = VecDeque::new();
        for (k, v) in &state_vals {
            let res = eval_call(&checked, ev_fn, vec![v.clone()])
                .map_err(|e| format!("eventually '{}' failed at {}: {}", ev_fn, k, e))?;
            if value_as_bool(&res, ev_fn)? {
                can_reach_goal.insert(k.clone());
                rq.push_back(k.clone());
            }
        }
        while let Some(cur) = rq.pop_front() {
            if let Some(preds) = reverse_edges.get(&cur) {
                for p in preds {
                    if can_reach_goal.insert(p.clone()) {
                        rq.push_back(p.clone());
                    }
                }
            }
        }
        for k in &visited {
            if !can_reach_goal.contains(k) {
                let tr = reconstruct_trace(k, &init_key, &parent, max_depth);
                let mut fields = vec![
                    ("ok", JsonValue::Bool(false)),
                    ("status", JsonValue::Str("liveness_violated".into())),
                    ("trapped_state", JsonValue::Str(k.clone())),
                    ("states_explored", JsonValue::Int(visited_count as i64)),
                    ("transitions_explored", JsonValue::Int(transitions_explored as i64)),
                    ("max_depth_reached", JsonValue::Int(max_depth_reached as i64)),
                    ("exhausted", JsonValue::Bool(!budget_hit)),
                    ("trace", trace_to_json(&tr, &cfg.actions, &cfg.action_names)),
                ];
                maybe_add_mermaid(&mut fields, &mermaid_edges);
                return Ok((false, JsonValue::obj(fields)));
            }
        }
    }

    if let Some((p_fn, q_fn)) = &cfg.leads_to {
        let mut can_reach_q: BTreeSet<String> = BTreeSet::new();
        let mut rq: VecDeque<String> = VecDeque::new();
        for (k, v) in &state_vals {
            let res = eval_call(&checked, q_fn, vec![v.clone()])
                .map_err(|e| format!("leads_to Q '{}' failed at {}: {}", q_fn, k, e))?;
            if value_as_bool(&res, q_fn)? {
                can_reach_q.insert(k.clone());
                rq.push_back(k.clone());
            }
        }
        while let Some(cur) = rq.pop_front() {
            if let Some(preds) = reverse_edges.get(&cur) {
                for p in preds {
                    if can_reach_q.insert(p.clone()) {
                        rq.push_back(p.clone());
                    }
                }
            }
        }
        for (k, v) in &state_vals {
            let res = eval_call(&checked, p_fn, vec![v.clone()])
                .map_err(|e| format!("leads_to P '{}' failed at {}: {}", p_fn, k, e))?;
            if value_as_bool(&res, p_fn)? && !can_reach_q.contains(k) {
                let tr = reconstruct_trace(k, &init_key, &parent, max_depth);
                if let Some(hp) = &cfg.emit_html_path {
                    write_html_state_graph(hp, &init_key, &mermaid_edges, &tr, &cfg.actions, &cfg.action_names);
                }
                let mut fields = vec![
                    ("ok", JsonValue::Bool(false)),
                    ("status", JsonValue::Str("leads_to_violated".into())),
                    ("leads_to", JsonValue::Str(format!("{} ~> {}", p_fn, q_fn))),
                    ("p_state", JsonValue::Str(k.clone())),
                    ("states_explored", JsonValue::Int(visited_count as i64)),
                    ("transitions_explored", JsonValue::Int(transitions_explored as i64)),
                    ("max_depth_reached", JsonValue::Int(max_depth_reached as i64)),
                    ("exhausted", JsonValue::Bool(!budget_hit)),
                    ("trace", trace_to_json(&tr, &cfg.actions, &cfg.action_names)),
                ];
                maybe_add_mermaid(&mut fields, &mermaid_edges);
                return Ok((false, JsonValue::obj(fields)));
            }
        }
    }

    if let Some(hp) = &cfg.emit_html_path {
        write_html_state_graph(hp, &init_key, &mermaid_edges, &[], &cfg.actions, &cfg.action_names);
    }

    let mut fields = vec![
        ("ok", JsonValue::Bool(true)),
        (
            "status",
            JsonValue::Str(if budget_hit { "budget_reached" } else { "verified" }.into()),
        ),
        ("states_explored", JsonValue::Int(visited_count as i64)),
        ("transitions_explored", JsonValue::Int(transitions_explored as i64)),
        ("max_depth_reached", JsonValue::Int(max_depth_reached as i64)),
        ("exhausted", JsonValue::Bool(!budget_hit)),
        ("trace", JsonValue::Array(Vec::new())),
    ];
    maybe_add_mermaid(&mut fields, &mermaid_edges);
    Ok((true, JsonValue::obj(fields)))
}
