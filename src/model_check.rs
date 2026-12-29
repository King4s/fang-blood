use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use fang::interp::{eval_call, Value};
use fang::json::JsonValue;

use crate::verified_kernel;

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

fn trace_to_json(trace: &[Transition]) -> JsonValue {
    JsonValue::Array(
        trace
            .iter()
            .map(|t| {
                JsonValue::obj(vec![
                    ("state", JsonValue::Str(t.state.clone())),
                    ("action", JsonValue::Str(t.action.to_string())),
                    ("next_state", JsonValue::Str(t.next_state.clone())),
                ])
            })
            .collect(),
    )
}

/// Blood `pkg/verify`-style bounded BFS finite-state model checker supporting
/// arbitrary `Int`/`Struct`/`Enum`/`Array` Fang states, deadlock detection, and
/// `eventually` liveness checking via reverse BFS.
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
    let mut state_traces: BTreeMap<String, Vec<Transition>> = BTreeMap::new();
    let mut reverse_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut queue: VecDeque<(Value, String, u64, Vec<Transition>)> = VecDeque::new();
    let mut visited_count: u64 = 0;
    let mut max_depth_reached: u64 = 0;
    let mut budget_hit = false;

    if !verified_kernel::mc_can_explore(visited_count, max_states, 0, max_depth) {
        return Err("model-check budget refused initial state".into());
    }
    visited.insert(init_key.clone());
    state_vals.insert(init_key.clone(), init_val.clone());
    state_traces.insert(init_key.clone(), Vec::new());
    visited_count = verified_kernel::mc_record_visit(visited_count, max_states);
    queue.push_back((init_val, init_key, 0, Vec::new()));

    while let Some((state, state_key, depth, trace)) = queue.pop_front() {
        if depth > max_depth_reached {
            max_depth_reached = depth;
        }
        let inv_val = eval_call(&checked, &cfg.invariant_fn, vec![state.clone()])
            .map_err(|e| format!("invariant '{}' failed at {}: {}", cfg.invariant_fn, state_key, e))?;
        if !value_as_bool(&inv_val, &cfg.invariant_fn)? {
            return Ok((
                false,
                JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(false)),
                    ("status", JsonValue::Str("invariant_violated".into())),
                    ("violated_state", JsonValue::Str(state_key)),
                    ("states_explored", JsonValue::Int(visited_count as i64)),
                    ("max_depth_reached", JsonValue::Int(max_depth_reached as i64)),
                    ("exhausted", JsonValue::Bool(false)),
                    ("trace", trace_to_json(&trace)),
                ]),
            ));
        }

        if depth >= max_depth {
            continue;
        }
        let next_depth = verified_kernel::mc_next_depth(depth, max_depth);
        let mut made_progress = false;

        for &action in &cfg.actions {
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
            let next_key = canonical_value_key(&next_val);
            if next_key != state_key {
                made_progress = true;
            }
            reverse_edges
                .entry(next_key.clone())
                .or_default()
                .push(state_key.clone());

            if visited.contains(&next_key) {
                continue;
            }
            if !verified_kernel::mc_can_explore(visited_count, max_states, next_depth, max_depth) {
                budget_hit = true;
                break;
            }
            visited.insert(next_key.clone());
            state_vals.insert(next_key.clone(), next_val.clone());
            let mut next_trace = trace.clone();
            next_trace.push(Transition {
                state: state_key.clone(),
                action,
                next_state: next_key.clone(),
            });
            state_traces.insert(next_key.clone(), next_trace.clone());
            visited_count = verified_kernel::mc_record_visit(visited_count, max_states);
            queue.push_back((next_val, next_key, next_depth, next_trace));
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
                return Ok((
                    false,
                    JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(false)),
                        ("status", JsonValue::Str("deadlock".into())),
                        ("deadlocked_state", JsonValue::Str(state_key)),
                        ("states_explored", JsonValue::Int(visited_count as i64)),
                        ("max_depth_reached", JsonValue::Int(max_depth_reached as i64)),
                        ("exhausted", JsonValue::Bool(false)),
                        ("trace", trace_to_json(&trace)),
                    ]),
                ));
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
                let tr = state_traces.get(k).cloned().unwrap_or_default();
                return Ok((
                    false,
                    JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(false)),
                        ("status", JsonValue::Str("liveness_violated".into())),
                        ("trapped_state", JsonValue::Str(k.clone())),
                        ("states_explored", JsonValue::Int(visited_count as i64)),
                        ("max_depth_reached", JsonValue::Int(max_depth_reached as i64)),
                        ("exhausted", JsonValue::Bool(!budget_hit)),
                        ("trace", trace_to_json(&tr)),
                    ]),
                ));
            }
        }
    }

    Ok((
        true,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            (
                "status",
                JsonValue::Str(if budget_hit { "budget_reached" } else { "verified" }.into()),
            ),
            ("states_explored", JsonValue::Int(visited_count as i64)),
            ("max_depth_reached", JsonValue::Int(max_depth_reached as i64)),
            ("exhausted", JsonValue::Bool(!budget_hit)),
            ("trace", JsonValue::Array(Vec::new())),
        ]),
    ))
}
