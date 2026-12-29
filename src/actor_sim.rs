use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use fang::interp::{eval_call, Value};
use fang::json::{parse_json, JsonValue};

use crate::verified_kernel::actor_router;

#[derive(Debug, Clone)]
struct RingMailbox {
    buf: Vec<Option<i64>>,
    head: u64,
    tail: u64,
    len: u64,
    cap: u64,
}

impl RingMailbox {
    fn new(cap: u64) -> Self {
        let cap = cap.clamp(1, actor_router::MAX_MAILBOX_CAP);
        Self {
            buf: vec![None; cap as usize],
            head: 0,
            tail: 0,
            len: 0,
            cap,
        }
    }

    fn enqueue(&mut self, msg: i64) -> bool {
        if !actor_router::mailbox_can_enqueue(self.len, self.cap) {
            return false;
        }
        self.buf[self.tail as usize] = Some(msg);
        self.tail = actor_router::mailbox_enqueue_tail(self.tail, self.cap);
        self.len += 1;
        true
    }

    fn dequeue(&mut self) -> Option<i64> {
        if self.len == 0 {
            return None;
        }
        let msg = self.buf[self.head as usize].take();
        self.head = actor_router::mailbox_dequeue_head(self.head, self.cap);
        self.len -= 1;
        msg
    }
}

#[derive(Debug, Clone)]
struct Actor {
    name: String,
    mailbox: RingMailbox,
    state: i64,
    delivered: u64,
    dead_letters: u64,
    handler_fn: Option<String>,
}

/// Runs a deterministic bounded-mailbox actor simulation governed by the
/// formally verified `actor_router` kernel.
pub fn run_actor_scenario_file(
    scenario_path: &Path,
    fg_path: Option<&Path>,
) -> Result<(bool, JsonValue), String> {
    let raw = fs::read_to_string(scenario_path)
        .map_err(|e| format!("failed to read '{}': {}", scenario_path.display(), e))?;
    let parsed = parse_json(&raw)?;
    let checked = match fg_path {
        Some(p) => Some(
            fang::check_file(p)
                .map_err(|(_, diags)| diags.iter().map(|d| d.message.clone()).collect::<Vec<_>>().join("; "))?
                .1,
        ),
        None => None,
    };
    run_actor_scenario(&parsed, checked.as_ref())
}

pub fn run_actor_scenario(
    scenario: &JsonValue,
    checked: Option<&fang::ast::CheckedProgram>,
) -> Result<(bool, JsonValue), String> {
    let mut actors: Vec<Actor> = Vec::new();
    let mut index_by_name: BTreeMap<String, usize> = BTreeMap::new();

    if let Some(JsonValue::Array(arr)) = scenario.get("actors") {
        for a in arr {
            let name = a.get("name").and_then(|v| v.as_str()).ok_or("actor missing name")?.to_string();
            let cap = match a.get("mailbox_cap") { Some(JsonValue::Int(n)) if *n > 0 => *n as u64, _ => 8 };
            let init_state = match a.get("init_state") { Some(JsonValue::Int(n)) => *n, _ => 0 };
            let handler_fn = a.get("handler_fn").and_then(|v| v.as_str()).map(String::from);
            index_by_name.insert(name.clone(), actors.len());
            actors.push(Actor {
                name,
                mailbox: RingMailbox::new(cap),
                state: init_state,
                delivered: 0,
                dead_letters: 0,
                handler_fn,
            });
        }
    }
    if actors.is_empty() {
        return Err("actor scenario requires at least one actor".into());
    }

    let mut total_enqueued = 0u64;
    let mut total_dead_letters = 0u64;
    if let Some(JsonValue::Array(msgs)) = scenario.get("messages") {
        for m in msgs {
            let to = m.get("to").and_then(|v| v.as_str()).ok_or("message missing 'to'")?;
            let val = match m.get("value") { Some(JsonValue::Int(n)) => *n, _ => 0 };
            let idx = *index_by_name.get(to).ok_or_else(|| format!("unknown actor '{}'", to))?;
            if actors[idx].mailbox.enqueue(val) {
                total_enqueued += 1;
            } else {
                actors[idx].dead_letters += 1;
                total_dead_letters += 1;
            }
        }
    }

    let max_ticks = match scenario.get("max_ticks") { Some(JsonValue::Int(n)) if *n > 0 => *n as u64, _ => 256 };
    let actor_count = (actors.len() as u64).min(256);
    let mut turn: u64 = 0;
    let mut total_delivered = 0u64;
    let mut idle_streak = 0u64;

    for _ in 0..max_ticks {
        let idx = turn as usize;
        if let Some(msg) = actors[idx].mailbox.dequeue() {
            idle_streak = 0;
            let new_state = match (&actors[idx].handler_fn, checked) {
                (Some(hfn), Some(prog)) => {
                    match eval_call(prog, hfn, vec![Value::Int(actors[idx].state as i128), Value::Int(msg as i128)])? {
                        Value::Int(n) => n as i64,
                        _ => actors[idx].state + msg,
                    }
                }
                _ => actors[idx].state + msg,
            };
            actors[idx].state = new_state;
            actors[idx].delivered += 1;
            total_delivered += 1;
        } else {
            idle_streak += 1;
            if idle_streak >= actor_count {
                break;
            }
        }
        turn = actor_router::actor_next_turn(turn, actor_count);
    }

    let mut ok = true;
    if let Some(JsonValue::Int(exp_del)) = scenario.get("expect_delivered") {
        ok &= total_delivered as i64 == *exp_del;
    }
    if let Some(JsonValue::Int(exp_dl)) = scenario.get("expect_dead_letters") {
        ok &= total_dead_letters as i64 == *exp_dl;
    }

    let actor_summaries: Vec<JsonValue> = actors
        .iter()
        .map(|a| {
            JsonValue::obj(vec![
                ("name", JsonValue::Str(a.name.clone())),
                ("state", JsonValue::Int(a.state)),
                ("delivered", JsonValue::Int(a.delivered as i64)),
                ("dead_letters", JsonValue::Int(a.dead_letters as i64)),
            ])
        })
        .collect();

    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("total_enqueued", JsonValue::Int(total_enqueued as i64)),
            ("total_delivered", JsonValue::Int(total_delivered as i64)),
            ("total_dead_letters", JsonValue::Int(total_dead_letters as i64)),
            ("actors", JsonValue::Array(actor_summaries)),
        ]),
    ))
}
