use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::verified_kernel::workflow_kernel;

fn eval_guard(guard: &str, ctx: &BTreeMap<String, i64>) -> bool {
    let g = guard.trim();
    if g.is_empty() || g == "true" {
        return true;
    }
    if g == "false" {
        return false;
    }
    for op in [">=", "<=", "==", "!=", ">", "<"] {
        if let Some((lhs, rhs)) = g.split_once(op) {
            let lv = lhs.trim().parse::<i64>().ok().or_else(|| ctx.get(lhs.trim()).copied()).unwrap_or(0);
            let rv = rhs.trim().parse::<i64>().ok().or_else(|| ctx.get(rhs.trim()).copied()).unwrap_or(0);
            return match op {
                ">=" => lv >= rv,
                "<=" => lv <= rv,
                "==" => lv == rv,
                "!=" => lv != rv,
                ">" => lv > rv,
                "<" => lv < rv,
                _ => false,
            };
        }
    }
    false
}

/// Renders a workflow/saga JSON specification as a Mermaid `flowchart LR` diagram.
pub fn workflow_to_mermaid(spec: &JsonValue) -> String {
    let mut out = String::from("flowchart LR\n");
    if let Some(JsonValue::Array(steps)) = spec.get("steps") {
        let mut prev: Option<String> = None;
        for (i, s) in steps.iter().enumerate() {
            let id = s.get("id").and_then(|v| v.as_str()).unwrap_or("step");
            let node = format!("S{}", i);
            out.push_str(&format!("  {}[\"{}\"]\n", node, id));
            if let Some(p) = &prev {
                out.push_str(&format!("  {} --> {}\n", p, node));
            }
            if let Some(comp) = s.get("compensate").and_then(|v| v.as_str()).filter(|c| !c.is_empty()) {
                out.push_str(&format!("  {} -.-> C{}[\"{}\"]\n", node, i, comp));
            }
            prev = Some(node);
        }
    }
    out
}

/// Executes a workflow/saga specification with guards, bounded retries, and LIFO
/// compensation rollback governed by `workflow_kernel`.
pub fn run_workflow_json(spec: &JsonValue) -> Result<(bool, JsonValue), String> {
    let name = spec.get("name").and_then(|v| v.as_str()).unwrap_or("workflow");
    let mut ctx: BTreeMap<String, i64> = BTreeMap::new();
    if let Some(JsonValue::Object(pairs)) = spec.get("context") {
        for (k, v) in pairs {
            if let JsonValue::Int(n) = v {
                ctx.insert(k.clone(), *n);
            }
        }
    }
    let steps = match spec.get("steps") {
        Some(JsonValue::Array(arr)) => arr,
        _ => return Err("workflow spec missing 'steps' array".into()),
    };
    if !workflow_kernel::wf_step_ok(steps.len() as u64) && steps.len() > 256 {
        return Err("workflow exceeds MAX_WF_STEPS (256)".into());
    }

    let mut completed: Vec<(String, Option<String>)> = Vec::new();
    let mut trace: Vec<JsonValue> = Vec::new();
    let mut compensated: Vec<String> = Vec::new();
    let mut failed_step: Option<String> = None;

    for (idx, step) in steps.iter().enumerate() {
        if !workflow_kernel::wf_step_ok(idx as u64) {
            return Err("workflow step index out of bounds".into());
        }
        let id = step.get("id").and_then(|v| v.as_str()).unwrap_or("step").to_string();
        let guard = step.get("guard").and_then(|v| v.as_str()).unwrap_or("");
        let max_retries = match step.get("max_retries") {
            Some(JsonValue::Int(n)) if *n >= 0 => (*n as u64).min(workflow_kernel::MAX_WF_RETRIES),
            _ => 0,
        };
        let fail_attempts = match step.get("fail_attempts") {
            Some(JsonValue::Int(n)) if *n >= 0 => *n as u64,
            _ => 0,
        };
        let comp = step.get("compensate").and_then(|v| v.as_str()).map(String::from);

        if !eval_guard(guard, &ctx) {
            trace.push(JsonValue::obj(vec![
                ("step", JsonValue::Str(id.clone())),
                ("event", JsonValue::Str("guard_rejected".into())),
            ]));
            failed_step = Some(id);
            break;
        }

        let mut attempt = 0u64;
        let mut succeeded = false;
        loop {
            if attempt >= fail_attempts {
                trace.push(JsonValue::obj(vec![
                    ("step", JsonValue::Str(id.clone())),
                    ("event", JsonValue::Str("ok".into())),
                    ("attempt", JsonValue::Int((attempt + 1) as i64)),
                ]));
                succeeded = true;
                break;
            }
            trace.push(JsonValue::obj(vec![
                ("step", JsonValue::Str(id.clone())),
                ("event", JsonValue::Str("retry_fail".into())),
                ("attempt", JsonValue::Int((attempt + 1) as i64)),
            ]));
            if workflow_kernel::wf_can_retry(attempt, max_retries) {
                attempt = workflow_kernel::wf_next_attempt(attempt, max_retries);
            } else {
                break;
            }
        }

        if succeeded {
            completed.push((id, comp));
        } else {
            failed_step = Some(id);
            break;
        }
    }

    let ok = failed_step.is_none();
    if !ok {
        let total_done = completed.len() as u64;
        let mut done_comp = 0u64;
        while workflow_kernel::wf_comp_remaining(total_done, done_comp) > 0 {
            if let Some((sid, Some(comp_name))) = completed.pop() {
                compensated.push(comp_name.clone());
                trace.push(JsonValue::obj(vec![
                    ("step", JsonValue::Str(sid)),
                    ("event", JsonValue::Str("compensated".into())),
                    ("handler", JsonValue::Str(comp_name)),
                ]));
            }
            done_comp += 1;
        }
    }

    Ok((
        ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(ok)),
            ("workflow", JsonValue::Str(name.into())),
            ("status", JsonValue::Str(if ok { "completed" } else { "rolled_back" }.into())),
            ("failed_step", failed_step.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
            ("compensated", JsonValue::Array(compensated.into_iter().map(JsonValue::Str).collect())),
            ("trace", JsonValue::Array(trace)),
            ("mermaid", JsonValue::Str(workflow_to_mermaid(spec))),
        ]),
    ))
}
