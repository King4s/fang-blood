use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::verified_kernel::policy_kernel;

#[derive(Debug, Clone)]
pub struct PolicyRule {
    pub id: String,
    pub effect: String, // "allow" | "deny"
    pub subject: String,
    pub action: String,
    pub resource: String,
    pub condition: Option<(String, String)>, // optional "k=v"
}

fn pattern_match(pat: &str, val: &str) -> bool {
    pat == "*" || pat == val || pat.strip_suffix('*').map(|p| val.starts_with(p)).unwrap_or(false)
}

pub fn parse_rules_json(arr: &[JsonValue]) -> Result<Vec<PolicyRule>, String> {
    if !policy_kernel::policy_rule_count_ok(arr.len() as u64) {
        return Err("policy rule count exceeds MAX_POLICY_RULES (512)".into());
    }
    let mut rules = Vec::with_capacity(arr.len());
    for (i, r) in arr.iter().enumerate() {
        let id = r.get("id").and_then(|v| v.as_str()).map(String::from).unwrap_or_else(|| format!("r{}", i));
        let effect = r.get("effect").and_then(|v| v.as_str()).unwrap_or("deny").to_ascii_lowercase();
        let subject = r.get("subject").and_then(|v| v.as_str()).unwrap_or("*").to_string();
        let action = r.get("action").and_then(|v| v.as_str()).unwrap_or("*").to_string();
        let resource = r.get("resource").and_then(|v| v.as_str()).unwrap_or("*").to_string();
        let condition = r
            .get("condition")
            .and_then(|v| v.as_str())
            .and_then(|c| c.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())));
        rules.push(PolicyRule { id, effect, subject, action, resource, condition });
    }
    Ok(rules)
}

/// Evaluates RBAC/ABAC policy with default-deny governed by `policy_kernel`.
pub fn evaluate_policy(
    rules: &[PolicyRule],
    mode: &str,
    subject: &str,
    action: &str,
    resource: &str,
    attrs: &BTreeMap<String, String>,
) -> JsonValue {
    let mut any_allow = false;
    let mut any_deny = false;
    let mut matched = Vec::new();
    for r in rules {
        if !pattern_match(&r.subject, subject)
            || !pattern_match(&r.action, action)
            || !pattern_match(&r.resource, resource)
        {
            continue;
        }
        if let Some((k, v)) = &r.condition {
            if attrs.get(k).map(|x| x.as_str()) != Some(v.as_str()) {
                continue;
            }
        }
        matched.push(JsonValue::Str(r.id.clone()));
        if r.effect == "allow" {
            any_allow = true;
        } else {
            any_deny = true;
        }
    }
    let decision_code = if mode == "allow-overrides" {
        policy_kernel::policy_allow_overrides(any_allow, any_deny)
    } else {
        policy_kernel::policy_deny_overrides(any_allow, any_deny)
    };
    let allow = decision_code == policy_kernel::POLICY_ALLOW;
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("allowed", JsonValue::Bool(allow)),
        ("decision", JsonValue::Str(if allow { "allow" } else { "deny" }.into())),
        ("mode", JsonValue::Str(mode.into())),
        ("matched_rules", JsonValue::Array(matched)),
    ])
}

/// Detects conflicting allow/deny rules targeting the same `(subject, action, resource)`.
pub fn audit_policy_conflicts(rules: &[PolicyRule]) -> JsonValue {
    let mut conflicts = Vec::new();
    for i in 0..rules.len() {
        for j in (i + 1)..rules.len() {
            let a = &rules[i];
            let b = &rules[j];
            if a.effect != b.effect
                && a.subject == b.subject
                && a.action == b.action
                && a.resource == b.resource
                && a.condition == b.condition
            {
                conflicts.push(JsonValue::obj(vec![
                    ("rule_a", JsonValue::Str(a.id.clone())),
                    ("rule_b", JsonValue::Str(b.id.clone())),
                    ("subject", JsonValue::Str(a.subject.clone())),
                    ("action", JsonValue::Str(a.action.clone())),
                    ("resource", JsonValue::Str(a.resource.clone())),
                ]));
            }
        }
    }
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("conflict_count", JsonValue::Int(conflicts.len() as i64)),
        ("conflicts", JsonValue::Array(conflicts)),
    ])
}

/// Lists all candidate subjects granted access to `(action, resource)`.
pub fn who_can_access(
    rules: &[PolicyRule],
    mode: &str,
    action: &str,
    resource: &str,
    subjects: &[&str],
) -> JsonValue {
    let empty = BTreeMap::new();
    let allowed: Vec<JsonValue> = subjects
        .iter()
        .filter(|s| {
            evaluate_policy(rules, mode, s, action, resource, &empty)
                .get("allowed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        })
        .map(|s| JsonValue::Str((*s).to_string()))
        .collect();
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("action", JsonValue::Str(action.into())),
        ("resource", JsonValue::Str(resource.into())),
        ("allowed_subjects", JsonValue::Array(allowed)),
    ])
}
