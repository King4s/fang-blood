use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::crypto_merkle::sha256_bytes;
use crate::verified_kernel::flags_kernel;

#[derive(Debug, Clone)]
pub struct FeatureFlag {
    pub key: String,
    pub pct_bps: u64, // 0..=10000
    pub kill_switch: bool,
    pub allow_users: Vec<String>,
    pub require_attr: Option<(String, String)>,
}

/// Computes deterministic bucket `0..10000` for `(flag_key, user_id)` via SHA-256 + `flags_kernel`.
pub fn flag_bucket(flag_key: &str, user_id: &str) -> u64 {
    let digest = sha256_bytes(format!("{}:{}", flag_key, user_id).as_bytes());
    let raw = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3],
        digest[4], digest[5], digest[6], digest[7],
    ]);
    flags_kernel::bucket_from_hash(raw)
}

/// Evaluates a feature flag with kill-switch, targeting allowlist, ABAC attribute rule, and BPS rollout.
pub fn evaluate_flag(flag: &FeatureFlag, user_id: &str, attrs: &BTreeMap<String, String>) -> JsonValue {
    let bucket = flag_bucket(&flag.key, user_id);
    if flag.kill_switch {
        return JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("flag", JsonValue::Str(flag.key.clone())),
            ("enabled", JsonValue::Bool(false)),
            ("reason", JsonValue::Str("kill_switch".into())),
            ("bucket", JsonValue::Int(bucket as i64)),
        ]);
    }
    if flag.allow_users.iter().any(|u| u == user_id) {
        return JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("flag", JsonValue::Str(flag.key.clone())),
            ("enabled", JsonValue::Bool(true)),
            ("reason", JsonValue::Str("allowlist".into())),
            ("bucket", JsonValue::Int(bucket as i64)),
        ]);
    }
    if let Some((k, v)) = &flag.require_attr {
        if attrs.get(k).map(|x| x.as_str()) != Some(v.as_str()) {
            return JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("flag", JsonValue::Str(flag.key.clone())),
                ("enabled", JsonValue::Bool(false)),
                ("reason", JsonValue::Str("attr_mismatch".into())),
                ("bucket", JsonValue::Int(bucket as i64)),
            ]);
        }
    }
    let pct = flag.pct_bps.min(flags_kernel::BPS_SCALE);
    let enabled = flags_kernel::rollout_enabled(bucket, pct, flag.kill_switch);
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("flag", JsonValue::Str(flag.key.clone())),
        ("enabled", JsonValue::Bool(enabled)),
        ("reason", JsonValue::Str(if enabled { "rollout" } else { "bucket_out" }.into())),
        ("bucket", JsonValue::Int(bucket as i64)),
    ])
}

/// Audits deterministic A/B bucket uniformity over `sample_n` synthetic user IDs.
pub fn audit_ab_buckets(flag: &FeatureFlag, sample_n: usize) -> JsonValue {
    let n = sample_n.clamp(10, 5000);
    let empty = BTreeMap::new();
    let mut enabled = 0usize;
    for i in 0..n {
        let uid = format!("user_{}", i);
        if evaluate_flag(flag, &uid, &empty).get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            enabled += 1;
        }
    }
    let actual_bps = ((enabled as u64) * 10_000) / (n as u64);
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("samples", JsonValue::Int(n as i64)),
        ("enabled_count", JsonValue::Int(enabled as i64)),
        ("target_bps", JsonValue::Int(flag.pct_bps.min(10_000) as i64)),
        ("actual_bps", JsonValue::Int(actual_bps as i64)),
    ])
}
