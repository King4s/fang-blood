use std::fs;
use std::path::Path;

use fang::json::JsonValue;
use fang::prover::SolverMode;
use fang::repair::repair_source;

use crate::re_bridge::{zword_import, ReConfig};
use crate::re_session::PersistentRePool;
use crate::verified_kernel::contract_oracle;

#[derive(Debug, Clone)]
pub struct SynthesizedSpec {
    pub lo: i64,
    pub hi: i64,
    pub range_kind: &'static str,
    pub ensures_clause: String,
    pub sample_count: usize,
}

/// Computes a tight observed interval and synthesizes an `ensures` contract
/// using the formally verified `contract_oracle` kernel.
pub fn synthesize_from_samples(samples: &[i64]) -> Result<SynthesizedSpec, String> {
    if samples.is_empty() {
        return Err("synthesize-spec requires at least one numeric sample".into());
    }
    let mut lo = samples[0];
    let mut hi = samples[0];
    for &s in &samples[1..] {
        lo = contract_oracle::interval_expand_min(lo, s);
        hi = contract_oracle::interval_expand_max(hi, s);
    }
    let kind_code = contract_oracle::classify_range_kind(lo, hi);
    let (range_kind, ensures_clause) = match kind_code {
        0 => ("constant", format!("ensures {{ result == {} }}", lo)),
        1 => (
            "non_negative",
            format!("ensures {{ result >= 0 && result <= {} }}", hi),
        ),
        2 => (
            "strictly_positive",
            format!("ensures {{ result >= {} && result <= {} }}", lo, hi),
        ),
        _ => (
            "signed_interval",
            format!("ensures {{ result >= {} && result <= {} }}", lo, hi),
        ),
    };
    Ok(SynthesizedSpec {
        lo,
        hi,
        range_kind,
        ensures_clause,
        sample_count: samples.len(),
    })
}

fn splice_ensures_into_fn(source: &str, fn_name: &str, ensures_clause: &str) -> Option<String> {
    let needle = format!("fn {}(", fn_name);
    let pos = source.find(&needle)?;
    let brace_rel = source[pos..].find('{')?;
    let brace_idx = pos + brace_rel;
    let header = &source[pos..brace_idx];
    if header.contains("ensures ") {
        return Some(source.to_string());
    }
    let mut out = String::with_capacity(source.len() + ensures_clause.len() + 8);
    out.push_str(&source[..brace_idx]);
    out.push_str("    ");
    out.push_str(ensures_clause);
    out.push('\n');
    out.push_str(&source[brace_idx..]);
    Some(out)
}

pub fn synthesize_spec_offline(
    fg_path: &Path,
    fn_name: &str,
    samples: &[i64],
    apply: bool,
) -> Result<(bool, JsonValue), String> {
    let spec = synthesize_from_samples(samples)?;
    let src = fs::read_to_string(fg_path)
        .map_err(|e| format!("failed to read '{}': {}", fg_path.display(), e))?;
    let candidate = splice_ensures_into_fn(&src, fn_name, &spec.ensures_clause)
        .ok_or_else(|| format!("function '{}' not found in '{}'", fn_name, fg_path.display()))?;
    let repair = repair_source(&candidate, SolverMode::Builtin);
    let smt_ok = repair.after_failed == 0 && repair.after_unknown == 0;
    if apply && smt_ok {
        fs::write(fg_path, &repair.patched_source)
            .map_err(|e| format!("failed to write '{}': {}", fg_path.display(), e))?;
    }
    Ok((
        smt_ok,
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(smt_ok)),
            ("function", JsonValue::Str(fn_name.to_string())),
            ("sample_count", JsonValue::Int(spec.sample_count as i64)),
            ("interval_lo", JsonValue::Str(spec.lo.to_string())),
            ("interval_hi", JsonValue::Str(spec.hi.to_string())),
            ("range_kind", JsonValue::Str(spec.range_kind.into())),
            ("synthesized_ensures", JsonValue::Str(spec.ensures_clause)),
            ("smt_proved", JsonValue::Bool(smt_ok)),
            ("proved_vcs", JsonValue::Int(repair.after_proved as i64)),
            ("applied", JsonValue::Bool(apply && smt_ok)),
        ]),
    ))
}

pub fn synthesize_spec_from_zword(
    cfg: &ReConfig,
    binary: &Path,
    addr: &str,
    fg_path: &Path,
    fn_name: &str,
    apply: bool,
) -> Result<(bool, JsonValue), String> {
    let mut pool = PersistentRePool::new();
    let (binary_id, store_dir) = zword_import(cfg, binary)?;
    let session = pool.zword_session(cfg, &store_dir)?;
    let mut samples = Vec::new();
    for arg in [0i64, 1, 2, 7, 42, 255] {
        let resp = session.call_tool(
            "emulate_function",
            JsonValue::obj(vec![
                ("binary_id", JsonValue::Str(binary_id.clone())),
                ("address", JsonValue::Str(addr.to_string())),
                ("args", JsonValue::Array(vec![JsonValue::Int(arg)])),
                ("max_instructions", JsonValue::Int(50_000)),
                ("unknown_calls", JsonValue::Str("return:0".into())),
                ("detail", JsonValue::Str("full".into())),
            ]),
        )?;
        if let Some(ret) = resp.get("return") {
            if let Some(JsonValue::Int(n)) = ret.get("signed") {
                samples.push(*n);
            }
        }
    }
    synthesize_spec_offline(fg_path, fn_name, &samples, apply)
}
