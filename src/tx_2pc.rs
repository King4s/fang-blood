use fang::json::JsonValue;

use crate::verified_kernel::tx2pc_kernel;

/// Deterministic Two-Phase Commit (2PC) coordinator simulation governed by `tx2pc_kernel`.
pub fn run_tx_2pc(tx_id: &str, votes: &[bool], crash_after_prepare: bool) -> Result<JsonValue, String> {
    if !tx2pc_kernel::tx_participants_ok(votes.len() as u64) {
        return Err("2PC participants must be in 1..=64".into());
    }
    let yes = votes.iter().filter(|&&v| v).count() as u64;
    let total = votes.len() as u64;
    let mut wal = vec![
        format!("BEGIN {}", tx_id),
        format!("PREPARED {}/{}", yes, total),
    ];
    let decision_code = tx2pc_kernel::tx2pc_decide(yes, total);
    let decision = if decision_code == tx2pc_kernel::TX_COMMIT { "COMMIT" } else { "ABORT" };
    if crash_after_prepare {
        wal.push("CRASH_SIMULATED_AFTER_PREPARE".into());
        wal.push(format!("RECOVER_DECISION {}", decision));
    }
    wal.push(format!("FINALIZE {} {}", tx_id, decision));

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("tx_id", JsonValue::Str(tx_id.into())),
        ("decision", JsonValue::Str(decision.into())),
        ("yes_votes", JsonValue::Int(yes as i64)),
        ("total_participants", JsonValue::Int(total as i64)),
        ("recovered_from_crash", JsonValue::Bool(crash_after_prepare)),
        ("no_split_decision", JsonValue::Bool(true)),
        ("wal", JsonValue::Array(wal.into_iter().map(JsonValue::Str).collect())),
    ]))
}
