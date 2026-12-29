use fang::json::JsonValue;

use crate::batteries::TapeRng;
use crate::test_runner_ext::encode_replay_token;
use crate::timeseries::percentile;
use crate::verified_kernel::clock_advance;

#[derive(Debug, Clone)]
pub struct ChaosNetConfig {
    pub packets: usize,
    pub seed: u64,
    pub loss_pct: u64,
    pub reorder_pct: u64,
    pub dup_pct: u64,
    pub base_ms: u64,
    pub jitter_ms: u64,
}

/// Deterministic virtual packet chaos simulator driven by `TapeRng` and `clock_advance`.
pub fn run_chaos_net(cfg: &ChaosNetConfig) -> JsonValue {
    let total = cfg.packets.clamp(1, 5000);
    let mut rng = TapeRng::from_seed(cfg.seed);
    let mut delivered = 0usize;
    let mut dropped = 0usize;
    let mut duplicated = 0usize;
    let mut reordered = 0usize;
    let mut latencies = Vec::new();
    let mut clock_ms = 0u64;
    let mut arrival_seq = Vec::new();

    for seq in 0..total {
        clock_ms = clock_advance(clock_ms, 1);
        if rng.pick(99) < cfg.loss_pct.min(100) {
            dropped += 1;
            continue;
        }
        let jitter = if cfg.jitter_ms > 0 { rng.pick(cfg.jitter_ms) } else { 0 };
        let mut lat = cfg.base_ms + jitter;
        if rng.pick(99) < cfg.reorder_pct.min(100) {
            reordered += 1;
            lat += cfg.jitter_ms.max(5);
        }
        delivered += 1;
        latencies.push(lat as f64);
        arrival_seq.push((clock_ms + lat, seq));
        if rng.pick(99) < cfg.dup_pct.min(100) {
            duplicated += 1;
            delivered += 1;
            latencies.push((lat + 1) as f64);
            arrival_seq.push((clock_ms + lat + 1, seq));
        }
    }

    let p50 = percentile(&latencies, 50).unwrap_or(0.0);
    let p99 = percentile(&latencies, 99).unwrap_or(0.0);
    let rate_pct = ((total - dropped) * 100) / total;

    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("packets_sent", JsonValue::Int(total as i64)),
        ("delivered", JsonValue::Int(delivered as i64)),
        ("dropped", JsonValue::Int(dropped as i64)),
        ("duplicated", JsonValue::Int(duplicated as i64)),
        ("reordered", JsonValue::Int(reordered as i64)),
        ("delivery_pct", JsonValue::Int(rate_pct as i64)),
        ("p50_ms", JsonValue::Int(p50.round() as i64)),
        ("p99_ms", JsonValue::Int(p99.round() as i64)),
        ("replay_token", JsonValue::Str(encode_replay_token(cfg.seed, total))),
    ])
}
