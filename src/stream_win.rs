use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::verified_kernel::window_kernel;

/// Aggregates `(timestamp, value)` events into tumbling or session windows with
/// monotonic watermarks and late-event detection governed by `window_kernel`.
pub fn aggregate_windows(
    events: &[(u64, i64)],
    kind: &str,
    win_size: u64,
    allowed_lateness: u64,
) -> Result<JsonValue, String> {
    let sz = win_size.clamp(1, 86400);
    let mut watermark = 0u64;
    let mut late_count = 0usize;
    let mut buckets: BTreeMap<u64, (i64, usize)> = BTreeMap::new();

    for &(ts, val) in events {
        let safe_ts = ts.min(window_kernel::MAX_WATERMARK);
        if window_kernel::event_is_late(safe_ts, watermark) {
            late_count += 1;
            continue;
        }
        let cand_wm = safe_ts.saturating_sub(allowed_lateness);
        watermark = window_kernel::watermark_advance(watermark, cand_wm);
        let start = if kind == "session" {
            // Group into session keyed by nearest prior active start within `sz`.
            buckets
                .keys()
                .rev()
                .find(|&&k| safe_ts >= k && safe_ts - k <= sz)
                .copied()
                .unwrap_or(safe_ts)
        } else {
            window_kernel::tumble_start(safe_ts, sz)
        };
        let entry = buckets.entry(start).or_insert((0, 0));
        entry.0 += val;
        entry.1 += 1;
    }

    let wins: Vec<JsonValue> = buckets
        .into_iter()
        .map(|(start, (sum, cnt))| {
            JsonValue::obj(vec![
                ("window_start", JsonValue::Int(start as i64)),
                ("sum", JsonValue::Int(sum)),
                ("count", JsonValue::Int(cnt as i64)),
            ])
        })
        .collect();

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("kind", JsonValue::Str(kind.into())),
        ("final_watermark", JsonValue::Int(watermark as i64)),
        ("late_dropped", JsonValue::Int(late_count as i64)),
        ("window_count", JsonValue::Int(wins.len() as i64)),
        ("windows", JsonValue::Array(wins)),
    ]))
}
