use fang::json::JsonValue;

use crate::verified_kernel::timeseries_kernel;

/// Computes Simple Moving Average (SMA) over `window` governed by `timeseries_kernel::window_ok`.
pub fn sma(values: &[f64], window: usize) -> Result<Vec<f64>, String> {
    if !timeseries_kernel::window_ok(window as u64, values.len() as u64) {
        return Err("window outside timeseries_kernel bounds".into());
    }
    let mut out = Vec::with_capacity(values.len() - window + 1);
    for i in 0..=(values.len() - window) {
        let sum: f64 = values[i..i + window].iter().sum();
        out.push(sum / (window as f64));
    }
    Ok(out)
}

/// Computes integer-scaled EMA (`x100`) using verified `timeseries_kernel::ema_step`.
pub fn ema_x100(values: &[f64], alpha_pct: i64) -> Vec<i64> {
    if values.is_empty() {
        return Vec::new();
    }
    let a = alpha_pct.clamp(0, 100);
    let clamp_v = |v: f64| ((v * 100.0).round() as i64).clamp(-10_000_000, 10_000_000);
    let mut cur = clamp_v(values[0]);
    let mut out = vec![cur];
    for &v in &values[1..] {
        cur = timeseries_kernel::ema_step(cur, clamp_v(v), a);
        out.push(cur);
    }
    out
}

/// Computes percentile `p` (`0..=100`) using verified `timeseries_kernel::percentile_index`.
pub fn percentile(values: &[f64], p: u64) -> Option<f64> {
    if values.is_empty() || values.len() > timeseries_kernel::MAX_SERIES_LEN as usize {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = timeseries_kernel::percentile_index(sorted.len() as u64, p.min(100)) as usize;
    Some(sorted[idx])
}

/// Detects indices where `|z-score| >= threshold`.
pub fn detect_anomalies(values: &[f64], z_threshold: f64) -> Vec<usize> {
    if values.len() < 2 {
        return Vec::new();
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let var = values.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / n;
    let std_dev = var.sqrt();
    if std_dev <= f64::EPSILON {
        return Vec::new();
    }
    values
        .iter()
        .enumerate()
        .filter(|(_, v)| ((*v - mean).abs() / std_dev) >= z_threshold)
        .map(|(i, _)| i)
        .collect()
}

/// Renders a crisp self-contained dark-theme SVG sparkline.
pub fn render_svg_sparkline(values: &[f64], width: usize, height: usize) -> String {
    let w = width.max(60) as f64;
    let h = height.max(24) as f64;
    if values.is_empty() {
        return format!("<svg xmlns='http://www.w3.org/2000/svg' width='{:.0}' height='{:.0}'></svg>", w, h);
    }
    let min_v = values.iter().copied().fold(f64::INFINITY, f64::min);
    let max_v = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = (max_v - min_v).max(1e-9);
    let step = if values.len() > 1 { (w - 8.0) / ((values.len() - 1) as f64) } else { 0.0 };
    let pts: Vec<String> = values
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let x = 4.0 + (i as f64) * step;
            let y = h - 4.0 - ((v - min_v) / span) * (h - 8.0);
            format!("{:.1},{:.1}", x, y)
        })
        .collect();
    format!(
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {:.0} {:.0}' style='background:#0f172a;border-radius:6px'>\
         <polyline fill='none' stroke='#38bdf8' stroke-width='2' points='{}'/></svg>",
        w,
        h,
        pts.join(" ")
    )
}

pub fn analyze_series(values: &[f64], window: usize, z_thresh: f64) -> JsonValue {
    let p50 = percentile(values, 50).unwrap_or(0.0);
    let p95 = percentile(values, 95).unwrap_or(0.0);
    let p99 = percentile(values, 99).unwrap_or(0.0);
    let anomalies: Vec<JsonValue> = detect_anomalies(values, z_thresh).into_iter().map(|i| JsonValue::Int(i as i64)).collect();
    let sma_vals: Vec<JsonValue> = sma(values, window.min(values.len().max(1)).max(1))
        .unwrap_or_default()
        .into_iter()
        .map(|v| JsonValue::Int((v * 100.0).round() as i64))
        .collect();
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("count", JsonValue::Int(values.len() as i64)),
        ("p50_x100", JsonValue::Int((p50 * 100.0).round() as i64)),
        ("p95_x100", JsonValue::Int((p95 * 100.0).round() as i64)),
        ("p99_x100", JsonValue::Int((p99 * 100.0).round() as i64)),
        ("anomalies", JsonValue::Array(anomalies)),
        ("sma_x100", JsonValue::Array(sma_vals)),
        ("sparkline_svg", JsonValue::Str(render_svg_sparkline(values, 180, 40))),
    ])
}
