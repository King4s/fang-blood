use std::collections::BTreeSet;

use fang::json::JsonValue;

use crate::verified_kernel::schedule_kernel;

fn parse_field(raw: &str, min: u64, max: u64, validator: fn(u64) -> bool) -> Result<BTreeSet<u64>, String> {
    let mut set = BTreeSet::new();
    for part in raw.split(',') {
        let p = part.trim();
        if p == "*" {
            for v in min..=max {
                set.insert(v);
            }
        } else if let Some(step_s) = p.strip_prefix("*/") {
            let step = step_s.parse::<u64>().map_err(|_| format!("invalid cron step '{}'", p))?;
            if step == 0 {
                return Err("cron step must be >= 1".into());
            }
            let mut v = min;
            while v <= max {
                set.insert(v);
                v += step;
            }
        } else if let Some((a_s, b_s)) = p.split_once('-') {
            let a = a_s.parse::<u64>().map_err(|_| format!("invalid range '{}'", p))?;
            let b = b_s.parse::<u64>().map_err(|_| format!("invalid range '{}'", p))?;
            if !validator(a) || !validator(b) || a > b {
                return Err(format!("cron range out of bounds '{}'", p));
            }
            for v in a..=b {
                set.insert(v);
            }
        } else {
            let v = p.parse::<u64>().map_err(|_| format!("invalid cron value '{}'", p))?;
            if !validator(v) {
                return Err(format!("cron value {} out of bounds", v));
            }
            set.insert(v);
        }
    }
    if set.is_empty() {
        return Err(format!("empty cron field '{}'", raw));
    }
    Ok(set)
}

/// Verified 5-field cron expression (`minute hour dom month dow`).
#[derive(Debug, Clone)]
pub struct CronExpr {
    pub minutes: BTreeSet<u64>,
    pub hours: BTreeSet<u64>,
    pub doms: BTreeSet<u64>,
    pub months: BTreeSet<u64>,
    pub dows: BTreeSet<u64>,
}

fn civil_from_days(z: i64) -> (u32, u32, u64) {
    let dow = ((z + 4).rem_euclid(7)) as u64; // 0 = Sunday
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (m, d, dow)
}

impl CronExpr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let parts: Vec<&str> = raw.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(format!("expected 5-field cron expr, got '{}'", raw));
        }
        Ok(Self {
            minutes: parse_field(parts[0], 0, 59, schedule_kernel::cron_minute_ok)?,
            hours: parse_field(parts[1], 0, 23, schedule_kernel::cron_hour_ok)?,
            doms: parse_field(parts[2], 1, 31, schedule_kernel::cron_dom_ok)?,
            months: parse_field(parts[3], 1, 12, schedule_kernel::cron_month_ok)?,
            dows: parse_field(parts[4], 0, 6, schedule_kernel::cron_dow_ok)?,
        })
    }

    /// Computes next firing UTC epoch strictly after `epoch_secs` (monotonically via `schedule_kernel`).
    pub fn next_fire_after(&self, epoch_secs: u64) -> Option<u64> {
        let mut t = epoch_secs.min(schedule_kernel::MAX_CRON_EPOCH);
        let max_iters = 60 * 24 * 366;
        for _ in 0..max_iters {
            if t >= schedule_kernel::MAX_CRON_EPOCH {
                return None;
            }
            t = schedule_kernel::next_tick_minute(t);
            let days = (t / 86400) as i64;
            let sod = t % 86400;
            let hour = sod / 3600;
            let min = (sod % 3600) / 60;
            let (month, dom, dow) = civil_from_days(days);
            if self.minutes.contains(&min)
                && self.hours.contains(&hour)
                && self.doms.contains(&(dom as u64))
                && self.months.contains(&(month as u64))
                && self.dows.contains(&dow)
            {
                return Some(t);
            }
        }
        None
    }
}

/// Virtual timeline simulator executing cron schedules under `FakeClock` without sleeping.
pub fn simulate_timeline(
    jobs: &[(&str, &str)],
    start_epoch: u64,
    duration_secs: u64,
) -> Result<JsonValue, String> {
    let end = start_epoch.saturating_add(duration_secs);
    let mut events: Vec<(u64, String)> = Vec::new();
    for &(name, expr_s) in jobs {
        let cron = CronExpr::parse(expr_s)?;
        let mut cursor = start_epoch;
        let mut count = 0usize;
        while count < 100 {
            let Some(next) = cron.next_fire_after(cursor) else {
                break;
            };
            if next > end {
                break;
            }
            events.push((next, name.to_string()));
            cursor = next;
            count += 1;
        }
    }
    events.sort_by_key(|(t, _)| *t);
    let json_events = events
        .into_iter()
        .map(|(t, name)| JsonValue::obj(vec![("epoch_secs", JsonValue::Int(t as i64)), ("job", JsonValue::Str(name))]))
        .collect::<Vec<_>>();
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("event_count", JsonValue::Int(json_events.len() as i64)),
        ("events", JsonValue::Array(json_events)),
    ]))
}
