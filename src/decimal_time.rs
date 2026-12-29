use fang::json::JsonValue;

use crate::verified_kernel::decimal_kernel;

/// Exact fixed-point decimal (scale = `1_000_000`), overflow-guarded by `decimal_kernel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decimal(pub i64);

impl Decimal {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let t = raw.trim();
        let (neg, body) = match t.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, t),
        };
        let (whole_s, frac_s) = body.split_once('.').unwrap_or((body, ""));
        let whole = whole_s.parse::<i64>().map_err(|_| format!("invalid decimal '{}'", raw))?;
        let mut frac_buf = frac_s.chars().take(6).collect::<String>();
        while frac_buf.len() < 6 {
            frac_buf.push('0');
        }
        let frac = frac_buf.parse::<i64>().map_err(|_| format!("invalid decimal fraction '{}'", raw))?;
        let scaled = whole
            .checked_mul(decimal_kernel::DEC_SCALE)
            .and_then(|w| w.checked_add(frac))
            .ok_or_else(|| format!("decimal out of range '{}'", raw))?;
        let val = if neg { -scaled } else { scaled };
        Ok(Self(val))
    }

    pub fn format(self) -> String {
        let neg = self.0 < 0;
        let abs = self.0.unsigned_abs();
        let whole = abs / (decimal_kernel::DEC_SCALE as u64);
        let frac = abs % (decimal_kernel::DEC_SCALE as u64);
        let frac_s = format!("{:06}", frac);
        let trimmed = frac_s.trim_end_matches('0');
        let prefix = if neg { "-" } else { "" };
        if trimmed.is_empty() {
            format!("{}{}", prefix, whole)
        } else {
            format!("{}{}.{}", prefix, whole, trimmed)
        }
    }

    pub fn checked_add(self, other: Self) -> Result<Self, String> {
        let lim = decimal_kernel::DEC_MAX;
        if self.0.abs() > lim || other.0.abs() > lim {
            return Err("decimal exceeds verified kernel bound".into());
        }
        Ok(Self(decimal_kernel::dec_add(self.0, other.0)))
    }

    pub fn checked_sub(self, other: Self) -> Result<Self, String> {
        let lim = decimal_kernel::DEC_MAX;
        if self.0.abs() > lim || other.0.abs() > lim {
            return Err("decimal exceeds verified kernel bound".into());
        }
        Ok(Self(decimal_kernel::dec_sub(self.0, other.0)))
    }

    pub fn apply_bps(self, bps: i64) -> Result<Self, String> {
        if self.0 < 0 || self.0 > decimal_kernel::DEC_BPS_AMOUNT_MAX || !(0..=10000).contains(&bps) {
            return Err("bps arguments outside verified decimal_kernel bounds".into());
        }
        Ok(Self(decimal_kernel::dec_scale_pct(self.0, bps)))
    }
}

/// Howard Hinnant civil-date <-> Unix-day conversion (no external crates).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateTimeUtc(pub i64);

impl DateTimeUtc {
    /// Parses `YYYY-MM-DDTHH:MM:SSZ` into UTC epoch seconds.
    pub fn parse_rfc3339(raw: &str) -> Result<Self, String> {
        let s = raw.trim().trim_end_matches('Z').trim_end_matches('z');
        let (date, time) = s.split_once('T').ok_or_else(|| format!("invalid RFC-3339 '{}'", raw))?;
        let d_parts: Vec<&str> = date.split('-').collect();
        let t_parts: Vec<&str> = time.split(':').collect();
        if d_parts.len() != 3 || t_parts.len() != 3 {
            return Err(format!("invalid RFC-3339 '{}'", raw));
        }
        let y: i64 = d_parts[0].parse().map_err(|_| "invalid year")?;
        let mo: u32 = d_parts[1].parse().map_err(|_| "invalid month")?;
        let da: u32 = d_parts[2].parse().map_err(|_| "invalid day")?;
        let hh: i64 = t_parts[0].parse().map_err(|_| "invalid hour")?;
        let mm: i64 = t_parts[1].parse().map_err(|_| "invalid minute")?;
        let ss: i64 = t_parts[2].parse().map_err(|_| "invalid second")?;
        let days = days_from_civil(y, mo, da);
        Ok(Self(days * 86400 + hh * 3600 + mm * 60 + ss))
    }

    pub fn format_rfc3339(self) -> String {
        let days = self.0.div_euclid(86400);
        let sod = self.0.rem_euclid(86400);
        let (y, m, d) = civil_from_days(days);
        let hh = sod / 3600;
        let mm = (sod % 3600) / 60;
        let ss = sod % 60;
        format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, hh, mm, ss)
    }

    pub fn to_json(self) -> JsonValue {
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("epoch_secs", JsonValue::Int(self.0)),
            ("rfc3339", JsonValue::Str(self.format_rfc3339())),
        ])
    }
}

/// Safe UTF-8 prefix slice that never splits a multibyte character.
pub fn utf8_safe_slice(s: &str, max_bytes: usize) -> &str {
    if max_bytes >= s.len() {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn utf8_char_count(s: &str) -> usize {
    s.chars().count()
}
