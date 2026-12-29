use std::f64::consts::PI;

use fang::json::JsonValue;

use crate::verified_kernel::geo_kernel;

const BASE32: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";

/// Encodes `(lat, lon)` to a Geohash string guarded by `geo_kernel`.
pub fn geohash_encode(lat: f64, lon: f64, precision: usize) -> Result<String, String> {
    let lat_u = (lat * 1_000_000.0).round() as i64;
    let lon_u = (lon * 1_000_000.0).round() as i64;
    if !geo_kernel::lat_micro_ok(lat_u) || !geo_kernel::lon_micro_ok(lon_u) {
        return Err("lat/lon out of bounds (geo_kernel)".into());
    }
    if !geo_kernel::geohash_prec_ok(precision as u64) {
        return Err("geohash precision must be 1..=12".into());
    }
    let mut lat_r = (-90.0f64, 90.0f64);
    let mut lon_r = (-180.0f64, 180.0f64);
    let mut is_lon = true;
    let mut bit = 0u8;
    let mut ch = 0usize;
    let mut out = String::with_capacity(precision);

    while out.len() < precision {
        if is_lon {
            let mid = (lon_r.0 + lon_r.1) / 2.0;
            if lon >= mid { ch |= 1 << (4 - bit); lon_r.0 = mid; } else { lon_r.1 = mid; }
        } else {
            let mid = (lat_r.0 + lat_r.1) / 2.0;
            if lat >= mid { ch |= 1 << (4 - bit); lat_r.0 = mid; } else { lat_r.1 = mid; }
        }
        is_lon = !is_lon;
        if bit == 4 {
            out.push(BASE32[ch] as char);
            bit = 0;
            ch = 0;
        } else {
            bit += 1;
        }
    }
    Ok(out)
}

/// Decodes a Geohash string back to `(center_lat, center_lon)`.
pub fn geohash_decode(hash: &str) -> Result<(f64, f64), String> {
    let mut lat_r = (-90.0f64, 90.0f64);
    let mut lon_r = (-180.0f64, 180.0f64);
    let mut is_lon = true;
    for b in hash.to_ascii_lowercase().bytes() {
        let idx = BASE32.iter().position(|&c| c == b).ok_or_else(|| format!("invalid geohash char '{}'", b as char))?;
        for bit in (0..5).rev() {
            let mask = 1usize << bit;
            if is_lon {
                let mid = (lon_r.0 + lon_r.1) / 2.0;
                if (idx & mask) != 0 { lon_r.0 = mid; } else { lon_r.1 = mid; }
            } else {
                let mid = (lat_r.0 + lat_r.1) / 2.0;
                if (idx & mask) != 0 { lat_r.0 = mid; } else { lat_r.1 = mid; }
            }
            is_lon = !is_lon;
        }
    }
    Ok(((lat_r.0 + lat_r.1) / 2.0, (lon_r.0 + lon_r.1) / 2.0))
}

/// Great-circle Haversine distance in meters between two WGS-84 coordinates.
pub fn haversine_meters(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let r = 6_371_000.0f64;
    let dlat = (lat2 - lat1) * PI / 180.0;
    let dlon = (lon2 - lon1) * PI / 180.0;
    let a = (dlat / 2.0).sin().powi(2)
        + (lat1 * PI / 180.0).cos() * (lat2 * PI / 180.0).cos() * (dlon / 2.0).sin().powi(2);
    2.0 * r * a.sqrt().asin()
}

/// Ray-casting point-in-polygon check.
pub fn point_in_polygon(px: f64, py: f64, poly: &[(f64, f64)]) -> bool {
    if poly.len() < 3 {
        return false;
    }
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let intersect = ((yi > py) != (yj > py))
            && (px < (xj - xi) * (py - yi) / (yj - yi).max(1e-12).copysign(yj - yi) + xi);
        if intersect {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Simple 2D spatial index with bounding-box pruning via `geo_kernel::bbox_contains`.
#[derive(Debug, Clone, Default)]
pub struct SpatialIndex {
    pub points: Vec<(String, f64, f64)>,
}

impl SpatialIndex {
    pub fn insert(&mut self, id: impl Into<String>, lat: f64, lon: f64) {
        self.points.push((id.into(), lat, lon));
    }

    pub fn query_radius_m(&self, lat: f64, lon: f64, radius_m: f64) -> JsonValue {
        let dlat = ((radius_m / 111_000.0) * 1_000_000.0).ceil() as i64 + 1000;
        let clat = (lat * 1_000_000.0).round() as i64;
        let clon = (lon * 1_000_000.0).round() as i64;
        let dlon = dlat * 3;
        let mut hits = Vec::new();
        for (id, plat, plon) in &self.points {
            let p_la = (*plat * 1_000_000.0).round() as i64;
            let p_lo = (*plon * 1_000_000.0).round() as i64;
            if geo_kernel::bbox_contains(p_la, p_lo, clat - dlat, clon - dlon, clat + dlat, clon + dlon) {
                let d = haversine_meters(lat, lon, *plat, *plon);
                if d <= radius_m {
                    hits.push(JsonValue::obj(vec![
                        ("id", JsonValue::Str(id.clone())),
                        ("distance_m", JsonValue::Int(d.round() as i64)),
                    ]));
                }
            }
        }
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("hit_count", JsonValue::Int(hits.len() as i64)),
            ("hits", JsonValue::Array(hits)),
        ])
    }
}
