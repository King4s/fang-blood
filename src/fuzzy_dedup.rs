use fang::json::JsonValue;

/// Jaro-Winkler string similarity in `[0.0, 1.0]`.
pub fn jaro_winkler(a: &str, b: &str) -> f64 {
    if a == b { return 1.0; }
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    if ca.is_empty() || cb.is_empty() { return 0.0; }
    let win = (ca.len().max(cb.len()) / 2).saturating_sub(1);
    let mut am = vec![false; ca.len()];
    let mut bm = vec![false; cb.len()];
    let mut matches = 0usize;
    for i in 0..ca.len() {
        let lo = i.saturating_sub(win);
        let hi = (i + win + 1).min(cb.len());
        for j in lo..hi {
            if !bm[j] && ca[i] == cb[j] {
                am[i] = true;
                bm[j] = true;
                matches += 1;
                break;
            }
        }
    }
    if matches == 0 { return 0.0; }
    let mut trans = 0usize;
    let mut k = 0usize;
    for i in 0..ca.len() {
        if am[i] {
            while !bm[k] { k += 1; }
            if ca[i] != cb[k] { trans += 1; }
            k += 1;
        }
    }
    let m = matches as f64;
    let jaro = (m / ca.len() as f64 + m / cb.len() as f64 + (m - (trans as f64) / 2.0) / m) / 3.0;
    let prefix = ca.iter().zip(cb.iter()).take(4).take_while(|(x, y)| x == y).count() as f64;
    jaro + prefix * 0.1 * (1.0 - jaro)
}

/// Damerau-Levenshtein edit distance (with adjacent transpositions).
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    let (n, m) = (ca.len(), cb.len());
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in dp.iter_mut().enumerate() { row[0] = i; }
    for (j, cell) in dp[0].iter_mut().enumerate() { *cell = j; }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(ca[i - 1] != cb[j - 1]);
            let mut best = (dp[i - 1][j] + 1).min(dp[i][j - 1] + 1).min(dp[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ca[i - 1] == cb[j - 2] && ca[i - 2] == cb[j - 1] {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    dp[n][m]
}

/// Deterministic 16-hash MinHash signature over character 3-shingles.
pub fn minhash_signature(text: &str) -> [u64; 16] {
    let mut sig = [u64::MAX; 16];
    let bytes = text.to_ascii_lowercase().into_bytes();
    if bytes.is_empty() { return sig; }
    let shingles = if bytes.len() < 3 { vec![bytes.as_slice()] } else { bytes.windows(3).collect() };
    for sh in shingles {
        for (k, slot) in sig.iter_mut().enumerate() {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325u64 ^ ((k as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            for &b in sh {
                h ^= b as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            if h < *slot { *slot = h; }
        }
    }
    sig
}

/// Deduplicates near-duplicate strings using Jaro-Winkler similarity threshold.
pub fn dedup_records(records: &[&str], threshold: f64) -> JsonValue {
    let mut kept: Vec<&str> = Vec::new();
    let mut dropped = 0usize;
    for &rec in records {
        if kept.iter().any(|&k| jaro_winkler(k, rec) >= threshold) {
            dropped += 1;
        } else {
            kept.push(rec);
        }
    }
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("input_count", JsonValue::Int(records.len() as i64)),
        ("unique_count", JsonValue::Int(kept.len() as i64)),
        ("duplicates_dropped", JsonValue::Int(dropped as i64)),
        ("unique", JsonValue::Array(kept.into_iter().map(|s| JsonValue::Str(s.into())).collect())),
    ])
}
