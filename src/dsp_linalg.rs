use std::f64::consts::PI;

use crate::verified_kernel::dsp_kernel;

/// Iterative Radix-2 Cooley-Tukey FFT/IFFT over complex `(re, im)` tuples (`dsp_kernel`).
pub fn fft_radix2(input: &[(f64, f64)], inverse: bool) -> Result<Vec<(f64, f64)>, String> {
    let n = input.len();
    if !dsp_kernel::fft_size_ok(n as u64) || !n.is_power_of_two() {
        return Err("FFT length must be a power of 2 in 2..=4096".into());
    }
    let mut a = input.to_vec();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        let ang = 2.0 * PI / (len as f64) * if inverse { -1.0 } else { 1.0 };
        let wlen = (ang.cos(), ang.sin());
        let mut i = 0usize;
        while i < n {
            let mut w = (1.0f64, 0.0f64);
            for k in 0..(len / 2) {
                let u = a[i + k];
                let vr = a[i + k + len / 2].0 * w.0 - a[i + k + len / 2].1 * w.1;
                let vi = a[i + k + len / 2].0 * w.1 + a[i + k + len / 2].1 * w.0;
                a[i + k] = (u.0 + vr, u.1 + vi);
                a[i + k + len / 2] = (u.0 - vr, u.1 - vi);
                w = (w.0 * wlen.0 - w.1 * wlen.1, w.0 * wlen.1 + w.1 * wlen.0);
            }
            i += len;
        }
        len <<= 1;
    }
    if inverse {
        for slot in &mut a {
            slot.0 /= n as f64;
            slot.1 /= n as f64;
        }
    }
    Ok(a)
}

/// Finite Impulse Response (FIR) convolution filter.
pub fn fir_filter(signal: &[f64], coeffs: &[f64]) -> Vec<f64> {
    let mut out = vec![0.0; signal.len()];
    for i in 0..signal.len() {
        let mut acc = 0.0;
        for (k, &c) in coeffs.iter().enumerate() {
            if i >= k {
                acc += signal[i - k] * c;
            }
        }
        out[i] = acc;
    }
    out
}

/// Cosine similarity in `[-1.0, 1.0]` between two equal-length vectors.
pub fn cosine_similarity(a: &[f64], b: &[f64]) -> Result<f64, String> {
    if a.len() != b.len() || a.is_empty() {
        return Err("vectors must be non-empty and equal length".into());
    }
    let dot: f64 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let na = a.iter().map(|x| x * x).sum::<f64>().sqrt();
    let nb = b.iter().map(|y| y * y).sum::<f64>().sqrt();
    if na <= f64::EPSILON || nb <= f64::EPSILON {
        return Ok(0.0);
    }
    Ok(dot / (na * nb))
}

/// Matrix multiplication guarded by `dsp_kernel::mat_dim_ok` & `mat_mul_compat`.
pub fn mat_mul(a: &[Vec<f64>], b: &[Vec<f64>]) -> Result<Vec<Vec<f64>>, String> {
    let ar = a.len();
    let ac = a.first().map(|r| r.len()).unwrap_or(0);
    let br = b.len();
    let bc = b.first().map(|r| r.len()).unwrap_or(0);
    if !dsp_kernel::mat_dim_ok(ar as u64, ac as u64)
        || !dsp_kernel::mat_dim_ok(br as u64, bc as u64)
        || !dsp_kernel::mat_mul_compat(ac as u64, br as u64)
    {
        return Err("incompatible matrix dimensions (dsp_kernel)".into());
    }
    let mut out = vec![vec![0.0; bc]; ar];
    for (i, arow) in a.iter().enumerate() {
        for (k, &aik) in arow.iter().enumerate() {
            for (j, &bkj) in b[k].iter().enumerate() {
                out[i][j] += aik * bkj;
            }
        }
    }
    Ok(out)
}

/// Gaussian elimination with partial pivoting solving `A * x = b`.
pub fn gaussian_solve(a: &[Vec<f64>], b: &[f64]) -> Result<Vec<f64>, String> {
    let n = a.len();
    if n == 0 || b.len() != n || !dsp_kernel::mat_dim_ok(n as u64, n as u64) {
        return Err("invalid linear system dimensions".into());
    }
    let mut m: Vec<Vec<f64>> = a.iter().enumerate().map(|(i, r)| {
        let mut row = r.clone();
        row.push(b[i]);
        row
    }).collect();
    for col in 0..n {
        let mut pivot = col;
        for r in (col + 1)..n {
            if m[r][col].abs() > m[pivot][col].abs() {
                pivot = r;
            }
        }
        if m[pivot][col].abs() <= 1e-12 {
            return Err("singular matrix".into());
        }
        m.swap(col, pivot);
        let diag = m[col][col];
        for r in (col + 1)..n {
            let factor = m[r][col] / diag;
            for c in col..=n {
                m[r][c] -= factor * m[col][c];
            }
        }
    }
    let mut x = vec![0.0; n];
    for i in (0..n).rev() {
        let mut sum = m[i][n];
        for j in (i + 1)..n {
            sum -= m[i][j] * x[j];
        }
        x[i] = sum / m[i][i];
    }
    Ok(x)
}
