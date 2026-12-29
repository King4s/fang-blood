use fang::cert::sha256_hex;

use crate::verified_kernel::crypto_kernel;

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Pure-Rust zero-dependency FIPS 180-4 SHA-256 returning raw 32-byte digest.
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, slot) in w[..16].iter_mut().enumerate() {
            let b = i * 4;
            *slot = u32::from_be_bytes([chunk[b], chunk[b + 1], chunk[b + 2], chunk[b + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_bytes(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

/// RFC 5869 HKDF-SHA256 guarded by `crypto_kernel::hkdf_len_ok`.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>, String> {
    if !crypto_kernel::hkdf_len_ok(out_len as u64) {
        return Err("HKDF out_len outside crypto_kernel bounds (1..=8160)".into());
    }
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    let prk = hmac_sha256(actual_salt, ikm);
    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut buf = Vec::with_capacity(prev.len() + info.len() + 1);
        buf.extend_from_slice(&prev);
        buf.extend_from_slice(info);
        buf.push(counter);
        let t = hmac_sha256(&prk, &buf);
        let take = (out_len - okm.len()).min(32);
        okm.extend_from_slice(&t[..take]);
        prev = t.to_vec();
        counter = counter.wrapping_add(1);
    }
    Ok(okm)
}

/// RFC 2898 PBKDF2-HMAC-SHA256 guarded by `crypto_kernel::kdf_iters_ok`.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    dk_len: usize,
) -> Result<Vec<u8>, String> {
    if !crypto_kernel::kdf_iters_ok(iterations) {
        return Err("PBKDF2 iterations outside crypto_kernel bounds (1..=1000000)".into());
    }
    if !crypto_kernel::hkdf_len_ok(dk_len as u64) {
        return Err("PBKDF2 dk_len outside bounds (1..=8160)".into());
    }
    let blocks = dk_len.div_ceil(32);
    let mut dk = Vec::with_capacity(dk_len);
    for blk in 1..=(blocks as u32) {
        let mut s_blk = Vec::with_capacity(salt.len() + 4);
        s_blk.extend_from_slice(salt);
        s_blk.extend_from_slice(&blk.to_be_bytes());
        let mut u = hmac_sha256(password, &s_blk);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for (ti, &ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= ui;
            }
        }
        let take = (dk_len - dk.len()).min(32);
        dk.extend_from_slice(&t[..take]);
    }
    Ok(dk)
}

/// Constant-time slice equality governed by `crypto_kernel::ct_fold_diff`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = if a.len() == b.len() { 0u64 } else { 1u64 };
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0) as u64;
        let bb = b.get(i).copied().unwrap_or(0) as u64;
        if diff < 1_000_000 {
            diff = crypto_kernel::ct_fold_diff(diff, ba, bb);
        }
    }
    diff == 0
}

fn merkle_hash_pair(left: &str, right: &str) -> String {
    sha256_hex(format!("node|{}|{}", left, right).as_bytes())
}

/// Binary SHA-256 Merkle tree supporting compact inclusion proofs.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    levels: Vec<Vec<String>>,
}

impl MerkleTree {
    pub fn from_leaves(leaves: &[String]) -> Self {
        let base = if leaves.is_empty() {
            vec![sha256_hex(b"empty-merkle-tree")]
        } else {
            leaves.to_vec()
        };
        let mut levels = vec![base];
        while levels.last().map(|l| l.len()).unwrap_or(0) > 1
            && crypto_kernel::merkle_depth_ok(levels.len() as u64)
        {
            let cur = levels.last().unwrap();
            let mut next = Vec::with_capacity(cur.len().div_ceil(2));
            let mut i = 0usize;
            while i < cur.len() {
                let left = &cur[i];
                let right = if i + 1 < cur.len() { &cur[i + 1] } else { left };
                next.push(merkle_hash_pair(left, right));
                i += 2;
            }
            levels.push(next);
        }
        Self { levels }
    }

    pub fn root_hex(&self) -> String {
        self.levels
            .last()
            .and_then(|l| l.first())
            .cloned()
            .unwrap_or_default()
    }

    /// Returns sibling hashes along the root path as `(sibling_hex, sibling_is_right)`.
    pub fn proof(&self, leaf_idx: usize) -> Option<Vec<(String, bool)>> {
        if leaf_idx >= self.levels.first()?.len() {
            return None;
        }
        let mut idx = leaf_idx;
        let mut out = Vec::new();
        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            let is_even = idx.is_multiple_of(2);
            if is_even {
                let sib = if idx + 1 < level.len() {
                    level[idx + 1].clone()
                } else {
                    level[idx].clone()
                };
                out.push((sib, true));
            } else {
                out.push((level[idx - 1].clone(), false));
            }
            idx = crypto_kernel::merkle_parent_index(idx as u64) as usize;
        }
        Some(out)
    }

    pub fn verify_proof(leaf_hex: &str, proof: &[(String, bool)], root_hex: &str) -> bool {
        if !crypto_kernel::merkle_depth_ok(proof.len() as u64) {
            return false;
        }
        let mut cur = leaf_hex.to_string();
        for (sib, sib_is_right) in proof {
            cur = if *sib_is_right {
                merkle_hash_pair(&cur, sib)
            } else {
                merkle_hash_pair(sib, &cur)
            };
        }
        constant_time_eq(cur.as_bytes(), root_hex.as_bytes())
    }
}
