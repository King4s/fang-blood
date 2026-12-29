use crate::crypto_merkle::constant_time_eq;
use crate::verified_kernel::aead_kernel;

#[inline]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut st = [0u32; 16];
    st[0] = 0x6170_7865;
    st[1] = 0x3320_646e;
    st[2] = 0x7962_2d32;
    st[3] = 0x6b20_6574;
    for i in 0..8 {
        st[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]));
    }
    st[12] = counter;
    for i in 0..3 {
        st[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]));
    }
    let mut w = st;
    for _ in 0..10 {
        qr(&mut w, 0, 4, 8, 12); qr(&mut w, 1, 5, 9, 13);
        qr(&mut w, 2, 6, 10, 14); qr(&mut w, 3, 7, 11, 15);
        qr(&mut w, 0, 5, 10, 15); qr(&mut w, 1, 6, 11, 12);
        qr(&mut w, 2, 7, 8, 13); qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let sum = w[i].wrapping_add(st[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&sum.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], init_counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut ctr = init_counter as u64;
    let mut off = 0usize;
    while off < data.len() {
        let blk = chacha20_block(key, ctr as u32, nonce);
        let take = (data.len() - off).min(64);
        for i in 0..take {
            out[off + i] = data[off + i] ^ blk[i];
        }
        off += take;
        if ctr < 4_294_967_295 {
            ctr = aead_kernel::chacha_next_counter(ctr);
        }
    }
    out
}

/// Pure-Rust RFC 8439 Poly1305 authenticator using 5x26-bit limbs (mod `2^130 - 5`).
pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let t0 = u32::from_le_bytes(key[0..4].try_into().unwrap_or([0; 4]));
    let t1 = u32::from_le_bytes(key[4..8].try_into().unwrap_or([0; 4]));
    let t2 = u32::from_le_bytes(key[8..12].try_into().unwrap_or([0; 4]));
    let t3 = u32::from_le_bytes(key[12..16].try_into().unwrap_or([0; 4]));

    let r0 = (t0 & 0x03ff_ffff) as u64;
    let r1 = (((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03) as u64;
    let r2 = (((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff) as u64;
    let r3 = (((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff) as u64;
    let r4 = ((t3 >> 8) & 0x000f_ffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 17];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 1;
        let b0 = u32::from_le_bytes(blk[0..4].try_into().unwrap_or([0; 4])) as u64;
        let b1 = u32::from_le_bytes(blk[4..8].try_into().unwrap_or([0; 4])) as u64;
        let b2 = u32::from_le_bytes(blk[8..12].try_into().unwrap_or([0; 4])) as u64;
        let b3 = u32::from_le_bytes(blk[12..16].try_into().unwrap_or([0; 4])) as u64;

        h0 += b0 & 0x03ff_ffff;
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff;
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff;
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff;
        h4 += (b3 >> 8) | ((blk[16] as u64) << 24);

        let d0 = h0 as u128 * r0 as u128 + h1 as u128 * s4 as u128 + h2 as u128 * s3 as u128 + h3 as u128 * s2 as u128 + h4 as u128 * s1 as u128;
        let mut d1 = h0 as u128 * r1 as u128 + h1 as u128 * r0 as u128 + h2 as u128 * s4 as u128 + h3 as u128 * s3 as u128 + h4 as u128 * s2 as u128;
        let mut d2 = h0 as u128 * r2 as u128 + h1 as u128 * r1 as u128 + h2 as u128 * r0 as u128 + h3 as u128 * s4 as u128 + h4 as u128 * s3 as u128;
        let mut d3 = h0 as u128 * r3 as u128 + h1 as u128 * r2 as u128 + h2 as u128 * r1 as u128 + h3 as u128 * r0 as u128 + h4 as u128 * s4 as u128;
        let mut d4 = h0 as u128 * r4 as u128 + h1 as u128 * r3 as u128 + h2 as u128 * r2 as u128 + h3 as u128 * r1 as u128 + h4 as u128 * r0 as u128;

        let mut c = (d0 >> 26) as u64; h0 = (d0 as u64) & 0x03ff_ffff;
        d1 += c as u128; c = (d1 >> 26) as u64; h1 = (d1 as u64) & 0x03ff_ffff;
        d2 += c as u128; c = (d2 >> 26) as u64; h2 = (d2 as u64) & 0x03ff_ffff;
        d3 += c as u128; c = (d3 >> 26) as u64; h3 = (d3 as u64) & 0x03ff_ffff;
        d4 += c as u128; c = (d4 >> 26) as u64; h4 = (d4 as u64) & 0x03ff_ffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x03ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26; h1 &= 0x03ff_ffff;
    h2 += c; c = h2 >> 26; h2 &= 0x03ff_ffff;
    h3 += c; c = h3 >> 26; h3 &= 0x03ff_ffff;
    h4 += c; c = h4 >> 26; h4 &= 0x03ff_ffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5); c = g0 >> 26; g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c); c = g1 >> 26; g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c); c = g2 >> 26; g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c); c = g3 >> 26; g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; let g4m = g4 & mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4m;

    let mut f0 = ((h0 | (h1 << 26)) as u32) as u64;
    let mut f1 = (((h1 >> 6) | (h2 << 20)) as u32) as u64;
    let mut f2 = (((h2 >> 12) | (h3 << 14)) as u32) as u64;
    let mut f3 = (((h3 >> 18) | (h4 << 8)) as u32) as u64;

    f0 += u32::from_le_bytes(key[16..20].try_into().unwrap_or([0; 4])) as u64;
    f1 += (u32::from_le_bytes(key[20..24].try_into().unwrap_or([0; 4])) as u64) + (f0 >> 32);
    f2 += (u32::from_le_bytes(key[24..28].try_into().unwrap_or([0; 4])) as u64) + (f1 >> 32);
    f3 += (u32::from_le_bytes(key[28..32].try_into().unwrap_or([0; 4])) as u64) + (f2 >> 32);

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

fn build_poly_data(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(aad.len() + ct.len() + 48);
    out.extend_from_slice(aad);
    while !out.len().is_multiple_of(16) { out.push(0); }
    out.extend_from_slice(ct);
    while !out.len().is_multiple_of(16) { out.push(0); }
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    out
}

/// RFC 8439 ChaCha20-Poly1305 AEAD seal returning `(ciphertext, tag16)`.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 16]), String> {
    if !aead_kernel::aead_nonce_ok(nonce.len() as u64) || !aead_kernel::aead_msg_ok(plaintext.len() as u64) {
        return Err("AEAD input outside aead_kernel bounds".into());
    }
    let otk_blk = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_blk[..32]);
    let ct = chacha20_xor(key, 1, nonce, plaintext);
    let tag = poly1305_mac(&otk, &build_poly_data(aad, &ct));
    Ok((ct, tag))
}

/// RFC 8439 ChaCha20-Poly1305 AEAD open with constant-time tag verification.
pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8], tag: &[u8; 16]) -> Result<Vec<u8>, String> {
    if !aead_kernel::aead_nonce_ok(nonce.len() as u64) || !aead_kernel::aead_msg_ok(ciphertext.len() as u64) {
        return Err("AEAD input outside aead_kernel bounds".into());
    }
    let otk_blk = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_blk[..32]);
    let expected = poly1305_mac(&otk, &build_poly_data(aad, ciphertext));
    if !constant_time_eq(&expected, tag) {
        return Err("AEAD authentication tag mismatch".into());
    }
    Ok(chacha20_xor(key, 1, nonce, ciphertext))
}
