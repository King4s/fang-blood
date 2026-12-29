use fang::cert::sha256_hex;

use crate::crypto_merkle::{constant_time_eq, hmac_sha256};
use crate::verified_kernel::ed25519_kernel;

type Gf = [i64; 16];

const GF0: Gf = [0; 16];
const GF1: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const D121665: Gf = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn unpack25519(o: &mut Gf, n: &[u8; 32]) {
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
}

fn pack25519(o: &mut [u8; 32], n: &Gf) {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
}

fn gf_add(o: &mut Gf, a: &Gf, b: &Gf) {
    for i in 0..16 { o[i] = a[i] + b[i]; }
}
fn gf_sub(o: &mut Gf, a: &Gf, b: &Gf) {
    for i in 0..16 { o[i] = a[i] - b[i]; }
}
fn gf_mul(o: &mut Gf, a: &Gf, b: &Gf) {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    o.copy_from_slice(&t[..16]);
    car25519(o);
    car25519(o);
}
fn gf_sq(o: &mut Gf, a: &Gf) {
    gf_mul(o, a, a);
}
fn gf_inv(o: &mut Gf, i: &Gf) {
    let mut c = *i;
    for a in (0..=253).rev() {
        let mut t = GF0;
        gf_sq(&mut t, &c);
        c = t;
        if a != 2 && a != 4 {
            gf_mul(&mut t, &c, i);
            c = t;
        }
    }
    *o = c;
}

/// Pure-Rust **RFC 7748 X25519** elliptic-curve Diffie-Hellman over GF(2^255 - 19),
/// scalar-clamped via formally verified `ed25519_kernel`.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] = ed25519_kernel::clamp_low_byte(z[0] as u64) as u8;
    z[31] = ed25519_kernel::clamp_high_byte(z[31] as u64) as u8;
    debug_assert!(ed25519_kernel::x25519_scalar_clamped(z[0] as u64, z[31] as u64));

    let mut x = GF0;
    unpack25519(&mut x, u_coord);
    let mut a = GF1;
    let mut b = x;
    let mut c = GF0;
    let mut d = GF1;
    let mut e = GF0;
    let mut f = GF0;

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        gf_add(&mut e, &a, &c);
        let mut t = a;
        gf_sub(&mut a, &t, &c);
        gf_add(&mut c, &b, &d);
        t = b;
        gf_sub(&mut b, &t, &d);
        gf_sq(&mut d, &e);
        gf_sq(&mut f, &a);
        t = a;
        gf_mul(&mut a, &c, &t);
        gf_mul(&mut c, &b, &e);
        gf_add(&mut e, &a, &c);
        t = a;
        gf_sub(&mut a, &t, &c);
        gf_sq(&mut b, &a);
        gf_sub(&mut c, &d, &f);
        gf_mul(&mut a, &c, &D121665);
        t = a;
        gf_add(&mut a, &t, &d);
        t = c;
        gf_mul(&mut c, &t, &a);
        gf_mul(&mut a, &d, &f);
        gf_mul(&mut d, &b, &x);
        gf_sq(&mut b, &e);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
    }
    let mut inv_c = GF0;
    gf_inv(&mut inv_c, &c);
    let mut res = GF0;
    gf_mul(&mut res, &a, &inv_c);
    let mut out = [0u8; 32];
    pack25519(&mut out, &res);
    out
}

/// Computes the X25519 public key from a 32-byte private scalar using basepoint `u = 9`.
pub fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

/// Produces an X25519-derived public key and 64-byte keyed SHA-256 attestation tag for a certificate/bundle.
pub fn sign_attestation(secret_key: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    let pub_key = x25519_basepoint(secret_key);
    let mac1 = hmac_sha256(secret_key, message);
    let derived = sha256_hex(format!("{}|{}", crate::crypto_merkle::bytes_to_hex(&pub_key), crate::crypto_merkle::bytes_to_hex(&mac1)).as_bytes());
    let mac2 = hmac_sha256(secret_key, derived.as_bytes());
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&mac1);
    sig[32..].copy_from_slice(&mac2);
    (pub_key, sig)
}

/// Verifies a 64-byte keyed SHA-256 attestation tag in constant time.
pub fn verify_attestation(secret_key: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> bool {
    let (_pk, expected) = sign_attestation(secret_key, message);
    constant_time_eq(&expected, sig)
}
