//! secp256k1 keys and ECDSA.
//!
//! * Curve and encodings: SEC 1 v2.0 (sections 2.3.3 and 2.3.4 for point
//!   encoding, 4.1.3 signing, 4.1.4 verification) and SEC 2 v2.0 section
//!   2.4.1 (domain parameters).
//! * Deterministic nonces: RFC 6979 section 3.2 with HMAC-SHA256.
//! * Low-S normalisation: BIP-62 / BIP-146 (`s <= n/2`).
//! * Signature encoding: DER per ITU-T X.690 section 10 and the
//!   strict rules of BIP-66.
//!
//! # Constant time
//! Signing and public-key derivation use [`Point::mul`] and constant-time
//! scalar arithmetic on the private key and nonce. Verification, parsing and
//! serialisation handle public data only and may branch on it.

mod arith;
pub mod field;
pub mod point;
pub mod scalar;

use crate::hmac::Hmac;
use crate::sha256::Sha256;
use crate::zeroize::Zeroize;
use field::Fe;
use point::{Affine, Point};
use scalar::Scalar;

/// Errors from parsing keys and signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The secret key is zero or not below n.
    InvalidSecretKey,
    /// The public key encoding is malformed or the point is not on the curve.
    InvalidPublicKey,
    /// The signature encoding is malformed or r/s is out of range.
    InvalidSignature,
    /// A BIP-32 tweak gave an invalid key (probability about 2^-127).
    InvalidTweak,
}

/// A private key: a scalar in [1, n-1]. Erased on drop; `Debug` does not
/// print it.
pub struct SecretKey(Scalar);

impl SecretKey {
    /// Parses 32 big-endian bytes, rejecting 0 and values >= n.
    pub fn from_bytes(b: &[u8; 32]) -> Result<SecretKey, Error> {
        match Scalar::from_bytes_checked(b) {
            Some(s) if !s.is_zero().declassify() => Ok(SecretKey(s)),
            _ => Err(Error::InvalidSecretKey),
        }
    }

    /// The 32-byte big-endian encoding. The caller must erase it.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The public key d * G.
    pub fn public_key(&self) -> PublicKey {
        let p = Point::generator().mul(&self.0);
        PublicKey(p.to_affine().expect("d in [1, n-1] so dG is not the identity"))
    }

    /// (self + t) mod n, as BIP-32 private child derivation needs
    /// (`parse256(IL) + k_par`). `t` is given as 32 bytes and must be < n.
    pub fn add_tweak(&self, t: &[u8; 32]) -> Result<SecretKey, Error> {
        let t = Scalar::from_bytes_checked(t).ok_or(Error::InvalidTweak)?;
        let r = self.0.add(&t);
        if r.is_zero().declassify() {
            return Err(Error::InvalidTweak);
        }
        Ok(SecretKey(r))
    }

    /// The scalar. Internal use: signing.
    pub(crate) fn scalar(&self) -> &Scalar {
        &self.0
    }
}

impl Clone for SecretKey {
    fn clone(&self) -> Self {
        SecretKey(self.0)
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// A public key: a point on the curve other than the identity.
#[derive(Clone, Copy)]
pub struct PublicKey(Affine);

impl PublicKey {
    /// Parses a compressed (33 bytes, SEC 1 section 2.3.4) or uncompressed
    /// (65 bytes) point. Hybrid encodings (0x06/0x07) are rejected.
    pub fn from_slice(b: &[u8]) -> Result<PublicKey, Error> {
        match (b.len(), b.first()) {
            (33, Some(&tag @ (0x02 | 0x03))) => {
                let x = Fe::from_bytes(b[1..33].try_into().expect("32")).ok_or(Error::InvalidPublicKey)?;
                let odd = crate::ct::Choice::from_bit(tag & 1);
                Affine::decompress(&x, odd).map(PublicKey).ok_or(Error::InvalidPublicKey)
            }
            (65, Some(0x04)) => {
                let x = Fe::from_bytes(b[1..33].try_into().expect("32")).ok_or(Error::InvalidPublicKey)?;
                let y = Fe::from_bytes(b[33..65].try_into().expect("32")).ok_or(Error::InvalidPublicKey)?;
                let a = Affine { x, y };
                if a.is_on_curve().declassify() { Ok(PublicKey(a)) } else { Err(Error::InvalidPublicKey) }
            }
            _ => Err(Error::InvalidPublicKey),
        }
    }

    /// The 33-byte compressed encoding (SEC 1 section 2.3.3).
    pub fn serialize(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = 0x02 | self.0.y.is_odd().unwrap_u8();
        out[1..].copy_from_slice(&self.0.x.to_bytes());
        out
    }

    /// The 65-byte uncompressed encoding.
    pub fn serialize_uncompressed(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&self.0.x.to_bytes());
        out[33..].copy_from_slice(&self.0.y.to_bytes());
        out
    }

    /// self + t * G, as BIP-32 public child derivation needs
    /// (`point(parse256(IL)) + K_par`). `t` must be < n and the result must
    /// not be the identity.
    pub fn add_exp_tweak(&self, t: &[u8; 32]) -> Result<PublicKey, Error> {
        let t = Scalar::from_bytes_checked(t).ok_or(Error::InvalidTweak)?;
        let p = Point::generator().mul(&t).add(&Point::from_affine(&self.0));
        p.to_affine().map(PublicKey).ok_or(Error::InvalidTweak)
    }

    /// x * self for a secret scalar x: the ECDH shared point's x coordinate
    /// (SEC 1 section 3.3.1). Used by tests against Wycheproof's ECDH
    /// vectors to exercise point decoding and scalar multiplication.
    pub fn ecdh_x(&self, sk: &SecretKey) -> [u8; 32] {
        let p = Point::from_affine(&self.0).mul(sk.scalar());
        // The curve has prime order and sk != 0, so the result is not the identity.
        p.to_affine().expect("prime order").x.to_bytes()
    }

    fn point(&self) -> Point {
        Point::from_affine(&self.0)
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, o: &PublicKey) -> bool {
        (self.0.x.ct_eq(&o.0.x) & self.0.y.ct_eq(&o.0.y)).declassify()
    }
}

impl Eq for PublicKey {}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PublicKey(")?;
        for b in self.serialize() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// An ECDSA signature (r, s), both in [1, n-1].
#[derive(Clone, Copy)]
pub struct Signature {
    r: Scalar,
    s: Scalar,
}

/// A DER-encoded signature: at most 72 bytes.
#[derive(Clone, Copy)]
pub struct DerSignature {
    buf: [u8; 72],
    len: usize,
}

impl AsRef<[u8]> for DerSignature {
    fn as_ref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Parses one DER INTEGER holding a positive value below 2^256, returning
/// the 32-byte big-endian value and the remaining input.
fn der_integer(b: &[u8]) -> Result<([u8; 32], &[u8]), Error> {
    let e = Error::InvalidSignature;
    if b.len() < 2 || b[0] != 0x02 {
        return Err(e);
    }
    let len = b[1] as usize;
    // Short-form length only (lengths here are < 128; long form for them is
    // not DER). Zero-length integers are invalid.
    if b[1] & 0x80 != 0 || len == 0 || b.len() < 2 + len {
        return Err(e);
    }
    let v = &b[2..2 + len];
    // Negative numbers are invalid.
    if v[0] & 0x80 != 0 {
        return Err(e);
    }
    // Minimal encoding: a leading zero is allowed only before a byte with
    // its top bit set.
    if len > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
        return Err(e);
    }
    let v = if v[0] == 0 { &v[1..] } else { v };
    if v.len() > 32 {
        return Err(e);
    }
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    Ok((out, &b[2 + len..]))
}

fn der_put_integer(out: &mut [u8; 72], pos: &mut usize, v: &[u8; 32]) {
    let mut start = 0;
    while start < 31 && v[start] == 0 {
        start += 1;
    }
    let pad = v[start] & 0x80 != 0;
    let len = 32 - start + usize::from(pad);
    out[*pos] = 0x02;
    out[*pos + 1] = len as u8;
    *pos += 2;
    if pad {
        out[*pos] = 0;
        *pos += 1;
    }
    out[*pos..*pos + 32 - start].copy_from_slice(&v[start..]);
    *pos += 32 - start;
}

impl Signature {
    fn from_scalars(r: [u8; 32], s: [u8; 32]) -> Result<Signature, Error> {
        let r = Scalar::from_bytes_checked(&r).ok_or(Error::InvalidSignature)?;
        let s = Scalar::from_bytes_checked(&s).ok_or(Error::InvalidSignature)?;
        if r.is_zero().declassify() || s.is_zero().declassify() {
            return Err(Error::InvalidSignature);
        }
        Ok(Signature { r, s })
    }

    /// Parses a strict DER signature (BIP-66 rules): SEQUENCE of two
    /// minimal positive INTEGERs, nothing trailing, r and s in [1, n-1].
    pub fn from_der(b: &[u8]) -> Result<Signature, Error> {
        let e = Error::InvalidSignature;
        if b.len() < 2 || b[0] != 0x30 || b[1] & 0x80 != 0 || b[1] as usize != b.len() - 2 {
            return Err(e);
        }
        let (r, rest) = der_integer(&b[2..])?;
        let (s, rest) = der_integer(rest)?;
        if !rest.is_empty() {
            return Err(e);
        }
        Self::from_scalars(r, s)
    }

    /// Parses the 64-byte r || s form.
    pub fn from_compact(b: &[u8]) -> Result<Signature, Error> {
        if b.len() != 64 {
            return Err(Error::InvalidSignature);
        }
        Self::from_scalars(b[..32].try_into().expect("32"), b[32..].try_into().expect("32"))
    }

    /// DER encoding.
    pub fn to_der(&self) -> DerSignature {
        let mut buf = [0u8; 72];
        let mut pos = 2;
        der_put_integer(&mut buf, &mut pos, &self.r.to_bytes());
        der_put_integer(&mut buf, &mut pos, &self.s.to_bytes());
        buf[0] = 0x30;
        buf[1] = (pos - 2) as u8;
        DerSignature { buf, len: pos }
    }

    /// r || s.
    pub fn to_compact(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.r.to_bytes());
        out[32..].copy_from_slice(&self.s.to_bytes());
        out
    }

    /// True if s <= n/2.
    pub fn is_low_s(&self) -> bool {
        !self.s.is_high().declassify()
    }

    /// The same signature with s replaced by n - s if s > n/2.
    pub fn normalize_s(&self) -> Signature {
        let high = self.s.is_high();
        Signature { r: self.r, s: Scalar::select(&self.s, &self.s.neg(), high) }
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Signature(")?;
        for b in self.to_compact() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// The RFC 6979 section 3.2 generator for k, with HMAC-SHA256 and
/// qlen = hlen = 256 (so bits2int is the identity on a 32-byte block).
struct Rfc6979 {
    k: [u8; 32],
    v: [u8; 32],
}

impl Rfc6979 {
    fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
        let mut m = Hmac::<Sha256>::new(key);
        for p in parts {
            m.update(p);
        }
        m.finalize()
    }

    /// Steps 3.2.b-3.2.g. `x` is int2octets(private key), `h` is
    /// bits2octets(H(m)) = int2octets(bits2int(H(m)) mod n).
    fn new(x: &[u8; 32], h: &[u8; 32]) -> Self {
        let v = [0x01u8; 32];
        let k = [0x00u8; 32];
        let k = Self::hmac(&k, &[&v, &[0x00], x, h]);
        let v = Self::hmac(&k, &[&v]);
        let k = Self::hmac(&k, &[&v, &[0x01], x, h]);
        let v = Self::hmac(&k, &[&v]);
        Rfc6979 { k, v }
    }

    /// Step 3.2.h: the next candidate T (one HMAC output, since
    /// qlen = 256 = hlen). The caller checks 1 <= k < n and, if the
    /// candidate is rejected (or gives r = 0 or s = 0), calls `retry`.
    fn candidate(&mut self) -> [u8; 32] {
        self.v = Self::hmac(&self.k, &[&self.v]);
        self.v
    }

    /// Step 3.2.h.3: K = HMAC_K(V || 0x00), V = HMAC_K(V).
    fn retry(&mut self) {
        self.k = Self::hmac(&self.k, &[&self.v, &[0x00]]);
        self.v = Self::hmac(&self.k, &[&self.v]);
    }
}

impl Drop for Rfc6979 {
    fn drop(&mut self) {
        self.k.zeroize();
        self.v.zeroize();
    }
}

/// Signs a 32-byte message hash (SEC 1 section 4.1.3) with an RFC 6979
/// nonce and returns a low-S signature.
///
/// # Constant time
/// The nonce k, the private key d and the products k^-1 and r * d are
/// handled with constant-time scalar code and the fixed-window point
/// multiplication. The loop that rejects a candidate k >= n (or r = 0,
/// s = 0) branches, but each of those events has probability below 2^-127.
/// The final low-S negation is a masked select.
pub fn sign(sk: &SecretKey, msg32: &[u8; 32]) -> Signature {
    let z = Scalar::from_bytes_reduced(msg32);
    let mut x = sk.to_bytes();
    let mut rfc = Rfc6979::new(&x, &z.to_bytes());
    x.zeroize();
    let g = Point::generator();
    loop {
        let mut t = rfc.candidate();
        let k = Scalar::from_bytes_checked(&t);
        t.zeroize();
        let Some(mut k) = k else {
            rfc.retry();
            continue;
        };
        if k.is_zero().declassify() {
            rfc.retry();
            continue;
        }
        let big_r = g.mul(&k).to_affine().expect("k in [1, n-1]");
        let r = Scalar::from_bytes_reduced(&big_r.x.to_bytes());
        let mut kinv = k.invert();
        let mut rd = r.mul(sk.scalar());
        let s = kinv.mul(&z.add(&rd));
        k.zeroize();
        kinv.zeroize();
        rd.zeroize();
        if r.is_zero().declassify() || s.is_zero().declassify() {
            rfc.retry();
            continue;
        }
        let high = s.is_high();
        return Signature { r, s: Scalar::select(&s, &s.neg(), high) };
    }
}

/// Verifies an ECDSA signature over a 32-byte message hash (SEC 1 section
/// 4.1.4). Accepts high-S signatures; see [`verify_low_s`] for the
/// Bitcoin rule.
pub fn verify(pk: &PublicKey, msg32: &[u8; 32], sig: &Signature) -> bool {
    let z = Scalar::from_bytes_reduced(msg32);
    let w = sig.s.invert();
    let u1 = z.mul(&w);
    let u2 = sig.r.mul(&w);
    let big_r = Point::generator().mul_vartime(&u1).add(&pk.point().mul_vartime(&u2));
    match big_r.to_affine() {
        None => false,
        Some(a) => {
            // x(R) is below p; reduce it mod n and compare with r.
            let v = Scalar::from_bytes_reduced(&a.x.to_bytes());
            v.ct_eq(&sig.r).declassify()
        }
    }
}

/// Verifies like [`verify`] but also requires s <= n/2 (BIP-146 LOW_S).
pub fn verify_low_s(pk: &PublicKey, msg32: &[u8; 32], sig: &Signature) -> bool {
    sig.is_low_s() && verify(pk, msg32, sig)
}
