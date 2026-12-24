//! Multi-precision helpers on 64-bit limbs, little-endian limb order.
//!
//! All loops run over fixed, public lengths. Carries are propagated through
//! every limb whether or not they are zero.

/// a + b + carry, returning (sum, carry-out).
#[inline(always)]
pub(crate) fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) + (carry as u128);
    (t as u64, (t >> 64) as u64)
}

/// a - b - borrow, returning (difference, borrow-out as 0 or 1).
#[inline(always)]
pub(crate) fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
    (t as u64, ((t >> 64) as u64) & 1)
}

/// acc + a * b + carry, returning (low, high).
#[inline(always)]
pub(crate) fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = (acc as u128) + (a as u128) * (b as u128) + (carry as u128);
    (t as u64, (t >> 64) as u64)
}

/// acc += x * y. The caller guarantees the result fits in `acc`.
#[inline]
pub(crate) fn mul_acc(acc: &mut [u64], x: &[u64], y: &[u64]) {
    for (i, &xi) in x.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &yj) in y.iter().enumerate() {
            let (lo, hi) = mac(acc[i + j], xi, yj, carry);
            acc[i + j] = lo;
            carry = hi;
        }
        for a in acc.iter_mut().skip(i + y.len()) {
            let (s, c) = adc(*a, carry, 0);
            *a = s;
            carry = c;
        }
        debug_assert_eq!(carry, 0, "mul_acc overflow");
    }
}

/// 256 x 256 -> 512-bit schoolbook product.
#[inline]
pub(crate) fn mul_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut t = [0u64; 8];
    mul_acc(&mut t, a, b);
    t
}

/// a - b over four limbs, returning (difference, borrow).
#[inline(always)]
pub(crate) fn sub4(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let (d0, br) = sbb(a[0], b[0], 0);
    let (d1, br) = sbb(a[1], b[1], br);
    let (d2, br) = sbb(a[2], b[2], br);
    let (d3, br) = sbb(a[3], b[3], br);
    ([d0, d1, d2, d3], br)
}

/// a + b over four limbs, returning (sum, carry).
#[inline(always)]
pub(crate) fn add4(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let (s0, c) = adc(a[0], b[0], 0);
    let (s1, c) = adc(a[1], b[1], c);
    let (s2, c) = adc(a[2], b[2], c);
    let (s3, c) = adc(a[3], b[3], c);
    ([s0, s1, s2, s3], c)
}

/// Returns `b` where `mask` is all ones, `a` where it is zero.
#[inline(always)]
pub(crate) fn select4(a: &[u64; 4], b: &[u64; 4], mask: u64) -> [u64; 4] {
    [
        a[0] ^ (mask & (a[0] ^ b[0])),
        a[1] ^ (mask & (a[1] ^ b[1])),
        a[2] ^ (mask & (a[2] ^ b[2])),
        a[3] ^ (mask & (a[3] ^ b[3])),
    ]
}

/// Big-endian 32 bytes to limbs.
#[inline]
pub(crate) fn from_be_bytes(b: &[u8; 32]) -> [u64; 4] {
    let mut l = [0u64; 4];
    for (i, limb) in l.iter_mut().enumerate() {
        let mut w = [0u8; 8];
        w.copy_from_slice(&b[24 - 8 * i..32 - 8 * i]);
        *limb = u64::from_be_bytes(w);
    }
    l
}

/// Limbs to big-endian 32 bytes.
#[inline]
pub(crate) fn to_be_bytes(l: &[u64; 4]) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, limb) in l.iter().enumerate() {
        b[24 - 8 * i..32 - 8 * i].copy_from_slice(&limb.to_be_bytes());
    }
    b
}
