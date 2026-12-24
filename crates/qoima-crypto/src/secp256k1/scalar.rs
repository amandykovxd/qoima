//! Integers mod the group order
//! n = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141
//! (SEC 2 v2.0 section 2.4.1).
//!
//! Four 64-bit limbs, always fully reduced. Products are reduced by folding
//! with 2^256 = c (mod n), where c = 2^256 - n has 129 bits.
//!
//! # Constant time
//! All arithmetic is constant time in the values: fixed-length limb loops,
//! masks instead of branches. [`Scalar::invert`] uses a public exponent.
//! [`Scalar::from_bytes_checked`] branches only on its (public) result.

use super::arith::{add4, mul_acc, mul_wide, select4, sub4};
use crate::ct::{Choice, is_zero_u64};
use crate::zeroize::Zeroize;

/// n, little-endian limbs.
pub(crate) const N: [u64; 4] =
    [0xBFD2_5E8C_D036_4141, 0xBAAE_DCE6_AF48_A03B, 0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF_FFFF_FFFF];

/// 2^256 - n, three limbs.
const NC: [u64; 3] = [0x402D_A173_2FC9_BEBF, 0x4551_2319_50B7_5FC4, 0x1];

/// floor(n / 2).
const N_HALF: [u64; 4] = [0xDFE9_2F46_681B_20A0, 0x5D57_6E73_57A4_501D, 0xFFFF_FFFF_FFFF_FFFF, 0x7FFF_FFFF_FFFF_FFFF];

/// A scalar in [0, n). Not erased on drop by itself (it is `Copy`); types
/// that hold secret scalars erase them, see [`super::SecretKey`].
#[derive(Clone, Copy)]
pub struct Scalar(pub(crate) [u64; 4]);

impl Scalar {
    /// 0.
    pub const ZERO: Scalar = Scalar([0, 0, 0, 0]);
    /// 1.
    pub const ONE: Scalar = Scalar([1, 0, 0, 0]);

    /// From a small integer.
    pub const fn from_u64(x: u64) -> Scalar {
        Scalar([x, 0, 0, 0])
    }

    /// Parses 32 big-endian bytes; `None` if the value is not below n.
    pub fn from_bytes_checked(b: &[u8; 32]) -> Option<Scalar> {
        let l = super::arith::from_be_bytes(b);
        let (_, borrow) = sub4(&l, &N);
        if borrow == 1 { Some(Scalar(l)) } else { None }
    }

    /// Interprets 32 big-endian bytes as an integer and reduces it mod n
    /// (bits2int followed by mod n, RFC 6979 section 2.3.2 and 2.3.4, for a
    /// 256-bit input).
    pub fn from_bytes_reduced(b: &[u8; 32]) -> Scalar {
        Self::reduce_once(super::arith::from_be_bytes(b))
    }

    /// 32 big-endian bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        super::arith::to_be_bytes(&self.0)
    }

    #[inline(always)]
    fn reduce_once(l: [u64; 4]) -> Scalar {
        let (d, borrow) = sub4(&l, &N);
        Scalar(select4(&d, &l, borrow.wrapping_neg()))
    }

    /// a + b mod n.
    pub fn add(&self, b: &Scalar) -> Scalar {
        let (s, carry) = add4(&self.0, &b.0);
        let (d, borrow) = sub4(&s, &N);
        let use_d = carry | (borrow ^ 1);
        Scalar(select4(&s, &d, use_d.wrapping_neg()))
    }

    /// a - b mod n.
    pub fn sub(&self, b: &Scalar) -> Scalar {
        let (d, borrow) = sub4(&self.0, &b.0);
        let m = borrow.wrapping_neg();
        let (r, _) = add4(&d, &[N[0] & m, N[1] & m, N[2] & m, N[3] & m]);
        Scalar(r)
    }

    /// -a mod n.
    pub fn neg(&self) -> Scalar {
        Scalar::ZERO.sub(self)
    }

    /// a * b mod n.
    pub fn mul(&self, b: &Scalar) -> Scalar {
        let mut t = mul_wide(&self.0, &b.0);
        let r = Self::reduce_wide(&t);
        t.zeroize();
        r
    }

    /// Reduces a 512-bit value mod n by folding the high part with
    /// 2^256 = NC (mod n) three times, then a final correction.
    fn reduce_wide(t: &[u64; 8]) -> Scalar {
        // Step 1: t_lo + t_hi * NC < 2^386, seven limbs.
        let mut m = [0u64; 7];
        m[..4].copy_from_slice(&t[..4]);
        mul_acc(&mut m, &t[4..8], &NC);
        // Step 2: m_lo + m_hi * NC, with m_hi < 2^130: < 2^260, five limbs.
        let mut m2 = [0u64; 5];
        m2[..4].copy_from_slice(&m[..4]);
        mul_acc(&mut m2, &m[4..7], &NC);
        // Step 3: m2_lo + m2[4] * NC, with m2[4] < 2^4: < 2^256 + 2^133.
        let mut m3 = [0u64; 5];
        m3[..4].copy_from_slice(&m2[..4]);
        mul_acc(&mut m3, &m2[4..5], &NC);
        debug_assert!(m3[4] <= 1);
        // Step 4: if the value is 2^256 + s (then s < 2^133), it equals
        // s + NC mod n, which fits in 256 bits.
        let mask = m3[4].wrapping_neg();
        let lo = [m3[0], m3[1], m3[2], m3[3]];
        let (r, carry) = add4(&lo, &[NC[0] & mask, NC[1] & mask, NC[2] & mask, 0]);
        debug_assert_eq!(carry, 0);
        m.zeroize();
        m2.zeroize();
        m3.zeroize();
        // Now r < 2^256 < 2n.
        Self::reduce_once(r)
    }

    /// 1 if zero.
    pub fn is_zero(&self) -> Choice {
        is_zero_u64(self.0[0] | self.0[1] | self.0[2] | self.0[3])
    }

    /// 1 if equal.
    pub fn ct_eq(&self, b: &Scalar) -> Choice {
        let x = (self.0[0] ^ b.0[0]) | (self.0[1] ^ b.0[1]) | (self.0[2] ^ b.0[2]) | (self.0[3] ^ b.0[3]);
        is_zero_u64(x)
    }

    /// 1 if the scalar is greater than n/2 (a "high S" value).
    pub fn is_high(&self) -> Choice {
        let (_, borrow) = sub4(&N_HALF, &self.0);
        Choice::from_bit(borrow as u8)
    }

    /// `b` if `c` is true, else `a`.
    pub fn select(a: &Scalar, b: &Scalar, c: Choice) -> Scalar {
        Scalar(select4(&a.0, &b.0, c.mask_u64()))
    }

    /// a^-1 mod n as a^(n-2); 0 maps to 0.
    ///
    /// # Constant time
    /// Constant time in `a`; the exponent n - 2 is a public constant.
    pub fn invert(&self) -> Scalar {
        const N_MINUS_2: [u64; 4] =
            [0xBFD2_5E8C_D036_413F, 0xBAAE_DCE6_AF48_A03B, 0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF_FFFF_FFFF];
        let mut r = Scalar::ONE;
        for i in (0..256).rev() {
            r = r.mul(&r);
            if (N_MINUS_2[i / 64] >> (i % 64)) & 1 == 1 {
                r = r.mul(self);
            }
        }
        r
    }

    /// The bit at position `i` (0 = least significant), for public
    /// scalars only.
    pub(crate) fn bit_vartime(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }
}

impl Zeroize for Scalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities() {
        let a = Scalar::from_u64(12345);
        assert!(a.mul(&a.invert()).ct_eq(&Scalar::ONE).declassify());
        let m1 = Scalar::ONE.neg();
        assert!(m1.mul(&m1).ct_eq(&Scalar::ONE).declassify());
        assert!(m1.is_high().declassify());
        assert!(!Scalar::ONE.is_high().declassify());
        assert!(!Scalar(N_HALF).is_high().declassify());
        assert!(Scalar(N_HALF).add(&Scalar::ONE).is_high().declassify());
        assert!(Scalar::from_bytes_checked(&super::super::arith::to_be_bytes(&N)).is_none());
        assert!(Scalar::from_bytes_reduced(&super::super::arith::to_be_bytes(&N)).is_zero().declassify());
    }
}
