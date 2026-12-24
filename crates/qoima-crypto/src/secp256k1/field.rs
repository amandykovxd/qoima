//! The base field of secp256k1, integers mod
//! p = 2^256 - 2^32 - 977 (SEC 2 v2.0 section 2.4.1).
//!
//! Elements are four 64-bit limbs and always fully reduced (< p), so
//! equality and parity are plain limb operations. Multiplication computes
//! the 512-bit product and folds the high half using
//! 2^256 = 2^32 + 977 (mod p).
//!
//! # Constant time
//! Every operation except [`Fe::pow_vartime_exp`]'s dependence on its
//! (public) exponent runs in time independent of the values: no branches,
//! no secret-dependent indices; conditional subtraction uses masks.
//! Assumes the target's 64x64->128 multiply (or its 32-bit emulation) is
//! constant time.

use super::arith::{adc, add4, mac, mul_wide, select4, sub4};
use crate::ct::{Choice, is_zero_u64};

/// p, little-endian limbs.
pub(crate) const P: [u64; 4] =
    [0xFFFF_FFFE_FFFF_FC2F, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF];

/// 2^256 mod p = 2^32 + 977.
const R: u64 = 0x1_0000_03D1;

/// A field element in [0, p).
#[derive(Clone, Copy)]
pub struct Fe(pub(crate) [u64; 4]);

impl Fe {
    /// 0.
    pub const ZERO: Fe = Fe([0, 0, 0, 0]);
    /// 1.
    pub const ONE: Fe = Fe([1, 0, 0, 0]);

    /// From a small integer.
    pub const fn from_u64(x: u64) -> Fe {
        Fe([x, 0, 0, 0])
    }

    /// Parses 32 big-endian bytes; `None` if the value is not below p.
    ///
    /// # Constant time
    /// The range check runs in constant time; only its public outcome
    /// branches.
    pub fn from_bytes(b: &[u8; 32]) -> Option<Fe> {
        let l = super::arith::from_be_bytes(b);
        let (_, borrow) = sub4(&l, &P);
        // borrow == 1 means l < p.
        if borrow == 1 { Some(Fe(l)) } else { None }
    }

    /// 32 big-endian bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        super::arith::to_be_bytes(&self.0)
    }

    /// Subtracts p once if the value (known to be < 2p and < 2^256) is >= p.
    #[inline(always)]
    fn reduce_once(l: [u64; 4]) -> Fe {
        let (d, borrow) = sub4(&l, &P);
        // Keep l if l < p (borrow), else d.
        Fe(select4(&d, &l, borrow.wrapping_neg()))
    }

    /// a + b mod p.
    #[inline]
    pub fn add(&self, b: &Fe) -> Fe {
        let (s, carry) = add4(&self.0, &b.0);
        let (d, borrow) = sub4(&s, &P);
        // The true sum is s + carry * 2^256 < 2p. Subtract p when the sum
        // overflowed or when s >= p.
        let use_d = carry | (borrow ^ 1);
        Fe(select4(&s, &d, use_d.wrapping_neg()))
    }

    /// a - b mod p.
    #[inline]
    pub fn sub(&self, b: &Fe) -> Fe {
        let (d, borrow) = sub4(&self.0, &b.0);
        let m = borrow.wrapping_neg();
        let (r, _) = add4(&d, &[P[0] & m, P[1] & m, P[2] & m, P[3] & m]);
        Fe(r)
    }

    /// -a mod p.
    #[inline]
    pub fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    /// 2a mod p.
    #[inline]
    pub fn double(&self) -> Fe {
        self.add(self)
    }

    /// a * b mod p.
    #[inline]
    pub fn mul(&self, b: &Fe) -> Fe {
        Self::reduce_wide(mul_wide(&self.0, &b.0))
    }

    /// a^2 mod p.
    #[inline]
    pub fn square(&self) -> Fe {
        self.mul(self)
    }

    /// a * k mod p for a small public constant k.
    #[inline]
    pub fn mul_small(&self, k: u64) -> Fe {
        self.mul(&Fe::from_u64(k))
    }

    /// Reduces a 512-bit value mod p.
    fn reduce_wide(t: [u64; 8]) -> Fe {
        // Fold 1: lo + hi * R, at most 256 + 34 bits.
        let (r0, c) = mac(t[0], t[4], R, 0);
        let (r1, c) = mac(t[1], t[5], R, c);
        let (r2, c) = mac(t[2], t[6], R, c);
        let (r3, c) = mac(t[3], t[7], R, c);
        let r4 = c;
        // Fold 2: the top limb (< 2^34) times R (< 2^67) into the rest.
        let (s0, c) = mac(r0, r4, R, 0);
        let (s1, c) = adc(r1, 0, c);
        let (s2, c) = adc(r2, 0, c);
        let (s3, c) = adc(r3, 0, c);
        // A carry out here means the value is 2^256 + s with s small, which
        // is s + R mod p and cannot overflow again.
        let (u0, c2) = adc(s0, R & c.wrapping_neg(), 0);
        let (u1, c2) = adc(s1, 0, c2);
        let (u2, c2) = adc(s2, 0, c2);
        let (u3, c2) = adc(s3, 0, c2);
        debug_assert_eq!(c2, 0);
        Self::reduce_once([u0, u1, u2, u3])
    }

    /// 1 if the element is zero.
    #[inline]
    pub fn is_zero(&self) -> Choice {
        is_zero_u64(self.0[0] | self.0[1] | self.0[2] | self.0[3])
    }

    /// 1 if the elements are equal.
    #[inline]
    pub fn ct_eq(&self, b: &Fe) -> Choice {
        let x = (self.0[0] ^ b.0[0]) | (self.0[1] ^ b.0[1]) | (self.0[2] ^ b.0[2]) | (self.0[3] ^ b.0[3]);
        is_zero_u64(x)
    }

    /// 1 if the (reduced) element is odd.
    #[inline]
    pub fn is_odd(&self) -> Choice {
        Choice::from_bit((self.0[0] & 1) as u8)
    }

    /// `b` if `c` is true, else `a`.
    #[inline]
    pub fn select(a: &Fe, b: &Fe, c: Choice) -> Fe {
        Fe(select4(&a.0, &b.0, c.mask_u64()))
    }

    /// a^e mod p for a public exponent e (little-endian limbs).
    ///
    /// # Constant time
    /// Constant time in the base; the sequence of squarings and
    /// multiplications depends on the exponent, which must be public.
    pub fn pow_vartime_exp(&self, e: &[u64; 4]) -> Fe {
        let mut r = Fe::ONE;
        for i in (0..256).rev() {
            r = r.square();
            if (e[i / 64] >> (i % 64)) & 1 == 1 {
                r = r.mul(self);
            }
        }
        r
    }

    /// a^-1 mod p by Fermat's little theorem (a^(p-2)); 0 maps to 0.
    ///
    /// # Constant time
    /// Constant time: the exponent p - 2 is a public constant.
    pub fn invert(&self) -> Fe {
        const P_MINUS_2: [u64; 4] =
            [0xFFFF_FFFE_FFFF_FC2D, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF];
        self.pow_vartime_exp(&P_MINUS_2)
    }

    /// A square root if one exists. Since p = 3 (mod 4), a candidate is
    /// a^((p+1)/4); it is checked by squaring.
    ///
    /// # Constant time
    /// The exponentiation is constant time; the returned `Choice` says
    /// whether the root exists.
    pub fn sqrt(&self) -> (Fe, Choice) {
        const P_PLUS_1_DIV_4: [u64; 4] =
            [0xFFFF_FFFF_BFFF_FF0C, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, 0x3FFF_FFFF_FFFF_FFFF];
        let r = self.pow_vartime_exp(&P_PLUS_1_DIV_4);
        let ok = r.square().ct_eq(self);
        (r, ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_identities() {
        let a = Fe::from_u64(5);
        let b = Fe::from_u64(7);
        assert!(a.add(&b).ct_eq(&Fe::from_u64(12)).declassify());
        assert!(a.sub(&b).add(&b).ct_eq(&a).declassify());
        assert!(a.mul(&b).ct_eq(&Fe::from_u64(35)).declassify());
        assert!(a.mul(&a.invert()).ct_eq(&Fe::ONE).declassify());
        // p - 1 squared is 1.
        let m1 = Fe::ONE.neg();
        assert!(m1.square().ct_eq(&Fe::ONE).declassify());
        assert!(Fe::ZERO.neg().is_zero().declassify());
        let (r, ok) = Fe::from_u64(4).sqrt();
        assert!(ok.declassify());
        assert!(r.square().ct_eq(&Fe::from_u64(4)).declassify());
        assert!(Fe::from_bytes(&super::super::arith::to_be_bytes(&P)).is_none());
    }
}
