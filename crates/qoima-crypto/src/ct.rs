//! Constant-time building blocks.
//!
//! A [`Choice`] carries a secret-dependent truth value as `0` or `1`. Code that
//! handles secrets combines choices with bit operations and turns them into
//! masks; it never branches on them. Converting a `Choice` to `bool` is a
//! declassification and is only done on values that are public by design
//! (for example "did this MAC verify").
//!
//! # Assumptions
//!
//! Rust gives no constant-time guarantee. These helpers rely on the usual
//! practice: values pass through [`core::hint::black_box`] before they become
//! masks, which stops LLVM from proving they are 0/1 and rewriting the
//! selection as a branch. The generated code for the targets we ship is meant
//! to be inspected (see `docs/threat-model.md`), and `tools/ct-check` runs a
//! statistical timing test on the host.

use core::hint::black_box;
use core::ops::{BitAnd, BitOr, Not};

/// A secret truth value, `0` or `1`.
#[derive(Clone, Copy)]
pub struct Choice(u8);

impl Choice {
    /// Logical true.
    pub const TRUE: Choice = Choice(1);
    /// Logical false.
    pub const FALSE: Choice = Choice(0);

    /// Builds a choice from a bit. `bit` must be 0 or 1.
    #[inline]
    pub fn from_bit(bit: u8) -> Self {
        debug_assert!(bit <= 1);
        Choice(black_box(bit & 1))
    }

    /// Returns 0 or 1.
    #[inline]
    pub fn unwrap_u8(self) -> u8 {
        self.0
    }

    /// Declassifies the choice. Only call this on results that may be public.
    #[inline]
    pub fn declassify(self) -> bool {
        black_box(self.0) == 1
    }

    /// All ones if true, zero if false.
    #[inline]
    pub fn mask_u64(self) -> u64 {
        (black_box(self.0) as u64).wrapping_neg()
    }

    /// All ones if true, zero if false.
    #[inline]
    pub fn mask_u32(self) -> u32 {
        (black_box(self.0) as u32).wrapping_neg()
    }

    /// All ones if true, zero if false.
    #[inline]
    pub fn mask_u8(self) -> u8 {
        black_box(self.0).wrapping_neg()
    }
}

impl BitAnd for Choice {
    type Output = Choice;
    #[inline]
    fn bitand(self, rhs: Choice) -> Choice {
        Choice(self.0 & rhs.0)
    }
}

impl BitOr for Choice {
    type Output = Choice;
    #[inline]
    fn bitor(self, rhs: Choice) -> Choice {
        Choice(self.0 | rhs.0)
    }
}

impl Not for Choice {
    type Output = Choice;
    #[inline]
    fn not(self) -> Choice {
        Choice(self.0 ^ 1)
    }
}

impl core::fmt::Debug for Choice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Printing a choice would leak it; tests that need the value call
        // `declassify` explicitly.
        f.write_str("Choice(..)")
    }
}

/// `1` if `x == 0`, without branching.
///
/// Both the input and the computed bit pass through
/// [`core::hint::black_box`], so the optimizer cannot see that the result
/// only depends on `x == 0` and turn it into a compare-and-branch. This is
/// best effort: `black_box` is documented as a hint, not a guarantee.
#[inline]
pub fn is_zero_u64(x: u64) -> Choice {
    let x = black_box(x);
    // (x | -x) has its top bit set exactly when x != 0.
    let nonzero = black_box((x | x.wrapping_neg()) >> 63);
    Choice::from_bit((nonzero ^ 1) as u8)
}

/// `1` if `a == b`, without branching.
#[inline]
pub fn eq_u64(a: u64, b: u64) -> Choice {
    is_zero_u64(a ^ b)
}

/// `1` if `a < b` (unsigned), without branching.
#[inline]
pub fn lt_u64(a: u64, b: u64) -> Choice {
    let (_, borrow) = a.overflowing_sub(black_box(b));
    Choice::from_bit(borrow as u8)
}

/// Returns `b` if `choice` is true, `a` otherwise.
#[inline]
pub fn select_u64(a: u64, b: u64, choice: Choice) -> u64 {
    a ^ (choice.mask_u64() & (a ^ b))
}

/// Returns `b` if `choice` is true, `a` otherwise.
#[inline]
pub fn select_u32(a: u32, b: u32, choice: Choice) -> u32 {
    a ^ (choice.mask_u32() & (a ^ b))
}

/// Compares two byte strings.
///
/// The lengths are treated as public: strings of different length compare
/// unequal immediately. For equal lengths every byte is read and the running
/// time does not depend on where they differ.
///
/// # Constant time
/// Constant time in the contents of `a` and `b`; variable in their lengths.
/// The accumulator passes through [`core::hint::black_box`] after every
/// byte, so the optimizer cannot stop the loop once it has seen a
/// difference. That is best effort, as for [`is_zero_u64`].
pub fn eq_bytes(a: &[u8], b: &[u8]) -> Choice {
    if a.len() != b.len() {
        return Choice::FALSE;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc = black_box(acc | (x ^ y));
    }
    is_zero_u64(acc as u64)
}

/// Copies `src` into `dst` if `choice` is true, leaves `dst` alone otherwise.
///
/// # Constant time
/// Reads and writes every byte of both slices whatever `choice` is.
pub fn conditional_copy(dst: &mut [u8], src: &[u8], choice: Choice) {
    assert_eq!(dst.len(), src.len());
    let m = choice.mask_u8();
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= m & (*d ^ *s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        assert!(is_zero_u64(0).declassify());
        assert!(!is_zero_u64(1).declassify());
        assert!(!is_zero_u64(u64::MAX).declassify());
        assert!(!is_zero_u64(1 << 63).declassify());
        assert!(eq_u64(5, 5).declassify());
        assert!(!eq_u64(5, 6).declassify());
        assert!(lt_u64(1, 2).declassify());
        assert!(!lt_u64(2, 2).declassify());
        assert!(!lt_u64(3, 2).declassify());
        assert_eq!(select_u64(1, 2, Choice::TRUE), 2);
        assert_eq!(select_u64(1, 2, Choice::FALSE), 1);
        assert!(eq_bytes(b"abc", b"abc").declassify());
        assert!(!eq_bytes(b"abc", b"abd").declassify());
        assert!(!eq_bytes(b"abc", b"ab").declassify());
        assert!(eq_bytes(b"", b"").declassify());
        let mut d = [1u8, 2, 3];
        conditional_copy(&mut d, &[4, 5, 6], Choice::FALSE);
        assert_eq!(d, [1, 2, 3]);
        conditional_copy(&mut d, &[4, 5, 6], Choice::TRUE);
        assert_eq!(d, [4, 5, 6]);
    }
}
