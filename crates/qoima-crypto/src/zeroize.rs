//! Erasing secrets from memory.
//!
//! A plain `buf.fill(0)` right before a buffer goes out of scope is a dead
//! store, and the optimizer may delete it. Volatile writes are never removed,
//! and the compiler fence afterwards keeps later code from being reordered in
//! front of the erase.
//!
//! This does not reach copies the compiler made on its own (spilled registers,
//! moved values). Types that hold secrets avoid needless moves, and the
//! threat model lists the residue as a known limit.

// Volatile writes need `unsafe`; there is no safe way in Rust to stop the
// optimizer from removing a store to memory that is about to be freed. This is
// the only module that opts out of `deny(unsafe_code)`.
#![allow(unsafe_code)]

use core::sync::atomic::{Ordering, compiler_fence};

/// Types whose contents can be erased in place.
pub trait Zeroize {
    /// Overwrites the value with zeros.
    fn zeroize(&mut self);
}

macro_rules! impl_zeroize_int {
    ($($t:ty),*) => {$(
        impl Zeroize for $t {
            #[inline]
            fn zeroize(&mut self) {
                // SAFETY: `self` is a valid, aligned, exclusive reference to
                // an initialized integer, so a volatile write through it is
                // sound.
                unsafe { core::ptr::write_volatile(self, 0) };
                compiler_fence(Ordering::SeqCst);
            }
        }

        impl Zeroize for [$t] {
            #[inline]
            fn zeroize(&mut self) {
                for x in self.iter_mut() {
                    // SAFETY: each element is a valid, aligned, exclusive
                    // reference into the slice.
                    unsafe { core::ptr::write_volatile(x, 0) };
                }
                compiler_fence(Ordering::SeqCst);
            }
        }

        impl<const N: usize> Zeroize for [$t; N] {
            #[inline]
            fn zeroize(&mut self) {
                self.as_mut_slice().zeroize();
            }
        }
    )*};
}

impl_zeroize_int!(u8, u16, u32, u64, usize);

impl<const N: usize, const M: usize> Zeroize for [[u64; M]; N] {
    fn zeroize(&mut self) {
        for row in self.iter_mut() {
            row.zeroize();
        }
    }
}

/// Erases a slice of 1 KiB Argon2 blocks.
impl Zeroize for [[u64; 128]] {
    fn zeroize(&mut self) {
        for row in self.iter_mut() {
            row.zeroize();
        }
    }
}

#[cfg(feature = "alloc")]
impl Zeroize for alloc::vec::Vec<u8> {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
        // Also wipe spare capacity left over from earlier, longer contents.
        let spare = self.spare_capacity_mut();
        for x in spare.iter_mut() {
            // SAFETY: writing a `MaybeUninit<u8>` through a valid exclusive
            // reference is always sound; we never read it.
            unsafe { core::ptr::write_volatile(x, core::mem::MaybeUninit::new(0)) };
        }
        compiler_fence(Ordering::SeqCst);
        self.clear();
    }
}

/// Owns a value and erases it when dropped.
pub struct Zeroizing<T: Zeroize>(T);

impl<T: Zeroize> Zeroizing<T> {
    /// Wraps `value`.
    pub fn new(value: T) -> Self {
        Zeroizing(value)
    }
}

impl<T: Zeroize> core::ops::Deref for Zeroizing<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> core::ops::DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> core::fmt::Debug for Zeroizing<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Zeroizing(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erases() {
        let mut a = [0xffu8; 33];
        a.zeroize();
        assert_eq!(a, [0u8; 33]);
        let mut b = [u64::MAX; 4];
        b.zeroize();
        assert_eq!(b, [0; 4]);
        let mut c = 7u32;
        c.zeroize();
        assert_eq!(c, 0);
    }
}
