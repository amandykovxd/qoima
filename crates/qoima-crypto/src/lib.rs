//! Cryptographic primitives for qoima, written from the specifications.
//!
//! This crate has no dependencies. Every primitive cites the section of the
//! document it implements, and every function that handles secret data states
//! its constant-time property in a `# Constant time` section. The summary of
//! those claims, and the assumptions behind them, lives in
//! `docs/threat-model.md`.
//!
//! Correctness is checked by the tests in `tests/`: official vectors (FIPS,
//! NIST CAVP, RFCs), Project Wycheproof, and differential tests against
//! libsecp256k1 and the RustCrypto crates, which are dev-dependencies only.
//!
//! The only `unsafe` code is the volatile write in [`zeroize`]; the rest of the
//! crate is checked by `deny(unsafe_code)`.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod ct;
pub mod hash;
pub mod hmac;
pub mod pbkdf2;
pub mod ripemd160;
pub mod sha256;
pub mod sha512;
pub mod zeroize;

pub use hash::HashFunction;
