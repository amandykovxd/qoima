//! Air-gap transport for the qoima wallet.
//!
//! The device has no network and no USB data link. Data moves as text in
//! QR codes, in the formats other wallets already read:
//!
//! * [`cbor`]: the subset of CBOR (RFC 8949) the formats below need,
//!   with deterministic encoding enforced on decode.
//! * [`bytewords`]: Bytewords with a CRC-32 checksum (BCR-2020-012).
//! * [`fountain`]: the fountain code behind animated QR codes
//!   (BCR-2024-001), with its Xoshiro256** generator in [`xoshiro`].
//! * [`ur`]: Uniform Resources, single and multi-part (BCR-2020-005).
//! * [`registry`]: the `crypto-psbt`, `crypto-account` and
//!   `crypto-output` types (BCR-2020-006, -007, -010, -015).
//! * [`qr`]: a QR code encoder (ISO/IEC 18004), byte mode.
//!
//! Everything here handles public data only: PSBTs and extended public
//! keys. Nothing in this crate sees a private key.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod bytewords;
mod bytewords_table;
pub mod cbor;
pub mod crc32;
pub mod fountain;
pub mod qr;
pub mod registry;
pub mod ur;
pub mod xoshiro;
