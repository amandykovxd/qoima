//! Encrypted storage of the qoima wallet.
//!
//! What is stored, and how, is specified byte for byte in
//! `docs/format.md`. In short:
//!
//! * A random 32-byte data key encrypts every record with
//!   XChaCha20-Poly1305. The record header (format version, record type,
//!   record id) is the associated data, so a record cannot be moved to
//!   another slot or type without failing authentication.
//! * The data key is stored wrapped under a key-encryption key:
//!   `HMAC-SHA256(device secret, "qoima/kek/v1" || Argon2id(PIN, salt))`.
//!   The device secret never leaves the device (a file in the simulator,
//!   OTP on the RP2350), so the stored files alone are not enough for an
//!   offline PIN search.
//! * A failure counter is written before every PIN check and reset after a
//!   correct PIN. After `max_failures` wrong PINs in a row the keys are
//!   erased.
//!
//! [`device`] holds that logic over a [`device::Store`], [`format`] the byte
//! layout, [`entry`] the contents of the records.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod device;
pub mod entry;
pub mod format;

pub use device::{Device, Error, Slot, Store, Unlocked};
pub use entry::{Entry, Kind, Text};
