//! The Bitcoin layer of the qoima wallet.
//!
//! Everything here is written from the BIPs and builds on [`qoima_crypto`]
//! alone:
//!
//! * [`bip39`]: mnemonic sentences and seeds (BIP-39).
//! * [`bip32`]: hierarchical deterministic keys (BIP-32).
//! * [`account`]: single-signature native SegWit accounts (BIP-84) and
//!   their output descriptors (BIP-380, BIP-381, BIP-389, BIP-404).
//! * [`base58`], [`bech32`], [`address`], [`script`]: encodings and
//!   addresses (BIP-173, BIP-350).
//! * [`tx`], [`sighash`]: transactions (BIP-144) and the SegWit v0
//!   signature hash (BIP-143).
//! * [`psbt`]: partially signed transactions, version 0 (BIP-174).
//! * [`review`]: the model the device screen shows before signing, and
//!   signing itself, which needs an explicit approval.
//! * [`screen`]: what the device shows, as data, so the simulator and
//!   the firmware display the same thing.
//! * [`selftest`]: known-answer tests the firmware runs at boot.
//!
//! The crate is `no_std` with `alloc`, so the same code runs in the
//! desktop simulator and in the RP2350 firmware.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod account;
pub mod address;
pub mod amount;
pub mod base58;
pub mod base64;
pub mod bech32;
pub mod bip32;
pub mod bip39;
pub mod descriptor;
pub mod encode;
pub mod hex;
pub mod network;
pub mod psbt;
pub mod review;
pub mod screen;
pub mod script;
pub mod secret;
pub mod selftest;
pub mod sighash;
pub mod tx;
pub mod wordlist;

pub use network::Network;
