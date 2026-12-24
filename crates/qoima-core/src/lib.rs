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
//! * [`network`]: mainnet and the test networks.
//!
//! The crate is `no_std` with `alloc`, so the same code runs in the
//! desktop simulator and in the RP2350 firmware.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod account;
pub mod address;
pub mod base58;
pub mod bech32;
pub mod bip32;
pub mod bip39;
pub mod descriptor;
pub mod hex;
pub mod network;
pub mod script;
pub mod secret;
pub mod wordlist;

pub use network::Network;
