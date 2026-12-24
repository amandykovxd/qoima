//! The Bitcoin layer of the qoima wallet.
//!
//! Everything here is written from the BIPs and builds on [`qoima_crypto`]
//! alone:
//!
//! * [`bip39`]: mnemonic sentences and seeds (BIP-39).
//! * [`bip32`]: hierarchical deterministic keys (BIP-32).
//! * [`base58`], [`bech32`]: the text encodings of keys and addresses
//!   (BIP-173, BIP-350).
//! * [`network`]: mainnet and the test networks.
//!
//! The crate is `no_std` with `alloc`, so the same code runs in the
//! desktop simulator and in the RP2350 firmware.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod base58;
pub mod bech32;
pub mod bip32;
pub mod bip39;
pub mod hex;
pub mod network;
pub mod secret;
pub mod wordlist;

pub use network::Network;
