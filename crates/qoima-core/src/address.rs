//! Addresses: output scripts in the text form people copy and compare.
//!
//! * P2PKH and P2SH: Base58Check with the network's version byte
//!   (Bitcoin Core `src/key_io.cpp`, `DestinationEncoder`).
//! * Witness programs: BIP-173 / BIP-350 via [`crate::bech32`]. Addresses
//!   are produced in lower case.

use crate::base58;
use crate::bech32;
use crate::network::Network;
use crate::script::{self, ScriptKind};
use alloc::string::String;
use alloc::vec::Vec;

/// Why an address string was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressError {
    /// Neither a valid Base58Check nor a valid SegWit address.
    Invalid,
    /// Valid, but for a different network.
    WrongNetwork,
}

impl core::fmt::Display for AddressError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            AddressError::Invalid => "invalid address",
            AddressError::WrongNetwork => "address is for a different network",
        })
    }
}

/// The address of an output script, or `None` if the script has no
/// address form (null data, non-standard).
pub fn from_script(spk: &[u8], network: Network) -> Option<String> {
    let kind = network.kind();
    match script::classify(spk) {
        ScriptKind::P2pkh(h) => Some(base58_address(kind.p2pkh_prefix(), &h)),
        ScriptKind::P2sh(h) => Some(base58_address(kind.p2sh_prefix(), &h)),
        ScriptKind::P2wpkh(_) | ScriptKind::P2wsh(_) | ScriptKind::P2tr(_) | ScriptKind::FutureWitness { .. } => {
            let (version, program) = script::witness_program(spk)?;
            bech32::encode_segwit(network.hrp(), version, program)
        }
        ScriptKind::NullData(_) | ScriptKind::NonStandard => None,
    }
}

fn base58_address(prefix: u8, hash: &[u8; 20]) -> String {
    let mut payload = [0u8; 21];
    payload[0] = prefix;
    payload[1..].copy_from_slice(hash);
    base58::encode_check(&payload)
}

/// Parses an address for `network` and returns its output script.
pub fn to_script(addr: &str, network: Network) -> Result<Vec<u8>, AddressError> {
    // SegWit first: a Bech32 string never decodes as Base58Check with a
    // valid checksum and length 21, and the reverse is also true.
    match bech32::decode_segwit(network.hrp(), addr) {
        Ok((version, program)) => {
            return script::witness(version, &program).ok_or(AddressError::Invalid);
        }
        Err(bech32::Bech32Error::WrongHrp) => {
            // A valid address of another network?
            if Network::ALL.iter().any(|n| bech32::decode_segwit(n.hrp(), addr).is_ok()) {
                return Err(AddressError::WrongNetwork);
            }
            return Err(AddressError::Invalid);
        }
        Err(_) => {}
    }
    let payload = base58::decode_check(addr).map_err(|_| AddressError::Invalid)?;
    if payload.len() != 21 {
        return Err(AddressError::Invalid);
    }
    let hash: [u8; 20] = payload[1..].try_into().expect("20");
    let kind = network.kind();
    match payload[0] {
        p if p == kind.p2pkh_prefix() => Ok(script::p2pkh(&hash)),
        p if p == kind.p2sh_prefix() => Ok(script::p2sh(&hash)),
        0x00 | 0x05 | 0x6f | 0xc4 => Err(AddressError::WrongNetwork),
        _ => Err(AddressError::Invalid),
    }
}
