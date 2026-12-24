//! Known-answer self-tests, run by the firmware at every boot before it
//! touches a key. Each check uses a published vector; a failure means the
//! code or the hardware computes something different from what was
//! tested, and the device must not be used.

use crate::account::{Account, Chain};
use crate::bip39::Mnemonic;
use crate::network::Network;
use qoima_crypto::aead::{xchacha20poly1305_open, xchacha20poly1305_seal};
use qoima_crypto::secp256k1::{sign, verify};
use qoima_crypto::sha256::sha256;

/// Which check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// SHA-256 of "abc" (FIPS 180-4 example).
    Sha256,
    /// BIP-39 seed of the first English vector (PBKDF2-HMAC-SHA512).
    Bip39,
    /// BIP-84 first receive address (BIP-32, HASH160, bech32).
    Bip84,
    /// ECDSA signature by the account key does not verify, or verifies a
    /// different message.
    Ecdsa,
    /// XChaCha20-Poly1305 round trip or forgery rejection.
    Aead,
}

const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// Runs every check, in order, and stops at the first failure.
pub fn run() -> Result<(), Failure> {
    let abc = sha256(b"abc");
    if abc[..4] != [0xba, 0x78, 0x16, 0xbf] || abc[28..] != [0xf2, 0x00, 0x15, 0xad] {
        return Err(Failure::Sha256);
    }

    let m = Mnemonic::parse(ABANDON).map_err(|_| Failure::Bip39)?;
    // BIP-39 vector 1, passphrase "TREZOR": seed starts c55257c3.
    let trezor = m.to_seed("TREZOR").map_err(|_| Failure::Bip39)?;
    if trezor.0[..4] != [0xc5, 0x52, 0x57, 0xc3] || trezor.0[60..] != [0xe7, 0x46, 0x3b, 0x04] {
        return Err(Failure::Bip39);
    }

    // BIP-84 test vector: m/84'/0'/0'/0/0 of the same words, no passphrase.
    let seed = m.to_seed("").map_err(|_| Failure::Bip84)?;
    let acct = Account::from_seed(&seed.0, Network::Bitcoin, 0).map_err(|_| Failure::Bip84)?;
    let addr = acct.watch_only().address(Chain::Receive, 0).map_err(|_| Failure::Bip84)?;
    if addr != "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu" {
        return Err(Failure::Bip84);
    }

    let sk = acct.secret_key(Chain::Receive, 0).map_err(|_| Failure::Ecdsa)?;
    let pk = sk.public_key();
    let msg = sha256(b"qoima self-test");
    let sig = sign(&sk, &msg);
    let mut other = msg;
    other[0] ^= 1;
    if !verify(&pk, &msg, &sig) || verify(&pk, &other, &sig) || !sig.is_low_s() {
        return Err(Failure::Ecdsa);
    }

    let key = sha256(b"qoima self-test key");
    let nonce = [7u8; 24];
    let mut buf = *b"sixteen byte msg";
    let tag = xchacha20poly1305_seal(&key, &nonce, b"ad", &mut buf).map_err(|_| Failure::Aead)?;
    if &buf == b"sixteen byte msg" {
        return Err(Failure::Aead);
    }
    let mut forged = tag;
    forged[15] ^= 1;
    let mut copy = buf;
    if xchacha20poly1305_open(&key, &nonce, b"ad", &mut copy, &forged).is_ok() {
        return Err(Failure::Aead);
    }
    xchacha20poly1305_open(&key, &nonce, b"ad", &mut buf, &tag).map_err(|_| Failure::Aead)?;
    if &buf != b"sixteen byte msg" {
        return Err(Failure::Aead);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn self_tests_pass_on_the_host() {
        assert_eq!(super::run(), Ok(()));
    }
}
