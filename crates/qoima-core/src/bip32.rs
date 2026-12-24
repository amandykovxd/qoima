//! Hierarchical deterministic keys (BIP-32).
//!
//! * Master key generation: BIP-32 section "Master key generation".
//! * Child key derivation: sections "Private parent key → private child
//!   key" (`CKDpriv`) and "Public parent key → public child key"
//!   (`CKDpub`).
//! * Key identifiers and fingerprints: section "Key identifiers".
//! * Serialization and its validity rules: section "Serialization
//!   format", plus the invalid keys of test vector 5.
//!
//! # Secrets and constant time
//! Private derivation runs HMAC-SHA512 and scalar addition from
//! `qoima-crypto`, both constant time in the secret data. Buffers that
//! held secret bytes are erased. The only secret-dependent branch is the
//! check that `IL` is a valid scalar, which fails with probability below
//! 2^-127. Base58 encoding of private keys is not constant time and is
//! used by tests only; the wallet never exports a private key.

use crate::base58::{self, Base58Error};
use crate::network::NetworkKind;
use crate::secret::SecretString;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use qoima_crypto::hmac::hmac_sha512;
use qoima_crypto::ripemd160::hash160;
use qoima_crypto::secp256k1::{PublicKey, SecretKey};
use qoima_crypto::zeroize::Zeroize;

/// The hardened bit of a child number.
pub const HARDENED: u32 = 1 << 31;

/// Errors from derivation, parsing and serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bip32Error {
    /// Seeds must be 16 to 64 bytes.
    InvalidSeedLength,
    /// The derived key is invalid (`IL >= n` or a zero result). BIP-32
    /// says to move on to the next index; it happens with probability
    /// below 2^-127.
    InvalidDerivedKey,
    /// Hardened children cannot be derived from a public key.
    HardenedFromPublic,
    /// Depth would exceed 255.
    DepthOverflow,
    /// Serialized keys are 78 bytes.
    InvalidLength,
    /// The version bytes are not the expected ones.
    UnknownVersion,
    /// The public key bytes are not a valid compressed point.
    InvalidPublicKey,
    /// The private key is not in [1, n-1].
    InvalidPrivateKey,
    /// The private key data does not start with 0x00.
    InvalidPrivateKeyPrefix,
    /// Depth 0 with a non-zero parent fingerprint.
    ZeroDepthWithParent,
    /// Depth 0 with a non-zero child number.
    ZeroDepthWithIndex,
    /// Base58Check decoding failed.
    Base58(Base58Error),
    /// A derivation path string is malformed.
    InvalidPath,
}

impl fmt::Display for Bip32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Bip32Error::InvalidSeedLength => f.write_str("seed must be 16 to 64 bytes"),
            Bip32Error::InvalidDerivedKey => f.write_str("derived key is invalid"),
            Bip32Error::HardenedFromPublic => f.write_str("cannot derive a hardened child from a public key"),
            Bip32Error::DepthOverflow => f.write_str("derivation depth above 255"),
            Bip32Error::InvalidLength => f.write_str("extended key is not 78 bytes"),
            Bip32Error::UnknownVersion => f.write_str("unknown extended key version"),
            Bip32Error::InvalidPublicKey => f.write_str("invalid public key"),
            Bip32Error::InvalidPrivateKey => f.write_str("invalid private key"),
            Bip32Error::InvalidPrivateKeyPrefix => f.write_str("private key data must start with 0x00"),
            Bip32Error::ZeroDepthWithParent => f.write_str("depth 0 with a parent fingerprint"),
            Bip32Error::ZeroDepthWithIndex => f.write_str("depth 0 with a child number"),
            Bip32Error::Base58(e) => write!(f, "{e}"),
            Bip32Error::InvalidPath => f.write_str("invalid derivation path"),
        }
    }
}

/// A child number: an index below 2^31, possibly with the hardened bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChildNumber(u32);

impl ChildNumber {
    /// From the raw 32-bit value, hardened bit included.
    pub const fn from_raw(raw: u32) -> Self {
        ChildNumber(raw)
    }

    /// A normal child. `None` if `index >= 2^31`.
    pub const fn normal(index: u32) -> Option<Self> {
        if index < HARDENED { Some(ChildNumber(index)) } else { None }
    }

    /// A hardened child. `None` if `index >= 2^31`.
    pub const fn hardened(index: u32) -> Option<Self> {
        if index < HARDENED { Some(ChildNumber(index | HARDENED)) } else { None }
    }

    /// The raw value, as serialized.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Whether the hardened bit is set.
    pub const fn is_hardened(self) -> bool {
        self.0 & HARDENED != 0
    }

    /// The index without the hardened bit.
    pub const fn index(self) -> u32 {
        self.0 & !HARDENED
    }
}

impl fmt::Display for ChildNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_hardened() { write!(f, "{}h", self.index()) } else { write!(f, "{}", self.index()) }
    }
}

/// A derivation path such as `m/84h/1h/0h`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DerivationPath(pub Vec<ChildNumber>);

impl DerivationPath {
    /// Parses `m/84'/1'/0'`, `m/84h/1h/0h`, `84h/1h/0h` or `m`. Hardened
    /// steps may be marked with `'`, `h` or `H`.
    pub fn parse(s: &str) -> Result<DerivationPath, Bip32Error> {
        let rest = match s {
            "" | "m" => return Ok(DerivationPath(Vec::new())),
            _ => s.strip_prefix("m/").unwrap_or(s),
        };
        let mut out = Vec::new();
        for step in rest.split('/') {
            let (digits, hardened) = match step.strip_suffix(['\'', 'h', 'H']) {
                Some(d) => (d, true),
                None => (step, false),
            };
            if digits.is_empty()
                || !digits.bytes().all(|c| c.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
            {
                return Err(Bip32Error::InvalidPath);
            }
            let index: u32 = digits.parse().map_err(|_| Bip32Error::InvalidPath)?;
            let child = if hardened { ChildNumber::hardened(index) } else { ChildNumber::normal(index) };
            out.push(child.ok_or(Bip32Error::InvalidPath)?);
        }
        Ok(DerivationPath(out))
    }

    /// The steps.
    pub fn as_slice(&self) -> &[ChildNumber] {
        &self.0
    }

    /// The number of steps.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True for the master key's path `m`.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The path without the leading `m/`, as descriptors write key
    /// origins: `84h/1h/0h`.
    pub fn to_origin_string(&self) -> String {
        let mut s = String::new();
        for (i, c) in self.0.iter().enumerate() {
            if i > 0 {
                s.push('/');
            }
            s.push_str(&alloc::format!("{c}"));
        }
        s
    }
}

impl fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("m")?;
        for c in &self.0 {
            write!(f, "/{c}")?;
        }
        Ok(())
    }
}

/// The first four bytes of a key's HASH160 identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct Fingerprint(pub [u8; 4]);

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::hex::encode(&self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

/// Where a key comes from: the master key fingerprint and the path from
/// it (BIP-174 `PSBT_IN_BIP32_DERIVATION` and descriptor key origins).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeySource {
    /// Fingerprint of the master key.
    pub fingerprint: Fingerprint,
    /// Path from the master key.
    pub path: DerivationPath,
}

/// An extended public key.
#[derive(Clone, PartialEq, Eq)]
pub struct Xpub {
    /// Main or test network.
    pub network: NetworkKind,
    /// Steps from the master key.
    pub depth: u8,
    /// Fingerprint of the parent key; zero for the master.
    pub parent_fingerprint: Fingerprint,
    /// The child number of this key; zero for the master.
    pub child_number: ChildNumber,
    /// The chain code.
    pub chain_code: [u8; 32],
    /// The public key.
    pub public_key: PublicKey,
}

impl Xpub {
    /// HASH160 of the compressed public key.
    pub fn identifier(&self) -> [u8; 20] {
        hash160(&self.public_key.serialize())
    }

    /// The first four bytes of the identifier.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(self.identifier()[..4].try_into().expect("4"))
    }

    /// `CKDpub` for a normal child.
    pub fn ckd_pub(&self, child: ChildNumber) -> Result<Xpub, Bip32Error> {
        if child.is_hardened() {
            return Err(Bip32Error::HardenedFromPublic);
        }
        let depth = self.depth.checked_add(1).ok_or(Bip32Error::DepthOverflow)?;
        let mut data = [0u8; 37];
        data[..33].copy_from_slice(&self.public_key.serialize());
        data[33..].copy_from_slice(&child.raw().to_be_bytes());
        let i = hmac_sha512(&self.chain_code, &data);
        let il: [u8; 32] = i[..32].try_into().expect("32");
        let public_key = self.public_key.add_exp_tweak(&il).map_err(|_| Bip32Error::InvalidDerivedKey)?;
        Ok(Xpub {
            network: self.network,
            depth,
            parent_fingerprint: self.fingerprint(),
            child_number: child,
            chain_code: i[32..].try_into().expect("32"),
            public_key,
        })
    }

    /// Derives along a path of normal steps.
    pub fn derive_pub(&self, path: &[ChildNumber]) -> Result<Xpub, Bip32Error> {
        let mut k = self.clone();
        for &c in path {
            k = k.ckd_pub(c)?;
        }
        Ok(k)
    }

    /// The 78-byte serialization with the given version bytes.
    pub fn encode_with_version(&self, version: [u8; 4]) -> [u8; 78] {
        let mut out = [0u8; 78];
        out[..4].copy_from_slice(&version);
        out[4] = self.depth;
        out[5..9].copy_from_slice(&self.parent_fingerprint.0);
        out[9..13].copy_from_slice(&self.child_number.raw().to_be_bytes());
        out[13..45].copy_from_slice(&self.chain_code);
        out[45..].copy_from_slice(&self.public_key.serialize());
        out
    }

    /// The 78-byte serialization with BIP-32 versions (`xpub` / `tpub`).
    pub fn encode(&self) -> [u8; 78] {
        self.encode_with_version(self.network.xpub_version())
    }

    /// Parses 78 bytes with BIP-32 versions (`xpub` / `tpub`).
    pub fn decode(data: &[u8]) -> Result<Xpub, Bip32Error> {
        let network = match data.get(..4) {
            Some(v) if v == NetworkKind::Main.xpub_version() => NetworkKind::Main,
            Some(v) if v == NetworkKind::Test.xpub_version() => NetworkKind::Test,
            _ if data.len() != 78 => return Err(Bip32Error::InvalidLength),
            _ => return Err(Bip32Error::UnknownVersion),
        };
        Self::decode_as(data, network)
    }

    /// Parses 78 bytes whose version must be `version` (for example a
    /// SLIP-132 `zpub`), for the given network.
    pub fn decode_with_version(data: &[u8], version: [u8; 4], network: NetworkKind) -> Result<Xpub, Bip32Error> {
        if data.len() != 78 {
            return Err(Bip32Error::InvalidLength);
        }
        if data[..4] != version {
            return Err(Bip32Error::UnknownVersion);
        }
        Self::decode_as(data, network)
    }

    fn decode_as(data: &[u8], network: NetworkKind) -> Result<Xpub, Bip32Error> {
        let h = Header::parse(data)?;
        if !matches!(data[45], 0x02 | 0x03) {
            return Err(Bip32Error::InvalidPublicKey);
        }
        let public_key = PublicKey::from_slice(&data[45..78]).map_err(|_| Bip32Error::InvalidPublicKey)?;
        Ok(Xpub {
            network,
            depth: h.depth,
            parent_fingerprint: h.parent,
            child_number: h.child,
            chain_code: h.chain_code,
            public_key,
        })
    }

    /// Base58Check text with BIP-32 versions.
    pub fn to_base58(&self) -> String {
        base58::encode_check(&self.encode())
    }

    /// Base58Check text with other version bytes (SLIP-132 `zpub`, ...).
    pub fn to_base58_with_version(&self, version: [u8; 4]) -> String {
        base58::encode_check(&self.encode_with_version(version))
    }

    /// Parses `xpub...` or `tpub...`.
    pub fn from_base58(s: &str) -> Result<Xpub, Bip32Error> {
        let data = base58::decode_check(s).map_err(Bip32Error::Base58)?;
        Self::decode(&data)
    }
}

impl fmt::Display for Xpub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl fmt::Debug for Xpub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Xpub({self})")
    }
}

struct Header {
    depth: u8,
    parent: Fingerprint,
    child: ChildNumber,
    chain_code: [u8; 32],
}

impl Header {
    fn parse(data: &[u8]) -> Result<Header, Bip32Error> {
        if data.len() != 78 {
            return Err(Bip32Error::InvalidLength);
        }
        let depth = data[4];
        let parent = Fingerprint(data[5..9].try_into().expect("4"));
        let child = ChildNumber(u32::from_be_bytes(data[9..13].try_into().expect("4")));
        if depth == 0 && parent != Fingerprint::default() {
            return Err(Bip32Error::ZeroDepthWithParent);
        }
        if depth == 0 && child.raw() != 0 {
            return Err(Bip32Error::ZeroDepthWithIndex);
        }
        Ok(Header { depth, parent, child, chain_code: data[13..45].try_into().expect("32") })
    }
}

/// An extended private key. The chain code and key are erased on drop;
/// `Debug` prints nothing secret.
pub struct Xpriv {
    /// Main or test network.
    pub network: NetworkKind,
    /// Steps from the master key.
    pub depth: u8,
    /// Fingerprint of the parent key; zero for the master.
    pub parent_fingerprint: Fingerprint,
    /// The child number of this key; zero for the master.
    pub child_number: ChildNumber,
    chain_code: [u8; 32],
    secret_key: SecretKey,
}

impl Xpriv {
    /// Master key from a seed of 16 to 64 bytes.
    pub fn new_master(network: NetworkKind, seed: &[u8]) -> Result<Xpriv, Bip32Error> {
        if !(16..=64).contains(&seed.len()) {
            return Err(Bip32Error::InvalidSeedLength);
        }
        let mut i = hmac_sha512(b"Bitcoin seed", seed);
        let r = Self::from_i(&i, network, 0, Fingerprint::default(), ChildNumber(0));
        i.zeroize();
        r
    }

    fn from_i(
        i: &[u8; 64],
        network: NetworkKind,
        depth: u8,
        parent_fingerprint: Fingerprint,
        child_number: ChildNumber,
    ) -> Result<Xpriv, Bip32Error> {
        let mut il: [u8; 32] = i[..32].try_into().expect("32");
        let key = SecretKey::from_bytes(&il).map_err(|_| Bip32Error::InvalidDerivedKey);
        il.zeroize();
        Ok(Xpriv {
            network,
            depth,
            parent_fingerprint,
            child_number,
            chain_code: i[32..].try_into().expect("32"),
            secret_key: key?,
        })
    }

    /// The private key.
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    /// The chain code. Treat as secret: with it and any child private key
    /// the parent private key can be computed.
    pub fn chain_code(&self) -> &[u8; 32] {
        &self.chain_code
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        self.secret_key.public_key()
    }

    /// The fingerprint of this key.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(hash160(&self.public_key().serialize())[..4].try_into().expect("4"))
    }

    /// `CKDpriv`.
    pub fn ckd_priv(&self, child: ChildNumber) -> Result<Xpriv, Bip32Error> {
        let depth = self.depth.checked_add(1).ok_or(Bip32Error::DepthOverflow)?;
        let mut data = [0u8; 37];
        if child.is_hardened() {
            let mut k = self.secret_key.to_bytes();
            data[1..33].copy_from_slice(&k);
            k.zeroize();
        } else {
            data[..33].copy_from_slice(&self.public_key().serialize());
        }
        data[33..].copy_from_slice(&child.raw().to_be_bytes());
        let mut i = hmac_sha512(&self.chain_code, &data);
        data.zeroize();
        let mut il: [u8; 32] = i[..32].try_into().expect("32");
        let key = self.secret_key.add_tweak(&il).map_err(|_| Bip32Error::InvalidDerivedKey);
        il.zeroize();
        let out = key.map(|secret_key| Xpriv {
            network: self.network,
            depth,
            parent_fingerprint: self.fingerprint(),
            child_number: child,
            chain_code: i[32..].try_into().expect("32"),
            secret_key,
        });
        i.zeroize();
        out
    }

    /// Derives along a path.
    pub fn derive_priv(&self, path: &[ChildNumber]) -> Result<Xpriv, Bip32Error> {
        let mut k = self.clone();
        for &c in path {
            k = k.ckd_priv(c)?;
        }
        Ok(k)
    }

    /// The matching extended public key (`N()` in BIP-32).
    pub fn to_xpub(&self) -> Xpub {
        Xpub {
            network: self.network,
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
            chain_code: self.chain_code,
            public_key: self.public_key(),
        }
    }

    fn encode_with_version(&self, version: [u8; 4]) -> [u8; 78] {
        let mut out = [0u8; 78];
        out[..4].copy_from_slice(&version);
        out[4] = self.depth;
        out[5..9].copy_from_slice(&self.parent_fingerprint.0);
        out[9..13].copy_from_slice(&self.child_number.raw().to_be_bytes());
        out[13..45].copy_from_slice(&self.chain_code);
        let mut k = self.secret_key.to_bytes();
        out[46..].copy_from_slice(&k);
        k.zeroize();
        out
    }

    /// Base58Check text with BIP-32 versions (`xprv` / `tprv`). For test
    /// vectors; the wallet never exports private keys.
    pub fn to_base58_secret(&self) -> SecretString {
        self.to_base58_secret_with_version(self.network.xprv_version())
    }

    /// Base58Check text with other version bytes.
    pub fn to_base58_secret_with_version(&self, version: [u8; 4]) -> SecretString {
        let mut raw = self.encode_with_version(version);
        let s = base58::encode_check_secret(&raw);
        raw.zeroize();
        s
    }

    /// Parses `xprv...` or `tprv...`. For test vectors.
    pub fn from_base58(s: &str) -> Result<Xpriv, Bip32Error> {
        let mut data = base58::decode_check(s).map_err(Bip32Error::Base58)?;
        let r = Self::decode(&data);
        data.zeroize();
        r
    }

    fn decode(data: &[u8]) -> Result<Xpriv, Bip32Error> {
        let network = match data.get(..4) {
            Some(v) if v == NetworkKind::Main.xprv_version() => NetworkKind::Main,
            Some(v) if v == NetworkKind::Test.xprv_version() => NetworkKind::Test,
            _ if data.len() != 78 => return Err(Bip32Error::InvalidLength),
            _ => return Err(Bip32Error::UnknownVersion),
        };
        let h = Header::parse(data)?;
        if data[45] != 0 {
            return Err(Bip32Error::InvalidPrivateKeyPrefix);
        }
        let mut k: [u8; 32] = data[46..78].try_into().expect("32");
        let key = SecretKey::from_bytes(&k).map_err(|_| Bip32Error::InvalidPrivateKey);
        k.zeroize();
        Ok(Xpriv {
            network,
            depth: h.depth,
            parent_fingerprint: h.parent,
            child_number: h.child,
            chain_code: h.chain_code,
            secret_key: key?,
        })
    }
}

impl Clone for Xpriv {
    fn clone(&self) -> Self {
        Xpriv {
            network: self.network,
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
            chain_code: self.chain_code,
            secret_key: self.secret_key.clone(),
        }
    }
}

impl Drop for Xpriv {
    fn drop(&mut self) {
        self.chain_code.zeroize();
    }
}

impl fmt::Debug for Xpriv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Xpriv(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn paths() {
        let p = DerivationPath::parse("m/84'/1h/0H/1/7").unwrap();
        assert_eq!(p.to_string(), "m/84h/1h/0h/1/7");
        assert_eq!(p.to_origin_string(), "84h/1h/0h/1/7");
        assert_eq!(DerivationPath::parse("84h/0").unwrap().len(), 2);
        assert!(DerivationPath::parse("m").unwrap().is_empty());
        for bad in ["m/", "m//1", "m/x", "m/2147483648", "m/01", "m/1'h", "m/-1", "/1", "m/1/"] {
            assert_eq!(DerivationPath::parse(bad), Err(Bip32Error::InvalidPath), "{bad}");
        }
    }

    #[test]
    fn debug_hides_secrets() {
        let k = Xpriv::new_master(NetworkKind::Test, &[7u8; 32]).unwrap();
        assert_eq!(alloc::format!("{k:?}"), "Xpriv(..)");
    }
}
