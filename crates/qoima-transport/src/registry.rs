//! The UR types qoima reads and writes.
//!
//! * `crypto-psbt` (BCR-2020-006): a PSBT as a CBOR byte string. The newer
//!   name `psbt` is accepted on input too.
//! * `crypto-account` (BCR-2020-015): the master fingerprint and a list of
//!   output descriptors. qoima exports one entry, `wpkh` for its BIP-84
//!   account, which is what Sparrow, BlueWallet, Nunchuk and others import
//!   for a single-signature wallet.
//! * `crypto-output` (BCR-2020-010): one output descriptor.
//!
//! Keys inside them are `crypto-hdkey` (BCR-2020-007) with a
//! `crypto-keypath` origin. Private keys are refused on input: nothing
//! secret ever crosses the air gap.

use crate::cbor::{CborError, Reader, Writer};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use qoima_core::Network;
use qoima_core::account::WatchOnly;
use qoima_core::bip32::{ChildNumber, Fingerprint, HARDENED, Xpub};
use qoima_core::network::NetworkKind;
use qoima_crypto::secp256k1::PublicKey;

/// UR type of a PSBT, as most wallets write it.
pub const CRYPTO_PSBT: &str = "crypto-psbt";
/// Newer UR type of a PSBT (BCR-2020-006 revision).
pub const PSBT: &str = "psbt";
/// UR type of an account export.
pub const CRYPTO_ACCOUNT: &str = "crypto-account";
/// UR type of one output descriptor.
pub const CRYPTO_OUTPUT: &str = "crypto-output";

const TAG_HDKEY: u64 = 303;
const TAG_KEYPATH: u64 = 304;
const TAG_COIN_INFO: u64 = 305;
const TAG_OUTPUT: u64 = 308;

/// Most outputs a `crypto-account` may list.
pub const MAX_OUTPUTS: usize = 64;
/// Most components a key path may have.
pub const MAX_PATH_LEN: usize = 32;

/// Why a registry item was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The CBOR is malformed or has the wrong shape.
    Cbor(CborError),
    /// A key appears twice in a map.
    DuplicateKey,
    /// A required field is missing.
    Missing,
    /// The key is private.
    PrivateKey,
    /// A script type, key type or path component qoima does not handle.
    Unsupported,
    /// The UR type is not the one expected.
    WrongType,
    /// The key data is not a valid compressed public key, or the key
    /// cannot be turned into an extended public key.
    InvalidKey,
}

impl From<CborError> for RegistryError {
    fn from(e: CborError) -> Self {
        RegistryError::Cbor(e)
    }
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::Cbor(e) => write!(f, "{e}"),
            RegistryError::DuplicateKey => f.write_str("duplicate map key"),
            RegistryError::Missing => f.write_str("required field missing"),
            RegistryError::PrivateKey => f.write_str("private keys are not accepted"),
            RegistryError::Unsupported => f.write_str("unsupported script or key type"),
            RegistryError::WrongType => f.write_str("unexpected UR type"),
            RegistryError::InvalidKey => f.write_str("invalid public key"),
        }
    }
}

/// The CBOR payload of a `crypto-psbt` UR.
pub fn psbt_to_cbor(psbt: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(psbt);
    w.into_vec()
}

/// The PSBT bytes from the payload of a `crypto-psbt` or `psbt` UR.
pub fn psbt_from_ur(ur_type: &str, cbor: &[u8]) -> Result<Vec<u8>, RegistryError> {
    if ur_type != CRYPTO_PSBT && ur_type != PSBT {
        return Err(RegistryError::WrongType);
    }
    let mut r = Reader::new(cbor);
    let b = r.bytes()?;
    r.finish()?;
    Ok(b.to_vec())
}

/// One step of a key path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathComponent {
    /// A child index.
    Index {
        /// Index below 2^31.
        index: u32,
        /// Hardened derivation.
        hardened: bool,
    },
    /// Any child (`*`).
    Wildcard {
        /// Hardened derivation.
        hardened: bool,
    },
}

/// `crypto-keypath`: a derivation path and where it starts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyPath {
    /// The steps.
    pub components: Vec<PathComponent>,
    /// Fingerprint of the key the path starts from.
    pub source_fingerprint: Option<u32>,
    /// Depth of the key the path ends at, if given explicitly.
    pub depth: Option<u8>,
}

/// `crypto-coin-info`: which coin and network a key is for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoinInfo {
    /// SLIP-44 coin type; 0 is Bitcoin.
    pub coin_type: u64,
    /// 0 for mainnet, 1 for testnet (also used for signet and regtest).
    pub network: u64,
}

/// `crypto-hdkey`, public keys only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HdKey {
    /// Marked as a master key.
    pub is_master: bool,
    /// Compressed public key.
    pub key_data: [u8; 33],
    /// Chain code.
    pub chain_code: Option<[u8; 32]>,
    /// Coin and network.
    pub use_info: Option<CoinInfo>,
    /// How the key was derived from the master key.
    pub origin: Option<KeyPath>,
    /// How children are derived from this key.
    pub children: Option<KeyPath>,
    /// Fingerprint of the parent key.
    pub parent_fingerprint: Option<u32>,
    /// Label.
    pub name: Option<String>,
    /// Note.
    pub note: Option<String>,
}

/// Script wrappers around a key in an output descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    /// `sh(...)`, tag 400.
    Sh,
    /// `wsh(...)`, tag 401.
    Wsh,
    /// `pkh(...)`, tag 403.
    Pkh,
    /// `wpkh(...)`, tag 404.
    Wpkh,
    /// `tr(...)`, tag 409.
    Tr,
    /// `cosigner(...)`, tag 410.
    Cosigner,
}

impl Script {
    fn tag(self) -> u64 {
        match self {
            Script::Sh => 400,
            Script::Wsh => 401,
            Script::Pkh => 403,
            Script::Wpkh => 404,
            Script::Tr => 409,
            Script::Cosigner => 410,
        }
    }

    fn from_tag(t: u64) -> Option<Script> {
        Some(match t {
            400 => Script::Sh,
            401 => Script::Wsh,
            403 => Script::Pkh,
            404 => Script::Wpkh,
            409 => Script::Tr,
            410 => Script::Cosigner,
            _ => return None,
        })
    }
}

/// `crypto-output` with a single key: script wrappers, outermost first,
/// around one `crypto-hdkey`. Multisig outputs are not handled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// Wrappers, outermost first, e.g. `[Sh, Wpkh]`.
    pub scripts: Vec<Script>,
    /// The key.
    pub key: HdKey,
}

/// `crypto-account`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// Master key fingerprint, as a big-endian integer.
    pub master_fingerprint: u32,
    /// Output descriptors.
    pub outputs: Vec<Output>,
}

fn fingerprint_u32(f: Fingerprint) -> u32 {
    u32::from_be_bytes(f.0)
}

impl HdKey {
    /// The key of a BIP-84 account: its extended public key with origin
    /// `m/84'/coin'/account'`.
    pub fn for_account(watch: &WatchOnly) -> HdKey {
        let x = watch.xpub();
        let h = |index| PathComponent::Index { index, hardened: true };
        let network = watch.network();
        HdKey {
            is_master: false,
            key_data: x.public_key.serialize(),
            chain_code: Some(x.chain_code),
            use_info: (network != Network::Bitcoin).then_some(CoinInfo { coin_type: 0, network: 1 }),
            origin: Some(KeyPath {
                components: alloc::vec![h(qoima_core::account::PURPOSE), h(network.coin_type()), h(watch.account())],
                source_fingerprint: Some(fingerprint_u32(watch.master_fingerprint())),
                depth: None,
            }),
            children: None,
            parent_fingerprint: Some(fingerprint_u32(x.parent_fingerprint)),
            name: None,
            note: None,
        }
    }

    /// The extended public key this describes. Needs the chain code, an
    /// origin with only index steps, and the parent fingerprint for any
    /// key below the master.
    pub fn to_xpub(&self) -> Result<Xpub, RegistryError> {
        let chain_code = self.chain_code.ok_or(RegistryError::Missing)?;
        let public_key = PublicKey::from_slice(&self.key_data).map_err(|_| RegistryError::InvalidKey)?;
        let path = self.origin.as_ref().map(|o| o.components.as_slice()).unwrap_or(&[]);
        let depth = match self.origin.as_ref().and_then(|o| o.depth) {
            Some(d) => d,
            None => u8::try_from(path.len()).map_err(|_| RegistryError::InvalidKey)?,
        };
        let child_number = match path.last() {
            None if depth == 0 => ChildNumber::from_raw(0),
            Some(PathComponent::Index { index, hardened }) => {
                ChildNumber::from_raw(if *hardened { index | HARDENED } else { *index })
            }
            _ => return Err(RegistryError::InvalidKey),
        };
        let parent = match (depth, self.parent_fingerprint) {
            (0, _) => [0u8; 4],
            (_, Some(p)) => p.to_be_bytes(),
            (_, None) => return Err(RegistryError::Missing),
        };
        let network = match self.use_info {
            Some(c) if c.network != 0 => NetworkKind::Test,
            _ => NetworkKind::Main,
        };
        Ok(Xpub { network, depth, parent_fingerprint: Fingerprint(parent), child_number, chain_code, public_key })
    }

    fn write(&self, w: &mut Writer) {
        w.tag(TAG_HDKEY);
        let n = usize::from(self.is_master)
            + 1
            + [
                self.chain_code.is_some(),
                self.use_info.is_some(),
                self.origin.is_some(),
                self.children.is_some(),
                self.parent_fingerprint.is_some(),
                self.name.is_some(),
                self.note.is_some(),
            ]
            .iter()
            .filter(|b| **b)
            .count();
        w.map(n);
        if self.is_master {
            w.uint(1).bool(true);
        }
        w.uint(3).bytes(&self.key_data);
        if let Some(c) = &self.chain_code {
            w.uint(4).bytes(c);
        }
        if let Some(u) = &self.use_info {
            w.uint(5);
            u.write(w);
        }
        if let Some(o) = &self.origin {
            w.uint(6);
            o.write(w);
        }
        if let Some(c) = &self.children {
            w.uint(7);
            c.write(w);
        }
        if let Some(p) = self.parent_fingerprint {
            w.uint(8).uint(p.into());
        }
        if let Some(s) = &self.name {
            w.uint(9).text(s);
        }
        if let Some(s) = &self.note {
            w.uint(10).text(s);
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<HdKey, RegistryError> {
        r.expect_tag(TAG_HDKEY)?;
        let n = r.map()?;
        let mut seen = 0u32;
        let mut is_master = false;
        let mut key_data = None;
        let mut key = HdKey {
            is_master: false,
            key_data: [0; 33],
            chain_code: None,
            use_info: None,
            origin: None,
            children: None,
            parent_fingerprint: None,
            name: None,
            note: None,
        };
        for _ in 0..n {
            let k = r.uint()?;
            if k < 32 {
                if seen & (1 << k) != 0 {
                    return Err(RegistryError::DuplicateKey);
                }
                seen |= 1 << k;
            }
            match k {
                1 => is_master = r.bool()?,
                2 => {
                    if r.bool()? {
                        return Err(RegistryError::PrivateKey);
                    }
                }
                3 => {
                    let b: [u8; 33] = r.bytes()?.try_into().map_err(|_| RegistryError::InvalidKey)?;
                    // A private key is 0x00 followed by 32 bytes.
                    if b[0] == 0 {
                        return Err(RegistryError::PrivateKey);
                    }
                    key_data = Some(b);
                }
                4 => key.chain_code = Some(r.bytes()?.try_into().map_err(|_| RegistryError::InvalidKey)?),
                5 => key.use_info = Some(CoinInfo::read(r)?),
                6 => key.origin = Some(KeyPath::read(r)?),
                7 => key.children = Some(KeyPath::read(r)?),
                8 => key.parent_fingerprint = Some(r.u32()?),
                9 => key.name = Some(String::from(r.text()?)),
                10 => key.note = Some(String::from(r.text()?)),
                // Unknown keys from a later revision are skipped.
                _ => r.skip()?,
            }
        }
        key.is_master = is_master;
        key.key_data = key_data.ok_or(RegistryError::Missing)?;
        Ok(key)
    }
}

impl CoinInfo {
    fn write(&self, w: &mut Writer) {
        w.tag(TAG_COIN_INFO);
        let n = usize::from(self.coin_type != 0) + usize::from(self.network != 0);
        w.map(n);
        if self.coin_type != 0 {
            w.uint(1).uint(self.coin_type);
        }
        if self.network != 0 {
            w.uint(2).uint(self.network);
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<CoinInfo, RegistryError> {
        r.expect_tag(TAG_COIN_INFO)?;
        let n = r.map()?;
        let mut c = CoinInfo::default();
        let mut seen = 0u8;
        for _ in 0..n {
            let k = r.uint()?;
            let bit = 1u8 << k.min(7);
            if k <= 2 && seen & bit != 0 {
                return Err(RegistryError::DuplicateKey);
            }
            seen |= bit;
            match k {
                1 => c.coin_type = r.uint()?,
                2 => c.network = r.uint()?,
                _ => r.skip()?,
            }
        }
        Ok(c)
    }
}

impl KeyPath {
    fn write(&self, w: &mut Writer) {
        w.tag(TAG_KEYPATH);
        w.map(1 + usize::from(self.source_fingerprint.is_some()) + usize::from(self.depth.is_some()));
        w.uint(1).array(2 * self.components.len());
        for c in &self.components {
            match *c {
                PathComponent::Index { index, hardened } => w.uint(index.into()).bool(hardened),
                PathComponent::Wildcard { hardened } => w.array(0).bool(hardened),
            };
        }
        if let Some(f) = self.source_fingerprint {
            w.uint(2).uint(f.into());
        }
        if let Some(d) = self.depth {
            w.uint(3).uint(d.into());
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<KeyPath, RegistryError> {
        r.expect_tag(TAG_KEYPATH)?;
        let n = r.map()?;
        let mut p = KeyPath::default();
        let mut have_components = false;
        let mut seen = 0u8;
        for _ in 0..n {
            let k = r.uint()?;
            let bit = 1u8 << k.min(7);
            if k <= 3 && seen & bit != 0 {
                return Err(RegistryError::DuplicateKey);
            }
            seen |= bit;
            match k {
                1 => {
                    let len = r.array()?;
                    if len % 2 != 0 || len / 2 > MAX_PATH_LEN {
                        return Err(RegistryError::Unsupported);
                    }
                    for _ in 0..len / 2 {
                        let c = if r.peek_major()? == 4 {
                            // `[]` is a wildcard; `[low, high]` ranges are
                            // not supported.
                            if r.array()? != 0 {
                                return Err(RegistryError::Unsupported);
                            }
                            PathComponent::Wildcard { hardened: r.bool()? }
                        } else {
                            let index = r.u32()?;
                            if index >= HARDENED {
                                return Err(RegistryError::InvalidKey);
                            }
                            PathComponent::Index { index, hardened: r.bool()? }
                        };
                        p.components.push(c);
                    }
                    have_components = true;
                }
                2 => p.source_fingerprint = Some(r.u32()?),
                3 => p.depth = Some(u8::try_from(r.uint()?).map_err(|_| RegistryError::InvalidKey)?),
                _ => r.skip()?,
            }
        }
        if !have_components {
            return Err(RegistryError::Missing);
        }
        Ok(p)
    }
}

impl Output {
    /// The `wpkh` output of a BIP-84 account.
    pub fn for_account(watch: &WatchOnly) -> Output {
        Output { scripts: alloc::vec![Script::Wpkh], key: HdKey::for_account(watch) }
    }

    fn write(&self, w: &mut Writer) {
        for s in &self.scripts {
            w.tag(s.tag());
        }
        self.key.write(w);
    }

    fn read(r: &mut Reader<'_>) -> Result<Output, RegistryError> {
        let mut scripts = Vec::new();
        while let Some(t) = r.peek_tag() {
            if t == TAG_HDKEY {
                break;
            }
            let s = Script::from_tag(t).ok_or(RegistryError::Unsupported)?;
            if scripts.len() >= 3 {
                return Err(RegistryError::Unsupported);
            }
            r.tag()?;
            scripts.push(s);
        }
        if scripts.is_empty() {
            return Err(RegistryError::Unsupported);
        }
        Ok(Output { scripts, key: HdKey::read(r)? })
    }

    /// The payload of a `crypto-output` UR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_vec()
    }

    /// Parses the payload of a `crypto-output` UR.
    pub fn from_cbor(cbor: &[u8]) -> Result<Output, RegistryError> {
        let mut r = Reader::new(cbor);
        let o = Output::read(&mut r)?;
        r.finish()?;
        Ok(o)
    }
}

impl Account {
    /// The export of a BIP-84 account: its fingerprint and its `wpkh`
    /// output.
    pub fn for_account(watch: &WatchOnly) -> Account {
        Account {
            master_fingerprint: fingerprint_u32(watch.master_fingerprint()),
            outputs: alloc::vec![Output::for_account(watch)],
        }
    }

    /// The payload of a `crypto-account` UR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.map(2).uint(1).uint(self.master_fingerprint.into()).uint(2).array(self.outputs.len());
        for o in &self.outputs {
            w.tag(TAG_OUTPUT);
            o.write(&mut w);
        }
        w.into_vec()
    }

    /// Parses the payload of a `crypto-account` UR. Every output must be a
    /// single-key descriptor; others are refused as unsupported.
    pub fn from_cbor(cbor: &[u8]) -> Result<Account, RegistryError> {
        let mut r = Reader::new(cbor);
        let n = r.map()?;
        let (mut fp, mut outputs) = (None, None);
        for _ in 0..n {
            match r.uint()? {
                1 if fp.is_none() => fp = Some(r.u32()?),
                2 if outputs.is_none() => {
                    let len = r.array()?;
                    if len > MAX_OUTPUTS {
                        return Err(RegistryError::Unsupported);
                    }
                    let mut v = Vec::with_capacity(len);
                    for _ in 0..len {
                        r.expect_tag(TAG_OUTPUT)?;
                        v.push(Output::read(&mut r)?);
                    }
                    outputs = Some(v);
                }
                1 | 2 => return Err(RegistryError::DuplicateKey),
                _ => r.skip()?,
            }
        }
        r.finish()?;
        Ok(Account {
            master_fingerprint: fp.ok_or(RegistryError::Missing)?,
            outputs: outputs.ok_or(RegistryError::Missing)?,
        })
    }
}
