//! Single-signature native SegWit accounts (BIP-84) and their
//! descriptors.
//!
//! * Paths: BIP-84 section "Public key derivation",
//!   `m/84'/coin_type'/account'/change/address_index`, with BIP-44's
//!   meaning of `change` (0 receive, 1 change).
//! * Descriptors: key expressions with an origin `[fingerprint/path]`
//!   and ranged derivation `/*` (BIP-380 section "Key Expressions"),
//!   `wpkh()` (BIP-382), multipath `<0;1>` (BIP-389) and the checksum
//!   (BIP-380 section "Checksum").
//! * The account public key is also shown in SLIP-132 form (`zpub` /
//!   `vpub`) for wallets that still ask for it.

use crate::address;
use crate::bip32::{Bip32Error, ChildNumber, DerivationPath, Fingerprint, KeySource, Xpriv, Xpub};
use crate::descriptor;
use crate::network::Network;
use crate::script;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use qoima_crypto::secp256k1::{PublicKey, SecretKey};

/// The BIP-84 purpose.
pub const PURPOSE: u32 = 84;

/// Receive or change chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Chain {
    /// External chain, index 0: addresses given to others.
    Receive,
    /// Internal chain, index 1: change.
    Change,
}

impl Chain {
    /// 0 or 1.
    pub fn index(self) -> u32 {
        match self {
            Chain::Receive => 0,
            Chain::Change => 1,
        }
    }

    fn from_index(i: u32) -> Option<Chain> {
        match i {
            0 => Some(Chain::Receive),
            1 => Some(Chain::Change),
            _ => None,
        }
    }
}

/// The public half of an account: everything needed to show addresses
/// and to review a PSBT, nothing that can sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchOnly {
    network: Network,
    account: u32,
    master_fingerprint: Fingerprint,
    xpub: Xpub,
    receive: Xpub,
    change: Xpub,
}

/// An account with its private key. The key is erased on drop.
#[derive(Clone, Debug)]
pub struct Account {
    watch: WatchOnly,
    xpriv: Xpriv,
}

/// Highest index accepted by [`WatchOnly::address`] and friends (BIP-32
/// normal children).
pub const MAX_INDEX: u32 = (1 << 31) - 1;

impl Account {
    /// Derives account `account` (`m/84'/coin'/account'`) from a BIP-39
    /// seed.
    pub fn from_seed(seed: &[u8], network: Network, account: u32) -> Result<Account, Bip32Error> {
        let master = Xpriv::new_master(network.kind(), seed)?;
        Self::from_master(&master, network, account)
    }

    /// Derives the account from a master key.
    pub fn from_master(master: &Xpriv, network: Network, account: u32) -> Result<Account, Bip32Error> {
        if master.depth != 0 || master.network != network.kind() {
            return Err(Bip32Error::InvalidPath);
        }
        let path = account_path(network, account)?;
        let xpriv = master.derive_priv(path.as_slice())?;
        let xpub = xpriv.to_xpub();
        let receive = xpub.ckd_pub(ChildNumber::from_raw(0))?;
        let change = xpub.ckd_pub(ChildNumber::from_raw(1))?;
        Ok(Account {
            watch: WatchOnly { network, account, master_fingerprint: master.fingerprint(), xpub, receive, change },
            xpriv,
        })
    }

    /// The public half.
    pub fn watch_only(&self) -> &WatchOnly {
        &self.watch
    }

    /// The account-level private key (`m/84'/coin'/account'`). Used by the
    /// BIP-84 test vectors.
    pub fn xpriv(&self) -> &Xpriv {
        &self.xpriv
    }

    /// The private key at `chain/index` below the account.
    pub fn secret_key(&self, chain: Chain, index: u32) -> Result<SecretKey, Bip32Error> {
        let c = ChildNumber::normal(index).ok_or(Bip32Error::InvalidPath)?;
        let k = self.xpriv.ckd_priv(ChildNumber::from_raw(chain.index()))?.ckd_priv(c)?;
        Ok(k.secret_key().clone())
    }
}

fn account_path(network: Network, account: u32) -> Result<DerivationPath, Bip32Error> {
    let h = |i| ChildNumber::hardened(i).ok_or(Bip32Error::InvalidPath);
    Ok(DerivationPath(alloc::vec![h(PURPOSE)?, h(network.coin_type())?, h(account)?]))
}

impl WatchOnly {
    /// The network.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The account number.
    pub fn account(&self) -> u32 {
        self.account
    }

    /// Fingerprint of the master key.
    pub fn master_fingerprint(&self) -> Fingerprint {
        self.master_fingerprint
    }

    /// `m/84'/coin'/account'`.
    pub fn path(&self) -> DerivationPath {
        account_path(self.network, self.account).expect("account < 2^31 was checked at derivation")
    }

    /// The account extended public key (BIP-32 version: `xpub` / `tpub`).
    pub fn xpub(&self) -> &Xpub {
        &self.xpub
    }

    /// The account key in SLIP-132 form: `zpub` on mainnet, `vpub` on the
    /// test networks.
    pub fn slip132(&self) -> String {
        self.xpub.to_base58_with_version(self.network.kind().bip84_pub_version())
    }

    fn chain_xpub(&self, chain: Chain) -> &Xpub {
        match chain {
            Chain::Receive => &self.receive,
            Chain::Change => &self.change,
        }
    }

    /// The public key at `chain/index`.
    pub fn public_key(&self, chain: Chain, index: u32) -> Result<PublicKey, Bip32Error> {
        let c = ChildNumber::normal(index).ok_or(Bip32Error::InvalidPath)?;
        Ok(self.chain_xpub(chain).ckd_pub(c)?.public_key)
    }

    /// The P2WPKH output script at `chain/index`.
    pub fn script_pubkey(&self, chain: Chain, index: u32) -> Result<Vec<u8>, Bip32Error> {
        Ok(script::p2wpkh_for_key(&self.public_key(chain, index)?.serialize()))
    }

    /// The address at `chain/index`.
    pub fn address(&self, chain: Chain, index: u32) -> Result<String, Bip32Error> {
        let spk = self.script_pubkey(chain, index)?;
        Ok(address::from_script(&spk, self.network).expect("P2WPKH always has an address"))
    }

    /// The key origin of `chain/index`, as a PSBT carries it. `None` if
    /// `index >= 2^31`.
    pub fn key_source(&self, chain: Chain, index: u32) -> Option<KeySource> {
        let mut p = self.path();
        p.0.push(ChildNumber::from_raw(chain.index()));
        p.0.push(ChildNumber::normal(index)?);
        Some(KeySource { fingerprint: self.master_fingerprint, path: p })
    }

    /// The key origin and key, `[fingerprint/84h/coinh/accounth]xpub`.
    fn key_expression(&self) -> String {
        format!("[{}/{}]{}", self.master_fingerprint, self.path().to_origin_string(), self.xpub)
    }

    /// `wpkh([fp/84h/coinh/accounth]xpub/0/*)#checksum` or `/1/*`.
    pub fn descriptor(&self, chain: Chain) -> String {
        let d = format!("wpkh({}/{}/*)", self.key_expression(), chain.index());
        descriptor::with_checksum(&d).expect("descriptor uses only valid characters")
    }

    /// Both chains in one BIP-389 multipath descriptor:
    /// `wpkh([fp/84h/coinh/accounth]xpub/<0;1>/*)#checksum`.
    pub fn multipath_descriptor(&self) -> String {
        let d = format!("wpkh({}/<0;1>/*)", self.key_expression());
        descriptor::with_checksum(&d).expect("descriptor uses only valid characters")
    }

    /// Checks a key origin claimed in a PSBT against this account.
    ///
    /// Returns the chain and index only if the fingerprint is ours, the
    /// path is exactly `m/84'/coin'/account'/{0,1}/index` for this
    /// network and account, and deriving that path ourselves gives
    /// exactly `pubkey`. Nothing in the PSBT is trusted beyond that.
    pub fn verify_origin(&self, source: &KeySource, pubkey: &[u8]) -> Option<(Chain, u32)> {
        let (chain, index) = self.parse_own_path(source)?;
        let derived = self.public_key(chain, index).ok()?;
        (pubkey.len() == 33 && derived.serialize()[..] == *pubkey).then_some((chain, index))
    }

    /// If `source` is a path in this account (ours fingerprint and prefix),
    /// the chain and index it names; no key check.
    pub fn parse_own_path(&self, source: &KeySource) -> Option<(Chain, u32)> {
        if source.fingerprint != self.master_fingerprint {
            return None;
        }
        let p = source.path.as_slice();
        let prefix = self.path();
        if p.len() != 5 || p[..3] != *prefix.as_slice() || p[3].is_hardened() || p[4].is_hardened() {
            return None;
        }
        Some((Chain::from_index(p[3].raw())?, p[4].raw()))
    }

    /// True if `source` has our fingerprint and a BIP-44 style path whose
    /// coin type belongs to the other kind of network (mainnet vs test).
    /// Used to refuse PSBTs that mix networks.
    pub fn is_other_network_path(&self, source: &KeySource) -> bool {
        let p = source.path.as_slice();
        source.fingerprint == self.master_fingerprint
            && p.len() >= 2
            && p[0] == ChildNumber::hardened(PURPOSE).expect("84")
            && p[1].is_hardened()
            && matches!(p[1].index(), 0 | 1)
            && p[1].index() != self.network.coin_type()
    }
}
