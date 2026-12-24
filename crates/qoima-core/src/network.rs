//! Bitcoin networks and their encoding parameters.
//!
//! * Address prefixes: Bitcoin Core `src/kernel/chainparams.cpp`
//!   (`base58Prefixes`, `bech32_hrp`).
//! * Extended key versions: BIP-32, section "Serialization format".
//! * Coin types for BIP-44 style paths: SLIP-44 (0 for Bitcoin, 1 for
//!   every test network).

use core::fmt;

/// A Bitcoin network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    /// The main network. Real money.
    Bitcoin,
    /// Testnet (version 3; testnet4 shares the same encodings).
    Testnet,
    /// Signet.
    Signet,
    /// Regression test network, local only.
    Regtest,
}

/// Main network or one of the test networks. Extended keys and base58
/// addresses only distinguish these two.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetworkKind {
    /// Mainnet.
    Main,
    /// Testnet, signet or regtest.
    Test,
}

impl Network {
    /// All four networks.
    pub const ALL: [Network; 4] = [Network::Bitcoin, Network::Testnet, Network::Signet, Network::Regtest];

    /// Main or test.
    pub fn kind(self) -> NetworkKind {
        match self {
            Network::Bitcoin => NetworkKind::Main,
            _ => NetworkKind::Test,
        }
    }

    /// The bech32 human-readable part of SegWit addresses.
    pub fn hrp(self) -> &'static str {
        match self {
            Network::Bitcoin => "bc",
            Network::Testnet | Network::Signet => "tb",
            Network::Regtest => "bcrt",
        }
    }

    /// The SLIP-44 coin type used in the second level of BIP-84 paths.
    pub fn coin_type(self) -> u32 {
        self.kind().coin_type()
    }

    /// Lower-case name, as Bitcoin Core's `-chain=` option spells it
    /// (`main`, `test`, `signet`, `regtest`).
    pub fn name(self) -> &'static str {
        match self {
            Network::Bitcoin => "main",
            Network::Testnet => "test",
            Network::Signet => "signet",
            Network::Regtest => "regtest",
        }
    }

    /// Parses the names from [`Network::name`] and the common aliases
    /// `bitcoin`, `mainnet` and `testnet`.
    pub fn from_name(s: &str) -> Option<Network> {
        match s {
            "main" | "mainnet" | "bitcoin" => Some(Network::Bitcoin),
            "test" | "testnet" => Some(Network::Testnet),
            "signet" => Some(Network::Signet),
            "regtest" => Some(Network::Regtest),
            _ => None,
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl NetworkKind {
    /// Base58 version byte of P2PKH addresses.
    pub fn p2pkh_prefix(self) -> u8 {
        match self {
            NetworkKind::Main => 0x00,
            NetworkKind::Test => 0x6f,
        }
    }

    /// Base58 version byte of P2SH addresses.
    pub fn p2sh_prefix(self) -> u8 {
        match self {
            NetworkKind::Main => 0x05,
            NetworkKind::Test => 0xc4,
        }
    }

    /// BIP-32 version bytes of extended public keys (`xpub` / `tpub`).
    pub fn xpub_version(self) -> [u8; 4] {
        match self {
            NetworkKind::Main => [0x04, 0x88, 0xb2, 0x1e],
            NetworkKind::Test => [0x04, 0x35, 0x87, 0xcf],
        }
    }

    /// BIP-32 version bytes of extended private keys (`xprv` / `tprv`).
    pub fn xprv_version(self) -> [u8; 4] {
        match self {
            NetworkKind::Main => [0x04, 0x88, 0xad, 0xe4],
            NetworkKind::Test => [0x04, 0x35, 0x83, 0x94],
        }
    }

    /// SLIP-132 version bytes for BIP-84 account public keys (`zpub` /
    /// `vpub`). Only used when exporting for wallets that expect them;
    /// descriptors use the BIP-32 versions.
    pub fn bip84_pub_version(self) -> [u8; 4] {
        match self {
            NetworkKind::Main => [0x04, 0xb2, 0x47, 0x46],
            NetworkKind::Test => [0x04, 0x5f, 0x1c, 0xf6],
        }
    }

    /// SLIP-132 version bytes for BIP-84 account private keys (`zprv` /
    /// `vprv`). Used by the BIP-84 test vectors only.
    pub fn bip84_prv_version(self) -> [u8; 4] {
        match self {
            NetworkKind::Main => [0x04, 0xb2, 0x43, 0x0c],
            NetworkKind::Test => [0x04, 0x5f, 0x18, 0xbc],
        }
    }

    /// The SLIP-44 coin type.
    pub fn coin_type(self) -> u32 {
        match self {
            NetworkKind::Main => 0,
            NetworkKind::Test => 1,
        }
    }
}
