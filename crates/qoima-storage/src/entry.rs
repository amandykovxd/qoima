//! What the encrypted records contain (`docs/format.md`, "Entry payloads").
//!
//! A payload is a fixed sequence of fields for its type. Each field is a
//! 2-byte little-endian length followed by that many bytes; text fields
//! must be UTF-8. Nothing may follow the last field.

use crate::format::RecordType;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use qoima_crypto::zeroize::Zeroize;

/// UTF-8 text that is erased when dropped and never printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Text(Vec<u8>);

impl Text {
    /// Copies `s`.
    pub fn new(s: &str) -> Text {
        Text(s.as_bytes().to_vec())
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        // Only ever built from &str or checked UTF-8.
        core::str::from_utf8(&self.0).unwrap_or("")
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for Text {
    fn from(s: &str) -> Text {
        Text::new(s)
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Text(..)")
    }
}

/// The networks a seed can be used on, as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SeedNetwork {
    /// Bitcoin mainnet.
    Bitcoin = 0,
    /// testnet3/testnet4.
    Testnet = 1,
    /// signet.
    Signet = 2,
    /// regtest.
    Regtest = 3,
}

/// A stored entry.
#[derive(Clone, PartialEq, Eq)]
pub enum Entry {
    /// The wallet seed: BIP-39 entropy and passphrase, plus the network and
    /// account the device uses it for.
    Seed {
        /// Network.
        network: SeedNetwork,
        /// BIP-84 account number.
        account: u32,
        /// 16, 20, 24, 28 or 32 bytes of BIP-39 entropy.
        entropy: Text,
        /// BIP-39 passphrase, possibly empty.
        passphrase: Text,
    },
    /// A bank account or card.
    BankAccount {
        /// Label shown in lists.
        name: Text,
        /// Bank.
        bank: Text,
        /// Account number or IBAN.
        number: Text,
        /// Card number; shown masked unless asked for.
        card: Text,
        /// Free text.
        notes: Text,
    },
    /// A password.
    Password {
        /// Label shown in lists.
        title: Text,
        /// User name.
        username: Text,
        /// The password.
        password: Text,
        /// Where it is used.
        url: Text,
        /// Free text.
        notes: Text,
    },
    /// A note.
    Note {
        /// Label shown in lists.
        title: Text,
        /// Body.
        text: Text,
    },
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Entry::{:?}(..)", self.kind())
    }
}

/// The kind of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// [`Entry::Seed`].
    Seed,
    /// [`Entry::BankAccount`].
    BankAccount,
    /// [`Entry::Password`].
    Password,
    /// [`Entry::Note`].
    Note,
}

impl Kind {
    /// The record type that stores this kind.
    pub fn record_type(self) -> RecordType {
        match self {
            Kind::Seed => RecordType::Seed,
            Kind::BankAccount => RecordType::BankAccount,
            Kind::Password => RecordType::Password,
            Kind::Note => RecordType::Note,
        }
    }

    /// The kind stored in a record type, if any.
    pub fn from_record_type(t: RecordType) -> Option<Kind> {
        Some(match t {
            RecordType::Seed => Kind::Seed,
            RecordType::BankAccount => Kind::BankAccount,
            RecordType::Password => Kind::Password,
            RecordType::Note => Kind::Note,
            _ => return None,
        })
    }
}

/// Why a payload was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryError {
    /// Ends inside a field.
    Truncated,
    /// Bytes after the last field.
    TrailingData,
    /// A text field is not UTF-8.
    NotUtf8,
    /// A field longer than 65535 bytes.
    FieldTooLong,
    /// A value out of range (network, entropy length, passphrase).
    Invalid,
}

fn put(out: &mut Vec<u8>, field: &[u8]) -> Result<(), EntryError> {
    let n = u16::try_from(field.len()).map_err(|_| EntryError::FieldTooLong)?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(field);
    Ok(())
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn raw(&mut self) -> Result<&'a [u8], EntryError> {
        if self.0.len() < 2 {
            return Err(EntryError::Truncated);
        }
        let n = u16::from_le_bytes([self.0[0], self.0[1]]) as usize;
        if self.0.len() < 2 + n {
            return Err(EntryError::Truncated);
        }
        let (f, rest) = self.0[2..].split_at(n);
        self.0 = rest;
        Ok(f)
    }

    fn text(&mut self) -> Result<Text, EntryError> {
        let f = self.raw()?;
        core::str::from_utf8(f).map_err(|_| EntryError::NotUtf8)?;
        Ok(Text(f.to_vec()))
    }

    fn end(self) -> Result<(), EntryError> {
        if self.0.is_empty() { Ok(()) } else { Err(EntryError::TrailingData) }
    }
}

fn valid_entropy(len: usize) -> bool {
    matches!(len, 16 | 20 | 24 | 28 | 32)
}

fn valid_passphrase(p: &[u8]) -> bool {
    p.iter().all(|&c| (0x20..=0x7e).contains(&c))
}

impl Entry {
    /// The kind of this entry.
    pub fn kind(&self) -> Kind {
        match self {
            Entry::Seed { .. } => Kind::Seed,
            Entry::BankAccount { .. } => Kind::BankAccount,
            Entry::Password { .. } => Kind::Password,
            Entry::Note { .. } => Kind::Note,
        }
    }

    /// The label shown in lists. The seed has none.
    pub fn title(&self) -> &str {
        match self {
            Entry::Seed { .. } => "",
            Entry::BankAccount { name, .. } => name.as_str(),
            Entry::Password { title, .. } => title.as_str(),
            Entry::Note { title, .. } => title.as_str(),
        }
    }

    /// A seed entry. Entropy is raw bytes, kept in a [`Text`] for erasure.
    pub fn seed(network: SeedNetwork, account: u32, entropy: &[u8], passphrase: &str) -> Result<Entry, EntryError> {
        if !valid_entropy(entropy.len()) || !valid_passphrase(passphrase.as_bytes()) {
            return Err(EntryError::Invalid);
        }
        Ok(Entry::Seed { network, account, entropy: Text(entropy.to_vec()), passphrase: Text::new(passphrase) })
    }

    /// The entropy bytes of a seed entry.
    pub fn entropy(&self) -> Option<&[u8]> {
        match self {
            Entry::Seed { entropy, .. } => Some(&entropy.0),
            _ => None,
        }
    }

    /// The payload bytes. The caller erases them after use.
    pub fn encode(&self) -> Result<Vec<u8>, EntryError> {
        let mut out = Vec::new();
        match self {
            Entry::Seed { network, account, entropy, passphrase } => {
                out.push(*network as u8);
                out.extend_from_slice(&account.to_le_bytes());
                put(&mut out, &entropy.0)?;
                put(&mut out, &passphrase.0)?;
            }
            Entry::BankAccount { name, bank, number, card, notes } => {
                for f in [name, bank, number, card, notes] {
                    put(&mut out, &f.0)?;
                }
            }
            Entry::Password { title, username, password, url, notes } => {
                for f in [title, username, password, url, notes] {
                    put(&mut out, &f.0)?;
                }
            }
            Entry::Note { title, text } => {
                put(&mut out, &title.0)?;
                put(&mut out, &text.0)?;
            }
        }
        Ok(out)
    }

    /// Parses a payload of the given kind.
    pub fn decode(kind: Kind, b: &[u8]) -> Result<Entry, EntryError> {
        Ok(match kind {
            Kind::Seed => {
                if b.len() < 5 {
                    return Err(EntryError::Truncated);
                }
                let network = match b[0] {
                    0 => SeedNetwork::Bitcoin,
                    1 => SeedNetwork::Testnet,
                    2 => SeedNetwork::Signet,
                    3 => SeedNetwork::Regtest,
                    _ => return Err(EntryError::Invalid),
                };
                let account = u32::from_le_bytes([b[1], b[2], b[3], b[4]]);
                let mut f = Fields(&b[5..]);
                let entropy = Text(f.raw()?.to_vec());
                let passphrase = f.text()?;
                f.end()?;
                if !valid_entropy(entropy.0.len()) || !valid_passphrase(&passphrase.0) || account >= 1 << 31 {
                    return Err(EntryError::Invalid);
                }
                Entry::Seed { network, account, entropy, passphrase }
            }
            Kind::BankAccount => {
                let mut f = Fields(b);
                let e = Entry::BankAccount {
                    name: f.text()?,
                    bank: f.text()?,
                    number: f.text()?,
                    card: f.text()?,
                    notes: f.text()?,
                };
                f.end()?;
                e
            }
            Kind::Password => {
                let mut f = Fields(b);
                let e = Entry::Password {
                    title: f.text()?,
                    username: f.text()?,
                    password: f.text()?,
                    url: f.text()?,
                    notes: f.text()?,
                };
                f.end()?;
                e
            }
            Kind::Note => {
                let mut f = Fields(b);
                let e = Entry::Note { title: f.text()?, text: f.text()? };
                f.end()?;
                e
            }
        })
    }
}

/// A card number with every digit but the last four replaced by `*`.
/// Other characters (spaces, dashes) are kept so the grouping stays.
pub fn mask_card(card: &str) -> String {
    let digits = card.chars().filter(|c| c.is_ascii_digit()).count();
    let mut seen = 0;
    card.chars()
        .map(|c| {
            if c.is_ascii_digit() {
                seen += 1;
                if seen + 4 <= digits { '*' } else { c }
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_all_but_last_four() {
        assert_eq!(mask_card("4111 1111 1111 1234"), "**** **** **** 1234");
        assert_eq!(mask_card("123"), "123");
        assert_eq!(mask_card(""), "");
    }

    #[test]
    fn debug_hides_contents() {
        let e = Entry::Note { title: "t".into(), text: "secret".into() };
        assert_eq!(alloc::format!("{e:?}"), "Entry::Note(..)");
    }
}
