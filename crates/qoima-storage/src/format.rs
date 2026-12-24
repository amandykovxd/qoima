//! Byte layout of the stored blobs (`docs/format.md`). Parsing only; the
//! cryptography is in [`crate::device`].
//!
//! Every blob starts with the same 10-byte header:
//!
//! ```text
//! magic "QOIM" (4) | format version (1) | record type (1) | record id (4, LE)
//! ```

use alloc::vec::Vec;

/// First four bytes of every blob.
pub const MAGIC: [u8; 4] = *b"QOIM";
/// The only format version this code reads and writes.
pub const VERSION: u8 = 1;
/// Length of the common header.
pub const HEADER_LEN: usize = 10;
/// XChaCha20 nonce length.
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Salt length for Argon2id.
pub const SALT_LEN: usize = 16;
/// Length of the key blob.
pub const KEYS_LEN: usize = HEADER_LEN + 16 + SALT_LEN + NONCE_LEN + 32 + TAG_LEN;
/// Length of the authenticated part of the key blob.
pub const KEYS_AD_LEN: usize = HEADER_LEN + 16 + SALT_LEN;
/// Length of the counter blob.
pub const COUNTER_LEN: usize = HEADER_LEN + 4;
/// Largest record plaintext accepted (64 KiB).
pub const MAX_PLAINTEXT: usize = 65536;

/// Record types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordType {
    /// The wrapped data key and its KDF parameters.
    Keys = 0x01,
    /// The PIN failure counter.
    Counter = 0x02,
    /// The wallet seed.
    Seed = 0x10,
    /// A bank account or card.
    BankAccount = 0x20,
    /// A password entry.
    Password = 0x21,
    /// A free-text note.
    Note = 0x22,
}

impl RecordType {
    /// Parses a record type byte.
    pub fn from_u8(b: u8) -> Option<RecordType> {
        Some(match b {
            0x01 => RecordType::Keys,
            0x02 => RecordType::Counter,
            0x10 => RecordType::Seed,
            0x20 => RecordType::BankAccount,
            0x21 => RecordType::Password,
            0x22 => RecordType::Note,
            _ => return None,
        })
    }

    /// True for the types that hold an encrypted entry.
    pub fn is_entry(self) -> bool {
        matches!(self, RecordType::Seed | RecordType::BankAccount | RecordType::Password | RecordType::Note)
    }
}

/// Why a blob was rejected. Carries no stored data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// Wrong length for its type.
    Length,
    /// Does not start with `QOIM`.
    Magic,
    /// A format version other than 1.
    Version,
    /// Unknown record type, or not the type expected here.
    Type,
    /// A field is out of range (record id, KDF parameter).
    Field,
}

/// The common header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Record type.
    pub kind: RecordType,
    /// Record id: 0 for keys, counter and seed; 1.. for vault entries.
    pub id: u32,
}

impl Header {
    /// The 10 header bytes.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[..4].copy_from_slice(&MAGIC);
        h[4] = VERSION;
        h[5] = self.kind as u8;
        h[6..].copy_from_slice(&self.id.to_le_bytes());
        h
    }

    /// Parses the header at the start of `b`.
    pub fn parse(b: &[u8]) -> Result<Header, FormatError> {
        if b.len() < HEADER_LEN {
            return Err(FormatError::Length);
        }
        if b[..4] != MAGIC {
            return Err(FormatError::Magic);
        }
        if b[4] != VERSION {
            return Err(FormatError::Version);
        }
        let kind = RecordType::from_u8(b[5]).ok_or(FormatError::Type)?;
        let id = u32::from_le_bytes([b[6], b[7], b[8], b[9]]);
        let id_ok = match kind {
            RecordType::Keys | RecordType::Counter | RecordType::Seed => id == 0,
            _ => id != 0,
        };
        if !id_ok {
            return Err(FormatError::Field);
        }
        Ok(Header { kind, id })
    }
}

/// Argon2id cost parameters as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost: u32,
    /// Passes.
    pub t_cost: u32,
    /// Lanes.
    pub lanes: u32,
}

/// Smallest memory cost accepted when reading, so a modified blob cannot
/// make the PIN check cheap without failing authentication first.
pub const MIN_M_COST: u32 = 64;
/// Largest memory cost accepted when reading (1 GiB).
pub const MAX_M_COST: u32 = 1 << 20;
/// Largest number of passes accepted when reading.
pub const MAX_T_COST: u32 = 64;
/// Largest number of lanes accepted when reading.
pub const MAX_LANES: u32 = 16;

impl KdfParams {
    fn valid(&self) -> bool {
        (1..=MAX_LANES).contains(&self.lanes)
            && (1..=MAX_T_COST).contains(&self.t_cost)
            && (MIN_M_COST..=MAX_M_COST).contains(&self.m_cost)
            && self.m_cost >= 8 * self.lanes
    }
}

/// The key blob: KDF parameters, failure limit, salt, and the wrapped data
/// key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyBlob {
    /// Argon2id parameters.
    pub kdf: KdfParams,
    /// Wrong PINs in a row before the keys are erased (1..=100).
    pub max_failures: u32,
    /// Argon2id salt.
    pub salt: [u8; SALT_LEN],
    /// Nonce of the wrapped key.
    pub nonce: [u8; NONCE_LEN],
    /// The data key encrypted under the key-encryption key.
    pub wrapped: [u8; 32],
    /// Its Poly1305 tag.
    pub tag: [u8; TAG_LEN],
}

/// Largest failure limit accepted.
pub const MAX_FAILURE_LIMIT: u32 = 100;

impl KeyBlob {
    /// The authenticated prefix: header, parameters, failure limit, salt.
    pub fn ad(&self) -> [u8; KEYS_AD_LEN] {
        let mut a = [0u8; KEYS_AD_LEN];
        a[..HEADER_LEN].copy_from_slice(&Header { kind: RecordType::Keys, id: 0 }.encode());
        a[10..14].copy_from_slice(&self.kdf.m_cost.to_le_bytes());
        a[14..18].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        a[18..22].copy_from_slice(&self.kdf.lanes.to_le_bytes());
        a[22..26].copy_from_slice(&self.max_failures.to_le_bytes());
        a[26..42].copy_from_slice(&self.salt);
        a
    }

    /// The full blob.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(KEYS_LEN);
        v.extend_from_slice(&self.ad());
        v.extend_from_slice(&self.nonce);
        v.extend_from_slice(&self.wrapped);
        v.extend_from_slice(&self.tag);
        v
    }

    /// Parses a key blob.
    pub fn parse(b: &[u8]) -> Result<KeyBlob, FormatError> {
        let h = Header::parse(b)?;
        if h.kind != RecordType::Keys {
            return Err(FormatError::Type);
        }
        if b.len() != KEYS_LEN {
            return Err(FormatError::Length);
        }
        let u = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let kdf = KdfParams { m_cost: u(10), t_cost: u(14), lanes: u(18) };
        let max_failures = u(22);
        if !kdf.valid() || !(1..=MAX_FAILURE_LIMIT).contains(&max_failures) {
            return Err(FormatError::Field);
        }
        let mut blob = KeyBlob {
            kdf,
            max_failures,
            salt: [0; SALT_LEN],
            nonce: [0; NONCE_LEN],
            wrapped: [0; 32],
            tag: [0; TAG_LEN],
        };
        blob.salt.copy_from_slice(&b[26..42]);
        blob.nonce.copy_from_slice(&b[42..66]);
        blob.wrapped.copy_from_slice(&b[66..98]);
        blob.tag.copy_from_slice(&b[98..114]);
        Ok(blob)
    }
}

/// Encodes the counter blob.
pub fn encode_counter(failures: u32) -> [u8; COUNTER_LEN] {
    let mut c = [0u8; COUNTER_LEN];
    c[..HEADER_LEN].copy_from_slice(&Header { kind: RecordType::Counter, id: 0 }.encode());
    c[HEADER_LEN..].copy_from_slice(&failures.to_le_bytes());
    c
}

/// Parses the counter blob.
pub fn parse_counter(b: &[u8]) -> Result<u32, FormatError> {
    let h = Header::parse(b)?;
    if h.kind != RecordType::Counter {
        return Err(FormatError::Type);
    }
    if b.len() != COUNTER_LEN {
        return Err(FormatError::Length);
    }
    Ok(u32::from_le_bytes([b[10], b[11], b[12], b[13]]))
}

/// An encrypted entry record, split into its parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    /// Its header, which is also the associated data.
    pub header: Header,
    /// XChaCha20 nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext, as long as the plaintext.
    pub ciphertext: &'a [u8],
    /// Poly1305 tag.
    pub tag: [u8; TAG_LEN],
}

impl<'a> Record<'a> {
    /// Parses an entry record.
    pub fn parse(b: &'a [u8]) -> Result<Record<'a>, FormatError> {
        let header = Header::parse(b)?;
        if !header.kind.is_entry() {
            return Err(FormatError::Type);
        }
        let min = HEADER_LEN + NONCE_LEN + TAG_LEN;
        if b.len() < min || b.len() - min > MAX_PLAINTEXT {
            return Err(FormatError::Length);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&b[HEADER_LEN..HEADER_LEN + NONCE_LEN]);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&b[b.len() - TAG_LEN..]);
        Ok(Record { header, nonce, ciphertext: &b[HEADER_LEN + NONCE_LEN..b.len() - TAG_LEN], tag })
    }

    /// The full record.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER_LEN + NONCE_LEN + self.ciphertext.len() + TAG_LEN);
        v.extend_from_slice(&self.header.encode());
        v.extend_from_slice(&self.nonce);
        v.extend_from_slice(self.ciphertext);
        v.extend_from_slice(&self.tag);
        v
    }
}
