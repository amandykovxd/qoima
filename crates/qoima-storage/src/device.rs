//! PIN unlock, failure counter, wipe, and encrypted entries over a
//! [`Store`].

use crate::entry::{Entry, EntryError, Kind};
use crate::format::{self, Header, KdfParams, KeyBlob, MAX_PLAINTEXT, NONCE_LEN, Record, SALT_LEN, TAG_LEN};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use qoima_crypto::aead::{xchacha20poly1305_open, xchacha20poly1305_seal};
use qoima_crypto::argon2::{Params, argon2id_alloc};
use qoima_crypto::drbg::{HmacDrbg, MAX_REQUEST};
use qoima_crypto::hmac::Hmac;
use qoima_crypto::sha256::Sha256;
use qoima_crypto::zeroize::Zeroizing;

/// Domain separation for the key-encryption key.
pub const KEK_LABEL: &[u8] = b"qoima/kek/v1";
/// Wrong PINs in a row before the keys are erased, unless set otherwise.
pub const DEFAULT_MAX_FAILURES: u32 = 10;

/// Where a blob lives. The store decides how slots map to files or flash
/// pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Slot {
    /// The key blob.
    Keys,
    /// The failure counter.
    Counter,
    /// An entry record: 0 is the seed, 1.. are vault entries.
    Entry(u32),
}

/// A storage operation failed. Carries no data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreError;

/// Persistent storage for the blobs.
///
/// `write` must be atomic and durable when it returns: after a crash the
/// slot holds either the old or the new contents, never a mix. The
/// simulator writes a temporary file, syncs it and renames it over the old
/// one.
pub trait Store {
    /// Reads a slot; `None` if it is empty.
    fn read(&self, slot: Slot) -> Result<Option<Vec<u8>>, StoreError>;
    /// Replaces the contents of a slot.
    fn write(&mut self, slot: Slot, data: &[u8]) -> Result<(), StoreError>;
    /// Empties a slot. Emptying an empty slot is not an error.
    fn remove(&mut self, slot: Slot) -> Result<(), StoreError>;
    /// The ids of the entry slots in use, ascending.
    fn entry_ids(&self) -> Result<Vec<u32>, StoreError>;
}

/// A store in memory, for tests and for the firmware before flash support.
#[derive(Clone, Debug, Default)]
pub struct MemStore {
    slots: BTreeMap<Slot, Vec<u8>>,
}

impl MemStore {
    /// An empty store.
    pub fn new() -> MemStore {
        MemStore::default()
    }
}

impl Store for MemStore {
    fn read(&self, slot: Slot) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.slots.get(&slot).cloned())
    }

    fn write(&mut self, slot: Slot, data: &[u8]) -> Result<(), StoreError> {
        self.slots.insert(slot, data.to_vec());
        Ok(())
    }

    fn remove(&mut self, slot: Slot) -> Result<(), StoreError> {
        self.slots.remove(&slot);
        Ok(())
    }

    fn entry_ids(&self) -> Result<Vec<u32>, StoreError> {
        Ok(self.slots.keys().filter_map(|s| if let Slot::Entry(id) = s { Some(*id) } else { None }).collect())
    }
}

/// A source of random bytes.
pub trait Rng {
    /// Fills `out` with random bytes.
    fn fill(&mut self, out: &mut [u8]);
}

impl Rng for HmacDrbg {
    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(MAX_REQUEST) {
            // Requests are small and the reseed interval is 2^48 calls.
            self.generate(chunk, &[]).expect("HMAC_DRBG generate");
        }
    }
}

/// What can go wrong. No variant carries stored or secret data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No key blob: the device has not been set up.
    NotInitialized,
    /// A key blob already exists.
    AlreadyInitialized,
    /// The PIN was wrong; this many attempts are left.
    WrongPin {
        /// Attempts left before the keys are erased.
        remaining: u32,
    },
    /// Too many wrong PINs: the keys and records have been erased.
    Wiped,
    /// The store failed. Nothing about the PIN was checked if this happens
    /// before the counter is written.
    Store,
    /// A blob is malformed or fails authentication under the right key.
    Corrupt,
    /// The entry is invalid or too large.
    Entry(EntryError),
    /// Invalid settings.
    Settings,
    /// No entry with that id.
    NotFound,
}

impl From<StoreError> for Error {
    fn from(_: StoreError) -> Error {
        Error::Store
    }
}

impl From<EntryError> for Error {
    fn from(e: EntryError) -> Error {
        Error::Entry(e)
    }
}

/// Cost settings chosen at setup and stored in the key blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Argon2id parameters.
    pub kdf: KdfParams,
    /// Wrong PINs in a row before the keys are erased.
    pub max_failures: u32,
}

impl Settings {
    /// Desktop simulator: 19 MiB, 2 passes, 1 lane (the OWASP minimum for
    /// Argon2id).
    pub const DESKTOP: Settings =
        Settings { kdf: KdfParams { m_cost: 19 * 1024, t_cost: 2, lanes: 1 }, max_failures: DEFAULT_MAX_FAILURES };
    /// RP2350 with 520 KiB of RAM: 256 KiB and more passes instead.
    pub const DEVICE: Settings =
        Settings { kdf: KdfParams { m_cost: 256, t_cost: 16, lanes: 1 }, max_failures: DEFAULT_MAX_FAILURES };
}

/// The key-encryption key:
/// `HMAC-SHA256(device_secret, KEK_LABEL || Argon2id(pin, salt))`.
pub fn derive_kek(
    pin: &[u8],
    device_secret: &[u8; 32],
    kdf: &KdfParams,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Params { m_cost: kdf.m_cost, t_cost: kdf.t_cost, lanes: kdf.lanes };
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon2id_alloc(&params, pin, salt, &[], &[], &mut *stretched).map_err(|_| Error::Settings)?;
    let mut mac = Hmac::<Sha256>::new(device_secret);
    mac.update(KEK_LABEL);
    mac.update(&*stretched);
    Ok(Zeroizing::new(mac.finalize()))
}

fn wrap(
    dek: &[u8; 32],
    pin: &[u8],
    device_secret: &[u8; 32],
    settings: &Settings,
    rng: &mut dyn Rng,
) -> Result<KeyBlob, Error> {
    let mut blob = KeyBlob {
        kdf: settings.kdf,
        max_failures: settings.max_failures,
        salt: [0; SALT_LEN],
        nonce: [0; NONCE_LEN],
        wrapped: *dek,
        tag: [0; TAG_LEN],
    };
    rng.fill(&mut blob.salt);
    rng.fill(&mut blob.nonce);
    // Validate through the parser so we never write a blob we cannot read.
    let probe = blob.encode();
    KeyBlob::parse(&probe).map_err(|_| Error::Settings)?;
    let kek = derive_kek(pin, device_secret, &blob.kdf, &blob.salt)?;
    blob.tag = xchacha20poly1305_seal(&kek, &blob.nonce, &blob.ad(), &mut blob.wrapped).map_err(|_| Error::Settings)?;
    Ok(blob)
}

/// The device's stored state.
pub struct Device<S: Store> {
    store: S,
}

impl<S: Store> Device<S> {
    /// Wraps a store.
    pub fn new(store: S) -> Device<S> {
        Device { store }
    }

    /// The store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Gives the store back.
    pub fn into_store(self) -> S {
        self.store
    }

    fn keys(&self) -> Result<KeyBlob, Error> {
        let b = self.store.read(Slot::Keys)?.ok_or(Error::NotInitialized)?;
        KeyBlob::parse(&b).map_err(|_| Error::Corrupt)
    }

    /// True once [`Device::initialize`] has run and no wipe happened since.
    pub fn is_initialized(&self) -> Result<bool, Error> {
        Ok(self.store.read(Slot::Keys)?.is_some())
    }

    /// Wrong PINs since the last correct one, and the limit. A missing or
    /// unreadable counter counts as one attempt short of the limit.
    pub fn failures(&self) -> Result<(u32, u32), Error> {
        let blob = self.keys()?;
        Ok((self.counter(&blob)?, blob.max_failures))
    }

    fn counter(&self, blob: &KeyBlob) -> Result<u32, Error> {
        Ok(match self.store.read(Slot::Counter)? {
            Some(b) => format::parse_counter(&b).unwrap_or(blob.max_failures - 1),
            None => blob.max_failures - 1,
        })
    }

    /// Sets the device up with a fresh data key under `pin`.
    pub fn initialize(
        &mut self,
        pin: &[u8],
        device_secret: &[u8; 32],
        settings: &Settings,
        rng: &mut dyn Rng,
    ) -> Result<Unlocked<'_, S>, Error> {
        if self.is_initialized()? {
            return Err(Error::AlreadyInitialized);
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *dek);
        let blob = wrap(&dek, pin, device_secret, settings, rng)?;
        self.store.write(Slot::Counter, &format::encode_counter(0))?;
        self.store.write(Slot::Keys, &blob.encode())?;
        Ok(Unlocked { device: self, dek })
    }

    /// Checks `pin` and returns the unlocked device.
    ///
    /// The failure counter is incremented and written before the PIN is
    /// checked, and reset to 0 only after a correct PIN. A crash or power
    /// cut during the check therefore costs an attempt instead of giving a
    /// free one. When the limit is reached the keys are erased.
    pub fn unlock(&mut self, pin: &[u8], device_secret: &[u8; 32]) -> Result<Unlocked<'_, S>, Error> {
        let blob = self.keys()?;
        let failures = self.counter(&blob)?;
        if failures >= blob.max_failures {
            self.wipe()?;
            return Err(Error::Wiped);
        }
        let attempt = failures + 1;
        self.store.write(Slot::Counter, &format::encode_counter(attempt))?;

        let kek = derive_kek(pin, device_secret, &blob.kdf, &blob.salt)?;
        let mut dek = Zeroizing::new(blob.wrapped);
        if xchacha20poly1305_open(&kek, &blob.nonce, &blob.ad(), &mut dek[..], &blob.tag).is_ok() {
            self.store.write(Slot::Counter, &format::encode_counter(0))?;
            return Ok(Unlocked { device: self, dek });
        }
        if attempt >= blob.max_failures {
            self.wipe()?;
            return Err(Error::Wiped);
        }
        Err(Error::WrongPin { remaining: blob.max_failures - attempt })
    }

    /// Erases the key blob first (which alone makes every record
    /// unreadable), then the counter and all records.
    pub fn wipe(&mut self) -> Result<(), Error> {
        self.store.remove(Slot::Keys)?;
        self.store.remove(Slot::Counter)?;
        for id in self.store.entry_ids()? {
            self.store.remove(Slot::Entry(id))?;
        }
        Ok(())
    }
}

/// An unlocked device: holds the data key until dropped.
pub struct Unlocked<'a, S: Store> {
    device: &'a mut Device<S>,
    dek: Zeroizing<[u8; 32]>,
}

/// One line of [`Unlocked::list`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// Entry id.
    pub id: u32,
    /// Kind.
    pub kind: Kind,
    /// Its title.
    pub title: String,
}

/// Encrypts `entry` as the record with id `id`.
pub fn seal_entry(dek: &[u8; 32], id: u32, entry: &Entry, rng: &mut dyn Rng) -> Result<Vec<u8>, Error> {
    let header = Header { kind: entry.kind().record_type(), id };
    // Check id against type the same way the parser will.
    Header::parse(&header.encode()).map_err(|_| Error::NotFound)?;
    let mut buf = Zeroizing::new(entry.encode()?);
    if buf.len() > MAX_PLAINTEXT {
        return Err(Error::Entry(EntryError::FieldTooLong));
    }
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill(&mut nonce);
    let tag = xchacha20poly1305_seal(dek, &nonce, &header.encode(), &mut buf[..]).map_err(|_| Error::Corrupt)?;
    Ok(Record { header, nonce, ciphertext: &buf, tag }.encode())
}

/// Decrypts the record `bytes`, which must have id `id`.
pub fn open_entry(dek: &[u8; 32], id: u32, bytes: &[u8]) -> Result<Entry, Error> {
    let r = Record::parse(bytes).map_err(|_| Error::Corrupt)?;
    if r.header.id != id {
        return Err(Error::Corrupt);
    }
    let kind = Kind::from_record_type(r.header.kind).ok_or(Error::Corrupt)?;
    let mut buf = Zeroizing::new(r.ciphertext.to_vec());
    xchacha20poly1305_open(dek, &r.nonce, &r.header.encode(), &mut buf[..], &r.tag).map_err(|_| Error::Corrupt)?;
    Entry::decode(kind, &buf).map_err(|_| Error::Corrupt)
}

impl<S: Store> Unlocked<'_, S> {
    /// Stores the seed (record 0), replacing any earlier one.
    pub fn set_seed(&mut self, seed: &Entry, rng: &mut dyn Rng) -> Result<(), Error> {
        if seed.kind() != Kind::Seed {
            return Err(Error::Entry(EntryError::Invalid));
        }
        let rec = seal_entry(&self.dek, 0, seed, rng)?;
        self.device.store.write(Slot::Entry(0), &rec)?;
        Ok(())
    }

    /// The seed, if one is stored.
    pub fn seed(&self) -> Result<Option<Entry>, Error> {
        match self.device.store.read(Slot::Entry(0))? {
            Some(b) => open_entry(&self.dek, 0, &b).map(Some),
            None => Ok(None),
        }
    }

    /// Adds a vault entry and returns its id.
    pub fn add(&mut self, entry: &Entry, rng: &mut dyn Rng) -> Result<u32, Error> {
        if entry.kind() == Kind::Seed {
            return Err(Error::Entry(EntryError::Invalid));
        }
        let ids = self.device.store.entry_ids()?;
        let id = ids.iter().copied().max().unwrap_or(0).checked_add(1).ok_or(Error::Store)?;
        let rec = seal_entry(&self.dek, id, entry, rng)?;
        self.device.store.write(Slot::Entry(id), &rec)?;
        Ok(id)
    }

    /// A vault entry by id.
    pub fn get(&self, id: u32) -> Result<Entry, Error> {
        if id == 0 {
            return Err(Error::NotFound);
        }
        let b = self.device.store.read(Slot::Entry(id))?.ok_or(Error::NotFound)?;
        open_entry(&self.dek, id, &b)
    }

    /// All vault entries with their titles, by id. Fails if any record is
    /// corrupt.
    pub fn list(&self) -> Result<Vec<Listed>, Error> {
        let mut out = Vec::new();
        for id in self.device.store.entry_ids()? {
            if id == 0 {
                continue;
            }
            let e = self.get(id)?;
            out.push(Listed { id, kind: e.kind(), title: String::from(e.title()) });
        }
        Ok(out)
    }

    /// Removes a vault entry.
    pub fn remove(&mut self, id: u32) -> Result<(), Error> {
        if id == 0 || self.device.store.read(Slot::Entry(id))?.is_none() {
            return Err(Error::NotFound);
        }
        self.device.store.remove(Slot::Entry(id))?;
        Ok(())
    }

    /// Re-wraps the data key under a new PIN with a new salt. The records
    /// stay as they are.
    pub fn change_pin(&mut self, new_pin: &[u8], device_secret: &[u8; 32], rng: &mut dyn Rng) -> Result<(), Error> {
        let old = self.device.keys()?;
        let settings = Settings { kdf: old.kdf, max_failures: old.max_failures };
        let blob = wrap(&self.dek, new_pin, device_secret, &settings, rng)?;
        self.device.store.write(Slot::Keys, &blob.encode())?;
        Ok(())
    }

    /// Erases everything, as [`Device::wipe`].
    pub fn wipe(self) -> Result<(), Error> {
        self.device.wipe()
    }
}
