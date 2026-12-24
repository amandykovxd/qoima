//! Behaviour of the encrypted store: round trips, tampering, the PIN
//! failure counter (including a crash right after it is written), wipe.

use proptest::prelude::*;
use qoima_crypto::drbg::HmacDrbg;
use qoima_storage::device::{Error, MemStore, Settings, Slot, Store, StoreError};
use qoima_storage::entry::{Entry, Kind, SeedNetwork};
use qoima_storage::format::KdfParams;
use qoima_storage::{Device, Text};
use std::panic::{AssertUnwindSafe, catch_unwind};

const DS: [u8; 32] = [0x5a; 32];
const PIN: &[u8] = b"2468";

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig { cases, failure_persistence: None, ..ProptestConfig::default() }
}

fn fast(max_failures: u32) -> Settings {
    Settings { kdf: KdfParams { m_cost: 64, t_cost: 1, lanes: 1 }, max_failures }
}

fn rng(tag: u8) -> HmacDrbg {
    HmacDrbg::new(&[tag; 32], b"storage tests", b"").unwrap()
}

fn counter(s: &impl Store) -> Option<u32> {
    s.read(Slot::Counter).unwrap().map(|b| qoima_storage::format::parse_counter(&b).unwrap())
}

fn setup(max: u32) -> Device<MemStore> {
    let mut d = Device::new(MemStore::new());
    d.initialize(PIN, &DS, &fast(max), &mut rng(1)).unwrap();
    d
}

fn text() -> impl Strategy<Value = String> {
    proptest::string::string_regex("(?s).{0,40}").unwrap()
}

fn arb_entry() -> impl Strategy<Value = Entry> {
    prop_oneof![
        (text(), text(), text(), text(), text()).prop_map(|(a, b, c, d, e)| Entry::BankAccount {
            name: Text::new(&a),
            bank: Text::new(&b),
            number: Text::new(&c),
            card: Text::new(&d),
            notes: Text::new(&e)
        }),
        (text(), text(), text(), text(), text()).prop_map(|(a, b, c, d, e)| Entry::Password {
            title: Text::new(&a),
            username: Text::new(&b),
            password: Text::new(&c),
            url: Text::new(&d),
            notes: Text::new(&e)
        }),
        (text(), text()).prop_map(|(a, b)| Entry::Note { title: Text::new(&a), text: Text::new(&b) }),
    ]
}

proptest! {
    #![proptest_config(cfg(64))]

    /// Every entry reads back as written, after a fresh unlock.
    #[test]
    fn entries_round_trip(entries in proptest::collection::vec(arb_entry(), 1..6)) {
        let mut d = setup(10);
        let mut r = rng(2);
        let mut ids = Vec::new();
        {
            let mut u = d.unlock(PIN, &DS).unwrap();
            for e in &entries {
                ids.push(u.add(e, &mut r).unwrap());
            }
        }
        let u = d.unlock(PIN, &DS).unwrap();
        for (id, e) in ids.iter().zip(&entries) {
            prop_assert_eq!(&u.get(*id).unwrap(), e);
        }
        let listed = u.list().unwrap();
        prop_assert_eq!(listed.len(), entries.len());
        for (l, e) in listed.iter().zip(&entries) {
            prop_assert_eq!(l.title.as_str(), e.title());
        }
    }

    /// Changing any single byte of a record makes it unreadable.
    #[test]
    fn tampered_record_is_rejected(e in arb_entry(), pos in any::<usize>(), flip in 1u8..=255) {
        let mut d = setup(10);
        let id = d.unlock(PIN, &DS).unwrap().add(&e, &mut rng(3)).unwrap();
        let mut store = d.into_store();
        let mut rec = store.read(Slot::Entry(id)).unwrap().unwrap();
        let i = pos % rec.len();
        rec[i] ^= flip;
        store.write(Slot::Entry(id), &rec).unwrap();
        let mut d = Device::new(store);
        prop_assert_eq!(d.unlock(PIN, &DS).unwrap().get(id), Err(Error::Corrupt));
    }

    /// Changing any byte of the key blob is indistinguishable from a wrong
    /// PIN (or rejected as malformed) and never unlocks.
    #[test]
    fn tampered_key_blob_never_unlocks(pos in 0usize..114, flip in 1u8..=255) {
        let mut store = setup(10).into_store();
        let mut keys = store.read(Slot::Keys).unwrap().unwrap();
        keys[pos] ^= flip;
        store.write(Slot::Keys, &keys).unwrap();
        let mut d = Device::new(store);
        let r = d.unlock(PIN, &DS).map(|_| ());
        prop_assert!(matches!(r, Err(Error::WrongPin { .. }) | Err(Error::Corrupt)), "{:?}", r);
    }

    /// A wrong PIN is counted before it is checked, so a crash right after
    /// the counter write still costs the attempt.
    #[test]
    fn counter_survives_crash_before_check(before in 0u32..4, correct in any::<bool>()) {
        let mut store = setup(5).into_store();
        store.write(Slot::Counter, &qoima_storage::format::encode_counter(before)).unwrap();
        let mut d = Device::new(CrashStore { inner: store, crash_after_counter_write: true });
        let pin: &[u8] = if correct { PIN } else { b"0000" };
        let r = catch_unwind(AssertUnwindSafe(|| { let _ = d.unlock(pin, &DS); }));
        prop_assert!(r.is_err(), "the store should have crashed");
        let inner = d.into_store().inner;
        prop_assert_eq!(counter(&inner), Some(before + 1));
        // After the "reboot" the right PIN still works and resets it.
        let mut d = Device::new(inner);
        prop_assert!(d.unlock(PIN, &DS).is_ok());
        prop_assert_eq!(counter(d.store()), Some(0));
    }
}

/// A store that panics right after the counter has been written, like a
/// power cut between the write and the PIN check.
struct CrashStore {
    inner: MemStore,
    crash_after_counter_write: bool,
}

impl Store for CrashStore {
    fn read(&self, slot: Slot) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.read(slot)
    }
    fn write(&mut self, slot: Slot, data: &[u8]) -> Result<(), StoreError> {
        self.inner.write(slot, data)?;
        if slot == Slot::Counter && self.crash_after_counter_write {
            panic!("simulated power cut after the counter write");
        }
        Ok(())
    }
    fn remove(&mut self, slot: Slot) -> Result<(), StoreError> {
        self.inner.remove(slot)
    }
    fn entry_ids(&self) -> Result<Vec<u32>, StoreError> {
        self.inner.entry_ids()
    }
}

#[test]
fn wrong_pins_count_down_then_wipe() {
    let mut d = setup(3);
    d.unlock(PIN, &DS).unwrap().add(&Entry::Note { title: "t".into(), text: "x".into() }, &mut rng(4)).unwrap();
    assert_eq!(d.unlock(b"1111", &DS).err(), Some(Error::WrongPin { remaining: 2 }));
    assert_eq!(counter(d.store()), Some(1));
    assert_eq!(d.unlock(b"1111", &DS).err(), Some(Error::WrongPin { remaining: 1 }));
    // A correct PIN resets the count.
    assert!(d.unlock(PIN, &DS).is_ok());
    assert_eq!(counter(d.store()), Some(0));
    assert_eq!(d.failures().unwrap(), (0, 3));
    for left in [2, 1] {
        assert_eq!(d.unlock(b"1111", &DS).err(), Some(Error::WrongPin { remaining: left }));
    }
    assert_eq!(d.unlock(b"1111", &DS).err(), Some(Error::Wiped));
    let s = d.store();
    assert!(s.read(Slot::Keys).unwrap().is_none());
    assert!(s.read(Slot::Counter).unwrap().is_none());
    assert!(s.entry_ids().unwrap().is_empty());
    assert_eq!(d.unlock(PIN, &DS).err(), Some(Error::NotInitialized));
}

#[test]
fn default_limit_is_ten() {
    assert_eq!(Settings::DESKTOP.max_failures, 10);
    assert_eq!(Settings::DEVICE.max_failures, 10);
}

#[test]
fn wrong_device_secret_is_a_wrong_pin() {
    let mut d = setup(10);
    assert_eq!(d.unlock(PIN, &[0u8; 32]).err(), Some(Error::WrongPin { remaining: 9 }));
}

#[test]
fn missing_counter_leaves_one_attempt() {
    let mut store = setup(10).into_store();
    store.remove(Slot::Counter).unwrap();
    let mut d = Device::new(store);
    assert_eq!(d.failures().unwrap(), (9, 10));
    assert_eq!(d.unlock(b"9999", &DS).err(), Some(Error::Wiped));
}

#[test]
fn counter_at_limit_wipes_without_checking() {
    let mut store = setup(10).into_store();
    store.write(Slot::Counter, &qoima_storage::format::encode_counter(10)).unwrap();
    let mut d = Device::new(store);
    assert_eq!(d.unlock(PIN, &DS).err(), Some(Error::Wiped));
}

#[test]
fn records_cannot_be_moved_between_slots() {
    let mut d = setup(10);
    let mut r = rng(5);
    let (a, b) = {
        let mut u = d.unlock(PIN, &DS).unwrap();
        (
            u.add(&Entry::Note { title: "a".into(), text: "1".into() }, &mut r).unwrap(),
            u.add(&Entry::Note { title: "b".into(), text: "2".into() }, &mut r).unwrap(),
        )
    };
    let mut store = d.into_store();
    let ra = store.read(Slot::Entry(a)).unwrap().unwrap();
    store.write(Slot::Entry(b), &ra).unwrap();
    let mut d = Device::new(store);
    assert_eq!(d.unlock(PIN, &DS).unwrap().get(b), Err(Error::Corrupt));
}

#[test]
fn seed_round_trip_and_change_pin() {
    let mut d = setup(10);
    let mut r = rng(6);
    let seed = Entry::seed(SeedNetwork::Regtest, 0, &[0x42; 16], "TREZOR").unwrap();
    {
        let mut u = d.unlock(PIN, &DS).unwrap();
        u.set_seed(&seed, &mut r).unwrap();
        u.add(
            &Entry::BankAccount {
                name: "salary".into(),
                bank: "Bank".into(),
                number: "KZ00 0000 0000 0000 0000".into(),
                card: "4111 1111 1111 1234".into(),
                notes: "".into(),
            },
            &mut r,
        )
        .unwrap();
        u.change_pin(b"13579", &DS, &mut r).unwrap();
    }
    assert_eq!(d.unlock(PIN, &DS).err(), Some(Error::WrongPin { remaining: 9 }));
    let u = d.unlock(b"13579", &DS).unwrap();
    assert_eq!(u.seed().unwrap(), Some(seed));
    assert_eq!(u.list().unwrap()[0].kind, Kind::BankAccount);
}

#[test]
fn second_initialize_is_refused() {
    let mut d = setup(10);
    assert_eq!(d.initialize(PIN, &DS, &fast(10), &mut rng(7)).err(), Some(Error::AlreadyInitialized));
}

#[test]
fn store_failure_before_the_check_does_not_check_the_pin() {
    struct ReadOnly(MemStore);
    impl Store for ReadOnly {
        fn read(&self, slot: Slot) -> Result<Option<Vec<u8>>, StoreError> {
            self.0.read(slot)
        }
        fn write(&mut self, _: Slot, _: &[u8]) -> Result<(), StoreError> {
            Err(StoreError)
        }
        fn remove(&mut self, _: Slot) -> Result<(), StoreError> {
            Err(StoreError)
        }
        fn entry_ids(&self) -> Result<Vec<u32>, StoreError> {
            self.0.entry_ids()
        }
    }
    let mut d = Device::new(ReadOnly(setup(10).into_store()));
    // Even the right PIN is not accepted when the attempt cannot be counted.
    assert_eq!(d.unlock(PIN, &DS).err(), Some(Error::Store));
}

#[test]
fn debug_output_has_no_secrets() {
    let e = Entry::Password {
        title: "mail".into(),
        username: "me".into(),
        password: "hunter2".into(),
        url: "".into(),
        notes: "".into(),
    };
    let s = format!("{e:?} {:?}", Text::new("hunter2"));
    assert!(!s.contains("hunter2"), "{s}");
}
