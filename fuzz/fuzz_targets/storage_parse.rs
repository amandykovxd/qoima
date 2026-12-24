//! The storage parsers never panic, and whatever they accept encodes back
//! to the same bytes. Opening a record with a fixed key must not panic
//! either.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_storage::device::open_entry;
use qoima_storage::entry::{Entry, Kind};
use qoima_storage::format::{self, KeyBlob, Record};

fuzz_target!(|data: &[u8]| {
    if let Ok(k) = KeyBlob::parse(data) {
        assert_eq!(k.encode(), data);
    }
    if let Ok(c) = format::parse_counter(data) {
        assert_eq!(&format::encode_counter(c)[..], data);
    }
    if let Ok(r) = Record::parse(data) {
        assert_eq!(r.encode(), data);
    }
    if let Some((&k, rest)) = data.split_first() {
        let kind = [Kind::Seed, Kind::BankAccount, Kind::Password, Kind::Note][k as usize % 4];
        if let Ok(e) = Entry::decode(kind, rest) {
            assert_eq!(e.encode().unwrap(), rest);
        }
    }
    let _ = open_entry(&[7u8; 32], 1, data);
});
