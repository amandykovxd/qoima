//! Public key parsing and serialisation against libsecp256k1.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_crypto::secp256k1 as ours;

fuzz_target!(|data: &[u8]| {
    // libsecp256k1 also accepts the hybrid 0x06/0x07 encoding; we reject it.
    if matches!(data.first(), Some(0x06 | 0x07)) {
        assert!(ours::PublicKey::from_slice(data).is_err());
        return;
    }
    let o = ours::PublicKey::from_slice(data);
    let t = secp256k1::PublicKey::from_slice(data);
    assert_eq!(o.is_ok(), t.is_ok());
    if let (Ok(o), Ok(t)) = (o, t) {
        assert_eq!(o.serialize(), t.serialize());
        assert_eq!(o.serialize_uncompressed(), t.serialize_uncompressed());
    }
});
