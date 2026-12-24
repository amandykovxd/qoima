//! CBOR decoding never panics, and what decodes encodes back to the same
//! bytes (the decoder accepts only the preferred encoding). The same
//! bytes go through the typed decoders built on it: fountain parts,
//! crypto-account and crypto-output.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_transport::cbor::Value;
use qoima_transport::fountain::Part;
use qoima_transport::registry::{Account, Output};

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = Value::decode(data) {
        assert_eq!(v.encode(), data);
    }
    if let Ok(p) = Part::from_cbor(data) {
        assert_eq!(p.to_cbor(), data);
    }
    if let Ok(a) = Account::from_cbor(data) {
        assert_eq!(Account::from_cbor(&a.to_cbor()).unwrap(), a);
    }
    if let Ok(o) = Output::from_cbor(data) {
        assert_eq!(Output::from_cbor(&o.to_cbor()).unwrap(), o);
    }
});
