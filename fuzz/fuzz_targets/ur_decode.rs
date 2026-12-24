//! UR decoding never panics on untrusted text, and a single-part UR that
//! decodes encodes back to the same text (in lower case).
//!
//! The input is split into lines and fed to one decoder, as frames from
//! a camera would be; each line is also parsed on its own and passed to
//! the registry decoders. The `ur` crate (Blockchain Commons port) must
//! agree on which single-part URs are valid Bytewords.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_transport::registry::{self, Account, Output};
use qoima_transport::ur::{self, Parsed};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else { return };
    let mut dec = ur::Decoder::new();
    for line in text.lines().take(256) {
        let _ = dec.receive(line);
        if let Ok(Parsed::Single { ur_type, cbor }) = ur::parse(line) {
            assert_eq!(ur::encode(&ur_type, &cbor), line.trim().to_ascii_lowercase());
            let theirs = ::ur::decode(line.trim());
            assert!(matches!(theirs, Ok((::ur::ur::Kind::SinglePart, ref p)) if *p == cbor), "{line:?}");
            let _ = registry::psbt_from_ur(&ur_type, &cbor);
            if let Ok(a) = Account::from_cbor(&cbor) {
                assert_eq!(Account::from_cbor(&a.to_cbor()).unwrap(), a);
                for o in &a.outputs {
                    let _ = o.key.to_xpub();
                }
            }
            if let Ok(o) = Output::from_cbor(&cbor) {
                assert_eq!(Output::from_cbor(&o.to_cbor()).unwrap(), o);
                let _ = o.key.to_xpub();
            }
        }
    }
    let _ = dec.result();
    let _ = dec.progress();
});
