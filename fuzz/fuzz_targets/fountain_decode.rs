//! The fountain decoder gets parts directly, without the Bytewords CRC in
//! front of it, because a hostile host can always send frames with a valid
//! CRC. Genuine encoder parts are mixed with forged ones (any sequence
//! number, any data) that agree with the message header.
//!
//! The decoder must never panic. With genuine parts only, it must return
//! the original message if it finishes. With forged parts, whatever it
//! returns as a message must have the announced length and CRC-32.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_transport::crc32::crc32;
use qoima_transport::fountain::{Decoder, Encoder, Part};

fuzz_target!(|data: &[u8]| {
    let [a, b, rest @ ..] = data else { return };
    let message_len = 1 + (*a as usize) * 4;
    let max_fragment_len = 1 + *b as usize % 64;
    if rest.len() < message_len {
        return;
    }
    let (message, mut ops) = rest.split_at(message_len);
    let mut enc = Encoder::new(message, max_fragment_len, 1);
    let first = enc.next_part();
    let (seq_len, checksum, fragment_len) = (first.seq_len, first.checksum, first.data.len());

    let mut dec = Decoder::new();
    let mut forged = false;
    let mut next = Some(first);
    while let Some((&op, tail)) = ops.split_first() {
        ops = tail;
        let part = if op & 1 == 0 {
            next.take().unwrap_or_else(|| enc.next_part())
        } else {
            let Some((&lo, tail)) = ops.split_first() else { break };
            if tail.len() < fragment_len {
                break;
            }
            let (d, tail) = tail.split_at(fragment_len);
            ops = tail;
            forged = true;
            Part {
                seq_num: 1 + ((u32::from(op >> 1) << 8) | u32::from(lo)),
                seq_len,
                message_len: message_len as u32,
                checksum,
                data: d.to_vec(),
            }
        };
        dec.receive(&part).expect("every part agrees with the header");
        if dec.is_complete() {
            break;
        }
    }
    match dec.result() {
        Some(Ok(m)) => {
            assert_eq!(m.len(), message_len);
            assert_eq!(crc32(m), checksum);
            if !forged {
                assert_eq!(m, message);
            }
        }
        Some(Err(_)) => assert!(forged, "genuine parts gave an error"),
        None => {}
    }
});
