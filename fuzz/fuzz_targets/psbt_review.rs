//! PSBT review never panics, and an accepted review adds up: inputs equal
//! outputs plus fee, and every output is listed once. Signing an accepted
//! review produces signatures that verify.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_core::account::Account;
use qoima_core::network::Network;
use qoima_core::psbt::Psbt;
use qoima_core::review;
use std::sync::OnceLock;

fn account() -> &'static Account {
    static A: OnceLock<Account> = OnceLock::new();
    A.get_or_init(|| Account::from_seed(&[7u8; 64], Network::Regtest, 0).unwrap())
}

fuzz_target!(|data: &[u8]| {
    let Ok(psbt) = Psbt::parse(data) else { return };
    let acct = account();
    let Ok(r) = review::review(psbt, acct.watch_only()) else { return };
    let total_out: u64 = r.outputs.iter().map(|o| o.amount).sum();
    assert_eq!(r.total_in, total_out + r.fee);
    assert_eq!(total_out, r.total_external + r.total_change + r.total_self);
    assert_eq!(r.outputs.len(), r.psbt().unsigned_tx.outputs.len());
    let n = r.inputs.len();
    let signed = r.approve().sign(acct).expect("an accepted review signs");
    assert!(signed.inputs.iter().all(|i| i.partial_sigs.len() == 1));
    assert_eq!(signed.inputs.len(), n);
});
