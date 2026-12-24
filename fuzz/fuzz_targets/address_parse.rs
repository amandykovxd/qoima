//! Address parsing against rust-bitcoin on all four networks: the same
//! accept/reject decision and the same output script.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_core::address;
use qoima_core::network::Network;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let nets = [
        (Network::Bitcoin, bitcoin::Network::Bitcoin),
        (Network::Testnet, bitcoin::Network::Testnet),
        (Network::Signet, bitcoin::Network::Signet),
        (Network::Regtest, bitcoin::Network::Regtest),
    ];
    let parsed = s.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>().ok();
    for (ours_net, btc_net) in nets {
        let ours = address::to_script(s, ours_net).ok();
        let theirs =
            parsed.clone().and_then(|a| a.require_network(btc_net).ok()).map(|a| a.script_pubkey().into_bytes());
        assert_eq!(ours, theirs, "{s:?} on {ours_net}");
    }
});
