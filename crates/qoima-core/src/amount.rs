//! Amounts in satoshi and their display in BTC.

use alloc::format;
use alloc::string::String;

/// Satoshi per bitcoin.
pub const COIN: u64 = 100_000_000;

/// The consensus limit on any amount (`MAX_MONEY` in Bitcoin Core
/// `src/consensus/amount.h`).
pub const MAX_MONEY: u64 = 21_000_000 * COIN;

/// Formats satoshi as BTC with all eight decimals, e.g. `0.00012345`.
pub fn format_btc(sats: u64) -> String {
    format!("{}.{:08}", sats / COIN, sats % COIN)
}

/// Formats a fee rate given in satoshi per 1000 virtual bytes as
/// sat/vB with one decimal, rounded down.
pub fn format_fee_rate(sat_per_kvb: u64) -> String {
    format!("{}.{}", sat_per_kvb / 1000, (sat_per_kvb % 1000) / 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn btc() {
        assert_eq!(format_btc(0), "0.00000000");
        assert_eq!(format_btc(12345), "0.00012345");
        assert_eq!(format_btc(MAX_MONEY), "21000000.00000000");
        assert_eq!(format_fee_rate(5_250), "5.2");
        assert_eq!(format_fee_rate(999), "0.9");
    }
}
