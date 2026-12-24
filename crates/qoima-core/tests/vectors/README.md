# Test vectors

| Path | Source | Licence |
|---|---|---|
| `english.txt` | `bip-0039/english.txt` from https://github.com/bitcoin/bips, unchanged | MIT (BIP-39) |
| `bip39_vectors.json` | `vectors.json` from https://github.com/trezor/python-mnemonic, English set only | MIT |
| `bip32_vectors.json` | BIP-32 test vectors 1-5, extracted from `bip-0032.mediawiki` into JSON | BSD-2-Clause |
| `bech32_vectors.json` | Test vectors of BIP-173 and BIP-350, extracted from the BIP text into JSON | BSD-2-Clause |
| `bip143_sighash.json` | The examples of BIP-143, extracted from `bip-0143.mediawiki` into JSON; `scriptCode` is stored without its length prefix | Public domain (BIP-143) |
| `bip174_vectors.json` | The valid and invalid PSBTs listed in BIP-174, extracted from `bip-0174.mediawiki` into JSON | BSD-2-Clause |

The BIP-84 test vectors (CC0-1.0) and the BIP-380 checksum examples (BSD-2-Clause) are short
and written directly in `tests/address_vectors.rs`.
