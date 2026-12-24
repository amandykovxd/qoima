# qoima

qoima (Kazakh *қойма*, "storehouse") is an air-gapped Bitcoin signer with an
encrypted vault for bank details, built for an RP2350 board. The device has no
network and no USB data link: unsigned transactions come in and signatures go
out as QR codes, and the vault (account numbers, cards, passwords, notes) is
unlocked with a PIN on the device. The cryptography is implemented here from
the specifications, with no runtime dependencies, and is tested against
established libraries.

Status: pre-release (0.x). An independent security audit is planned before 1.0.

The cryptography crate is done. The Bitcoin layer (BIP-39/32/84, descriptors,
PSBT review and signing), encrypted storage, the desktop simulator and the
firmware come next.

## How it is verified

- Official vectors: NIST CAVP for SHA-2 and HMAC_DRBG, RFC 4231, 7693, 8439
  and 9106, the XChaCha20 draft, RIPEMD-160 reference values and RFC 6979
  signatures.
- Wycheproof: every case of the ECDSA, ECDH, ChaCha20-Poly1305,
  XChaCha20-Poly1305, HMAC and PBKDF2 suites (3,280 cases).
- Differential property tests against libsecp256k1 and RustCrypto on every CI
  run, and differential fuzzing (cargo-fuzz) against the same libraries.
- Timing checks with dudect for scalar multiplication, signing, tag comparison
  and AEAD opening.
- CI fails if `qoima-crypto` gains a runtime dependency.
- With the Bitcoin layer: BIP vectors, differential tests against rust-bitcoin,
  and end-to-end signing against Bitcoin Core on regtest.

The numbers are in the
[cryptography verification report](docs/reports/qoima-crypto-verification.pdf).

## Layout

| Path | Contents |
| --- | --- |
| `crates/qoima-crypto` | SHA-256/512, RIPEMD-160, HMAC, PBKDF2, BLAKE2b, Argon2id, ChaCha20-Poly1305, XChaCha20-Poly1305, HMAC_DRBG, secp256k1 and ECDSA. `no_std`, no dependencies, `unsafe` only in zeroization. |
| `crates/qoima-crypto/tests/vectors` | Vendored test vectors, with sources and licences |
| `fuzz` | Differential fuzz targets |
| `tools/ct-check` | dudect timing checks (run by hand, not in CI) |
| `tools/report` | Scripts that produce the PDF reports from test output |

## Build and test

Rust 1.88 or newer.

```sh
cargo test                                    # unit, vector and differential tests
QOIMA_DIFF_SCALE=40 cargo test -p qoima-crypto --test differential
cargo build -p qoima-crypto --target thumbv8m.main-none-eabihf
cargo +nightly fuzz run diff_ecdsa            # needs cargo-fuzz
cargo run --release -p ct-check               # on a quiet machine
```

## Security

See [SECURITY.md](SECURITY.md) for reporting and known limits.

## License

MIT or Apache-2.0, at your option.
