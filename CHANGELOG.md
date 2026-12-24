# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0 any release may
change formats and APIs.

## [Unreleased]

## [0.1.0] - 2026-12-24

### Added

- `qoima-crypto`: SHA-256, SHA-512, RIPEMD-160, BLAKE2b, HMAC, PBKDF2,
  HMAC_DRBG, ChaCha20, Poly1305, XChaCha20-Poly1305, Argon2id and
  secp256k1 ECDSA, written from the specifications with no dependencies.
- `qoima-core`: BIP-39, BIP-32, BIP-84 accounts, addresses (BIP-173,
  BIP-350), output descriptors, PSBT version 0, the review model shown
  before signing, P2WPKH signing, screens as data and boot self-tests.
- `qoima-storage`: encrypted seed and vault (bank accounts, passwords,
  notes) with a PIN, a device secret and a failure counter that wipes the
  keys after 10 wrong PINs. Format in `docs/format.md`.
- `qoima-transport`: CBOR subset, Bytewords, multi-part UR with fountain
  codes, `crypto-psbt`, `crypto-account`, `crypto-output`, and a QR code
  encoder.
- `qoima-sim`: command-line simulator of the device.
- `qoima-firmware`: RP2350 skeleton that boots and runs the self-tests.
- Tests against official vectors, Wycheproof, differential tests against
  libsecp256k1, RustCrypto, rust-bitcoin, the `ur` crate, `qrcode` and
  `rqrr`, fuzz targets, timing checks, and an end-to-end test against
  Bitcoin Core on regtest. Reports in `docs/reports/`.

[Unreleased]: https://github.com/qoima-wallet/qoima/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/qoima-wallet/qoima/releases/tag/v0.1.0
