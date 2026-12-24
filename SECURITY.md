# Security policy

## Reporting a vulnerability

Report vulnerabilities through
[GitHub private vulnerability reporting](https://github.com/qoima-wallet/qoima/security/advisories/new).
Please do not open a public issue first. A useful report names the commit,
the affected file or function, and an input that shows the problem.

Fixes land on `main` and go into the next release. Before 1.0 only the latest
release is supported.

## Audit status

qoima has not been audited. An independent security audit is planned before
1.0. What has been verified so far, with numbers, is in
[docs/reports](docs/reports/).

## Known limits

- No secure element. On the planned RP2350 board, keys live in ordinary flash
  and RAM, so physical side-channel and fault-injection attacks are outside
  what the software alone can defend against.
- Constant-time behaviour has been checked statistically (dudect) on the
  development machine only. It still has to be measured on the RP2350.
- In that check, AEAD open with a forged tag crossed |t| = 5 in two
  3-minute sessions, while a control with identical inputs reached 4. After
  an optimization barrier went into the tag comparison, two 15-minute
  sessions (1.6 and 1.8 billion samples) stayed below 3.2, and the control
  below 2.4. Whether the barrier removed a real difference or the early
  readings were noise is not known; see the cryptography report.
- The signer handles single-key native SegWit (P2WPKH, BIP-84) inputs only.
  A PSBT with any other input is refused, not partly signed.
- BIP-39 passphrases are limited to printable ASCII, where Unicode
  normalization has no effect.
- Zeroization covers the buffers the code owns. Copies the compiler makes in
  registers or on the stack are not erased.
- The PIN failure counter lives in the same storage as the data. Someone who
  can rewrite that storage can put an old counter back and keep guessing,
  each guess still running Argon2id on the device. Secure boot and a counter
  in OTP are not done yet.
- The simulator keeps its device secret in a file next to the encrypted data,
  so a copy of that directory allows an offline PIN search slowed only by
  Argon2id. The simulator is for trying the flows, not for storing secrets.
