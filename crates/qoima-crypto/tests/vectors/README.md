# Test vectors

Files here are copied unchanged from their sources, except where noted.

| Path | Source | Licence |
|---|---|---|
| `wycheproof/*.json` | Project Wycheproof, https://github.com/C2SP/wycheproof, `testvectors_v1/` | Apache-2.0, see `wycheproof/LICENSE` |
| `nist/SHA*.rsp` | NIST CAVP, SHA Test Vectors for Hashing Byte-Oriented Messages (`shabytetestvectors.zip`) | US Government work, public domain |
| `nist/HMAC_DRBG_SHA256_*.rsp` | NIST CAVP, DRBG test vectors (`drbgtestvectors.zip`), `no_reseed` and `pr_false` sets; only the `[SHA-256]` sections are kept | US Government work, public domain |
| `rfc8439_appendix_a.json` | RFC 8439 Appendix A.1-A.5, extracted from the RFC text into JSON | IETF Trust, RFC code components under the Revised BSD licence |

Smaller vectors (FIPS 180-4 examples, RFC 4231, RFC 7693, RFC 9106, the RIPEMD-160 reference
values, the XChaCha draft) are written directly in the test files with a reference to their
section.
