# Changelog

All notable changes to `pkcs8_spki` (`Blood-Libs/pkcs8-spki`) are documented here.

## [0.1.0] - 2026-12-31

### Added
- **Unified Zero-Alloc Error Model (`error.blood`):** `Error` and `KeyError`
  covering strict ASN.1 DER, PKCS#8 v1/v2 version/field constraints, RFC 7468
  PEM validation, and PKCS#5 PBES2 encryption/decryption failures.
- **Self-Contained DER & OID Codec (`der.blood`, `oids.blood`):** strict
  ITU-T X.690 DER TLV codec rejecting indefinite lengths, non-minimal long
  lengths, non-minimal integers, non-zero `BIT STRING` trailing pad bits, and
  trailing bytes; 64-byte stack `ObjectIdentifier`; canonical OID constants for
  RSA, ECDSA, Ed25519, Ed448, X25519, X448, DSA, P-256, P-384, P-521,
  secp256k1, PBES2, PBKDF2, scrypt, HMAC-SHA-1/224/256/384/512, and
  AES-128/192/256-CBC.
- **Strict RFC 7468 PEM (`pem.blood`):** zero-allocation `decode_pem_into`,
  `encode_pem_into`, `decode_pem_label`, and `LineEnding` (`LF`, `CRLF`, `CR`)
  accelerated by `std.enc` SIMD Base64 for canonical 64-character PEM lines.
- **SPKI & Secret Documents (`spki.blood`):** `AlgorithmIdentifierRef` /
  `AlgorithmIdentifier`, `SubjectPublicKeyInfoRef` / `SubjectPublicKeyInfo`
  with RFC 7093 `fingerprint_bytes` and RFC 7469 `spki_pin_sha256`, `Document`,
  and `SecretDocument` with volatile zeroization (`std.mem.volatile_zero_slice`)
  and redacted `std.Show` (`"<REDACTED>"`).
- **PKCS#8 v1/v2 & PKCS#5 PBES2 (`pkcs8.blood`, `aes_cbc.blood`):**
  `Version` (`V1`/`V2`), `PrivateKeyInfoRef` / `PrivateKeyInfo` supporting
  optional `[0]` IMPLICIT `attributes` and `[1]` IMPLICIT `public_key`
  (`OneAsymmetricKey` v2), `EncryptedPrivateKeyInfoRef` /
  `EncryptedPrivateKeyInfo`, pure Blood FIPS 197 AES-128/192/256-CBC with
  constant-time PKCS#7 padding check, PBKDF2-HMAC-SHA-1/256/384/512, and scrypt
  encryption and decryption.
- **Verification Suite:** 20 BIR VM tests (`0 failed`, `0 skipped`, `0 refused`,
  `0 lint findings`) porting all upstream `pkcs8 0.11.0` OpenSSL/RFC 8410 DER
  and PEM vectors, FIPS 197 AES vectors, `@budget(max_heap_allocs: 0)` proofs
  for DER/PEM/SPKI/PBES2 hot paths, and `std.Tape` property & zero-trap fuzz
  suites.
