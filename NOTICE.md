# NOTICE

`pkcs8_spki` (`Blood-Libs/pkcs8-spki`) is an independent, clean-room pure Blood
implementation of RFC 5208 / RFC 5958 PKCS#8 (`PrivateKeyInfo`,
`OneAsymmetricKey` v2, `EncryptedPrivateKeyInfo`), RFC 5280 SPKI
(`AlgorithmIdentifier`, `SubjectPublicKeyInfo`), RFC 7468 PEM encapsulation,
and RFC 8018 PKCS#5 PBES2 password-based encryption (`PBKDF2-HMAC-SHA1/256/384/512`,
`scrypt`, `AES-128/192/256-CBC` with constant-time PKCS#7 unpadding).

## Upstream Reference & Specifications Studied

- **Project:** `RustCrypto/formats` (crate `pkcs8` `0.11.0`, re-exporting `spki 0.8`, `der 0.8`, and `pkcs5 0.8`)
  - **Repository:** <https://github.com/RustCrypto/formats> (`pkcs8/`)
  - **Crates.io `pkcs8 0.11.0` VCS SHA (`.cargo_vcs_info.json`):** `a582243775ec15a53ac1797b679e63344d0104d1` (`path_in_vcs: "pkcs8"`)
  - **Original Authors / Copyright:** RustCrypto Developers (Tony Arcieri and contributors)
  - **Original License:** Dual-licensed under Apache License, Version 2.0 or MIT (`Apache-2.0 OR MIT`)
- **Specifications:**
  - IETF RFC 5208: *Public-Key Cryptography Standards (PKCS) #8: Private-Key Information Syntax Specification Version 1.2*
  - IETF RFC 5958: *Asymmetric Key Packages* (`OneAsymmetricKey` v2)
  - IETF RFC 5280: *Internet X.509 Public Key Infrastructure Certificate and CRL Profile* (`AlgorithmIdentifier`, `SubjectPublicKeyInfo`)
  - IETF RFC 7093: *Additional Methods for Generating Key Identifiers Values* (`SubjectPublicKeyInfo::fingerprint_bytes`)
  - IETF RFC 7468: *Textual Encodings of PKIX, PKCS, and CMS Structures* (PEM)
  - IETF RFC 7469: *Public Key Pinning Extension for HTTP* (SPKI SHA-256 pin)
  - IETF RFC 7914: *The scrypt Password-Based Key Derivation Function*
  - IETF RFC 8018: *PKCS #5: Password-Based Cryptography Specification Version 2.1* (PBES2, PBKDF2)
  - IETF RFC 8410: *Algorithm Identifiers for Ed25519, Ed448, X25519, and X448 for Use in the Internet X.509 Public Key Infrastructure*
  - ITU-T X.690: *ASN.1 Distinguished Encoding Rules (DER)*
  - NIST FIPS 197: *Advanced Encryption Standard (AES)*

## Semantics Implemented

- **DER & OID Core (`der.blood`, `oids.blood`):** strict canonical X.690 TLV
  decoding/encoding (definite minimal lengths, minimal two's-complement
  integers, strict `BIT STRING` zero trailing pad bits, 64-byte stack
  `ObjectIdentifier`), plus canonical OID constants for RSA, ECDSA, Ed25519,
  Ed448, X25519, X448, DSA, P-256, P-384, P-521, secp256k1, PBES2, PBKDF2,
  scrypt, HMAC-SHA-1/224/256/384/512, and AES-128/192/256-CBC.
- **RFC 7468 PEM (`pem.blood`):** strict zero-allocation `decode_pem_into`,
  `encode_pem_into`, `decode_pem_label`, and `LineEnding` (`LF`, `CRLF`, `CR`)
  using `std.enc` SIMD Base64 fast paths.
- **SPKI & Documents (`spki.blood`):** `AlgorithmIdentifierRef`/`AlgorithmIdentifier`,
  `SubjectPublicKeyInfoRef`/`SubjectPublicKeyInfo` with RFC 7093
  `fingerprint_bytes` and RFC 7469 `spki_pin_sha256`, `Document`, and
  `SecretDocument` with DSE-proof volatile zeroization
  (`std.mem.volatile_zero_slice`) and redacted `std.Show`.
- **PKCS#8 & PBES2 (`pkcs8.blood`, `aes_cbc.blood`):** `Version` (`V1`/`V2`),
  `PrivateKeyInfoRef`/`PrivateKeyInfo` (`OneAsymmetricKey` v2 with optional
  `[0]` IMPLICIT `attributes` and `[1]` IMPLICIT `public_key`),
  `EncryptedPrivateKeyInfoRef`/`EncryptedPrivateKeyInfo`, full PBES2 DER codec,
  pure Blood FIPS 197 AES-128/192/256-CBC with constant-time PKCS#7 unpadding,
  PBKDF2-HMAC-SHA-1/256/384/512, and scrypt encryption/decryption.

This repository contains no code copied verbatim from any upstream Rust crate;
all Blood source files are original implementations written in Blood `v0.0.26`
and licensed under the Apache License, Version 2.0 (see `LICENSE`).
