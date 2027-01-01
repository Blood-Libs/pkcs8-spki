# `pkcs8_spki` — Pure Blood PKCS#8, SPKI, PEM & PBES2 Codec

<!-- blood-libs:header:start -->
<p align="left"><a href="https://github.com/Blood-Libs/pkcs8-spki/actions/workflows/ci.yml"><img src="https://github.com/Blood-Libs/pkcs8-spki/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/blood-v0026.svg" alt="Blood v0.0.26"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/caps-empty.svg" alt="caps: []"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/unsafe-zero.svg" alt="0 unsafe"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/wasm-freestanding.svg" alt="wasm32 0 imports"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/license-apache2.svg" alt="Apache-2.0"> <a href="https://nerdofertas.com/"><img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/sponsor-nerd-ofertas.svg" alt="sponsor: Nerd Ofertas"></a></p>

> **Install (`Blood v0.0.26`):** `blood pkg add github:Blood-Libs/pkcs8-spki@v0.1.0 --name pkcs8_spki`
> **Docs & Benchmarks:** [blood-libs.github.io/pkcs8-spki/](https://blood-libs.github.io/pkcs8-spki/) · **Catalog:** [Blood-Libs Catalog](https://github.com/Blood-Libs/.github/blob/main/CATALOG.md) · **All 340 benchmarks:** [Blood-Libs/benchmarks](https://github.com/Blood-Libs/benchmarks) · **Category:** Security & Crypto

| Target | Blood `v0.0.26` | Rust `1.101` | Delta |
|---|---:|---:|---|
| Native x86_64 | 0.270 ms | 0.579 ms | **Blood 2.15× faster** |
| WASM32 `Oz` gz | 15.7 KiB | 45.7 KiB | -66% |
| Native ELF / RSS | 187.9 KiB / 1928 KiB | 393.0 KiB / 2404 KiB | -52% ELF |
| LLVM Tests | 20/20 passed (0.90s) | N/A | `0 failed` |
<!-- blood-libs:header:end -->

Clean-room pure **Blood `v0.0.26`** implementation of **RFC 5208 / RFC 5958 PKCS#8**
(`PrivateKeyInfo`, `OneAsymmetricKey` v2 with optional `[0]` `attributes` and `[1]`
`publicKey`, and `EncryptedPrivateKeyInfo`), **RFC 5280 SPKI** (`AlgorithmIdentifier`,
`SubjectPublicKeyInfo` with RFC 7093 fingerprints and RFC 7469 pins), **RFC 7468 PEM**,
and **RFC 8018 PKCS#5 PBES2** (`PBKDF2-HMAC-SHA1/256/384/512`, `scrypt`, and
`AES-128/192/256-CBC` with constant-time PKCS#7 unpadding), engineered for semantic
parity with [`RustCrypto/formats`](https://github.com/RustCrypto/formats)
(`pkcs8 0.11.0`, `Apache-2.0 OR MIT`).

> **Security notice:** Like Blood's pre-alpha `std.crypto`, the PBES2 symmetric
> encryption and key derivation implementation in this package has not undergone
> an independent cryptographic audit.

## Capabilities & Scope

- **Self-Contained Zero-Alloc ASN.1 DER & OID Core (`der.blood`, `oids.blood`):**
  - Strictly canonical ITU-T X.690 DER TLV codec enforcing minimal definite
    lengths, minimal two's-complement integers, strict `BIT STRING` zero
    trailing pad bits, and no trailing garbage.
  - 64-byte stack-allocated `ObjectIdentifier` with zero-allocation dotted-decimal
    parse/format and built-in canonical OID constants (`OID_RSA_ENCRYPTION`,
    `OID_EC_PUBLIC_KEY`, `OID_ED25519`, `OID_ED448`, `OID_X25519`, `OID_X448`,
    `OID_DSA`, `OID_P256`/`OID_SECP256R1`, `OID_P384`, `OID_P521`, `OID_SECP256K1`,
    `OID_PBES2`, `OID_PBKDF2`, `OID_SCRYPT`, `OID_HMAC_WITH_SHA1/224/256/384/512`,
    `OID_AES128_CBC`, `OID_AES192_CBC`, `OID_AES256_CBC`).
- **RFC 5280 `AlgorithmIdentifier` & `SubjectPublicKeyInfo` (`spki.blood`):**
  - Zero-alloc `parse_spki_ref`, `SubjectPublicKeyInfoRef.encode_into`,
    `encode_spki_into`, and owned `SubjectPublicKeyInfo` (`from_der`, `from_pem`
    validating `"PUBLIC KEY"`, `to_der`, `to_pem`).
  - `fingerprint_bytes` / `fingerprint_bytes_into` (RFC 7093 §2 / `spki 0.8`:
    SHA-256 of `subjectPublicKey` BIT STRING raw bytes) and `spki_pin_sha256` /
    `spki_pin_sha256_into` (RFC 7469 HPKP: SHA-256 of full canonical SPKI DER).
  - `Document` and `SecretDocument` with DSE-proof volatile zeroization
    (`std.mem.volatile_zero_slice`), constant-time equality (`ct_eq`), and
    redacted `std.Show` (`"<REDACTED>"`).
- **RFC 5208 / RFC 5958 PKCS#8 `PrivateKeyInfo` (`pkcs8.blood`):**
  - `Version` (`V1 = 0`, `V2 = 1`) enforcing `pkcs8 0.11.0` consistency
    (`V1` forbids `[1]` `publicKey`; `V2` requires `[1]` `publicKey`).
  - Preserves optional `[0]` IMPLICIT `attributes` (`0xA0`) with both full
    round-trip encoding (`encode_into`) and attribute-stripped minimal encoding
    (`encode_minimal_into`, matching `pkcs8 0.11.0`'s `Encode`).
  - Owned `PrivateKeyInfo` with `from_der`, `from_pem` (`"PRIVATE KEY"`),
    `from_encrypted_der`, `from_encrypted_pem` (`"ENCRYPTED PRIVATE KEY"`),
    `to_der`, `to_pem`, `encrypt_with_params`, `to_encrypted_pem`, `ct_eq`, and
    `zeroize`.
- **RFC 8018 PKCS#5 PBES2 & `EncryptedPrivateKeyInfo` (`pkcs8.blood`, `aes_cbc.blood`):**
  - Full DER & PEM decode/encode of `EncryptedPrivateKeyInfoRef` /
    `EncryptedPrivateKeyInfo` and `Pbes2Params` (`PBKDF2` + `scrypt` KDFs,
    `AES-128/192/256-CBC` ciphers, omitting default `id-hmacWithSHA1` PRF per
    RFC 8018 §A.2).
  - Pure Blood FIPS 197 AES-128/192/256-CBC with branchless constant-time PKCS#7
    unpadding and volatile wiping of round keys and intermediate blocks.
  - Zero-allocation `encrypt_private_key_der_with_params_into` and
    `EncryptedPrivateKeyInfoRef.decrypt_into` for all PBKDF2 PRFs.
- **Strict RFC 7468 PEM (`pem.blood`):**
  - Zero-allocation `decode_pem_into`, `encode_pem_into`, and `decode_pem_label`
    with SIMD-accelerated 64-character line Base64 fast paths and `LF`/`CRLF`/`CR`
    support.

## Design Highlights

- **Pure & freestanding:** `caps: []`, `0 unsafe`, `0 extern service`, **0 external
  dependencies** (`std` only) — compiles identically on native LLVM, BIR VM, and
  freestanding `wasm32-unknown-unknown` (`0` host imports).
- **Proven zero-allocation hot paths (`@budget(max_heap_allocs: 0)`):** full
  PKCS#8 v1/v2 DER+PEM round-trips, SPKI + SHA-256 fingerprint + PEM round-trips,
  and full PBES2 (`PBKDF2-HMAC-SHA256` + `AES-256-CBC`) encryption and decryption
  all pass `@budget(max_heap_allocs: 0)`.
- **Verified & fuzz-hardened:** 20 BIR VM tests (`0 failed`, `0 skipped`,
  `0 refused`, `0 lint findings`) covering every OpenSSL/RFC 8410 DER & PEM test
  vector from `pkcs8 0.11.0`, FIPS 197 AES vectors, non-canonical DER / malformed
  PEM rejections, `@budget(max_heap_allocs: 0)` proofs, and `std.Tape` property
  and zero-trap fuzz suites.

## Installation

Add `pkcs8_spki` to your `package.blood`:

```blood
Package {
    name: "my_app"
    src: "."
    deps: [
        Dep { name: "pkcs8_spki", git: "https://github.com/Blood-Libs/pkcs8-spki", tag: "v0.1.0", caps: [] }
    ]
    caps: []
}
```

## Quick Start

### Zero-Alloc PKCS#8 + SPKI + PEM Parse & Fingerprint

```blood
let der_buf: [u8; 512] = [0u8; 512]
let (label_span, der_len): (pkcs8_spki.Span, u64) =
    pkcs8_spki.decode_pem_into(pem_bytes, mut der_buf)?
assert std.bytes.eq(label_span.slice(pem_bytes), pkcs8_spki.PEM_LABEL_PUBLIC_KEY)

let spki: pkcs8_spki.SubjectPublicKeyInfoRef =
    pkcs8_spki.parse_spki_ref(der_buf[0u64..der_len])?
assert spki.algorithm.oid == pkcs8_spki.OID_ED25519

let fp: [u8; 32] = spki.fingerprint_bytes(der_buf[0u64..der_len])
let pin: [u8; 32] = spki.spki_pin_sha256(der_buf[0u64..der_len])
```

### PBES2 Encrypt & Decrypt (`PBKDF2-HMAC-SHA256` + `AES-256-CBC`)

```blood
let params: pkcs8_spki.Pbes2Params =
    pkcs8_spki.Pbes2Params.pbkdf2_sha256_aes256_cbc(2048u32, salt, iv)?
let pk: pkcs8_spki.PrivateKeyInfo = pkcs8_spki.PrivateKeyInfo.from_pem(priv_pem)?
let enc_pem: str = pk.to_encrypted_pem(params, b"passphrase", .LF)?

let restored: pkcs8_spki.PrivateKeyInfo =
    pkcs8_spki.PrivateKeyInfo.from_encrypted_pem(enc_pem, b"passphrase")?
assert pkcs8_spki.PrivateKeyInfo.ct_eq(pk, restored)
pk.zeroize()
restored.zeroize()
```

## Parity & Coverage vs Upstream `pkcs8 0.11.0`

| Capability | Upstream `pkcs8 0.11.0` | `pkcs8_spki` `v0.1.0` |
|---|---|---|
| `Version` (`V1 = 0`, `V2 = 1`) | Yes | Yes (exact parity) |
| `AlgorithmIdentifierRef` / `AlgorithmIdentifier` (`spki`) | Yes | Yes (OID + optional `AnyRef`/`Any` params) |
| `SubjectPublicKeyInfoRef` / `SubjectPublicKeyInfo` (`spki`) | Yes | Yes + RFC 7093 `fingerprint_bytes` + RFC 7469 `spki_pin_sha256` |
| `PrivateKeyInfoRef` / `PrivateKeyInfo` (v1 & v2 `OneAsymmetricKey`) | Yes (`[0]` attributes ignored on encode) | Yes (`[0]` attributes preserved + `encode_minimal_into` parity) |
| `EncryptedPrivateKeyInfoRef` / `EncryptedPrivateKeyInfo` | `pkcs5` feature | Always built-in (DER & PEM) |
| PBES2 KDFs: `PBKDF2-HMAC-SHA1/256/384/512` & `scrypt` | `encryption` + `sha1-insecure` | Always built-in (`0` external deps) |
| PBES2 Ciphers: `AES-128/192/256-CBC` (PKCS#7) | `encryption` | Always built-in (constant-time PKCS#7 unpad) |
| RFC 7468 PEM (`PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, `PUBLIC KEY`) | `pem` feature (`pem-rfc7468`) | Always built-in (zero-alloc SIMD Base64) |
| `Document` & `SecretDocument` (volatile zeroing) | `alloc` (`zeroize`) | Always built-in (`std.mem.volatile_zero_slice` + `<REDACTED>`) |
| Legacy `DES-CBC` / `3DES-CBC`, PBES1, OS filesystem helpers, `getrandom` | Optional `des-insecure`/`3des`/`std`/`getrandom` | Out of scope in `v0.1.0` (pure `caps: []` core; caller supplies salt/IV) |

## Known Limitations

- Legacy insecure ciphers (`DES-CBC`, `3DES-CBC` / `des-ede3-cbc`) and PBES1
  (`pbeWithMD5AndDES-CBC` / `pbeWithSHA1AndDES-CBC`) are intentionally omitted
  in `v0.1.0`.
- `PBKDF2-HMAC-SHA224` is not implemented in `v0.1.0` (HMAC-SHA-1, SHA-256,
  SHA-384, SHA-512, and scrypt are supported).
- Because `pkcs8_spki` has `caps: []` (pure, freestanding `wasm32`), filesystem
  `read_*_file`/`write_*_file` and OS RNG salt/IV generation are left to the
  caller; pass caller-generated salt and IV bytes to `Pbes2Params`.
- Stack `ObjectIdentifier` holds up to `63` DER value bytes and stack KDF salt
  buffers hold up to `64` bytes.

<!-- blood-libs:benchmarks:start -->
## Benchmarks (Blood `v0.0.26` / pkg `v0.1.0` vs Rust `1.101`)

Measured on Linux x86_64 (AMD Ryzen 9 9950X3D, Ubuntu 24.04 Docker, Clang 18.1.3, LLD/`wasm-ld` 18.1.3, `rustc 1.101.0`, Node.js v22.24.0 V8, `wasm-opt` 108, `gzip -9 -n`) against `pkcs8` 0.11.0 using identical fixtures, identical FNV-1a 64-bit output checksums (`12097630319561975638`), ABBA interleaving, and `5×` liveness gates. Full harness and all 330 libraries: [`Blood-Libs/benchmarks`](https://github.com/Blood-Libs/benchmarks).

**Workload:** 319-pkcs8-spki Benchmark Workload (RFC 5958 PKCS#8, RFC 5280 SPKI & RFC 7468 PEM DER/PEM Codec)

| Metric | Blood `v0.0.26` (`0 unsafe`) | Rust `1.101` (`lto=fat`) | Comparison |
|---|---:|---:|---|
| **Native x86_64 speed** (median, 15 ABBA) | 0.270 ms/call | 0.579 ms/call | **Blood 2.15× faster** |
| **Native Peak RSS** (`/usr/bin/time -v`) | 1928 KiB | 2404 KiB | -20% |
| **Native ELF binary** (stripped release) | 187.9 KiB | 393.0 KiB | -52% |
| **Release build time** (cold) | 2.0s | 4.2s | 2.1× faster Blood build |
| **WASM32 speed** (Node V8, 0 host imports) | 0.388 ms/call | 1.071 ms/call | **Blood 2.76× faster** |
| **WASM32 `speed` size** (raw / `gzip -9 -n`) | 52.2 KiB / **17.5 KiB** | 124.9 KiB / 41.0 KiB | -57% gzip |
| **WASM32 `size + wasm-opt -Oz`** (raw / gz) | 36.2 KiB / **15.7 KiB** | 117.2 KiB / 45.7 KiB | -66% gzip |
| **Native LLVM test suite** (`--engine native`) | `ok listed=0 picked=20 executed=20 passed=20 failed=0 skipped=0 refused=0` (0.90s) | — | 0 failed, 0 refused |

> **Honest note:** **Blood is 2.15× faster natively** (`0.270 ms` vs `0.579 ms`) and **Blood is 2.76× faster in WASM32** (-66% `Oz` gz), with `0 unsafe`, `caps: []`, -52% native ELF, and -20% Peak RSS.
<!-- blood-libs:benchmarks:end -->

<!-- blood-libs:sponsor:start -->
## Sponsor

<p align="center">
  <a href="https://nerdofertas.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg">
      <img alt="Maintained and sponsored by Nerd Ofertas (nerdofertas.com)" src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg" width="100%">
    </picture>
  </a>
</p>

Maintained and sponsored by [Nerd Ofertas](https://nerdofertas.com/).
<!-- blood-libs:sponsor:end -->

## Credits & License

- Licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE)).
- Upstream attribution and IETF / ITU-T / NIST specification references are
  documented in [`NOTICE.md`](NOTICE.md).
