# Dependency ledger

Every package in `Cargo.lock`, why it is there, and what is publicly known
against it. `tests/dependency_ledger.rs` fails when the table and
`Cargo.lock` differ in a name or a version, so no dependency is added,
removed or moved without this file being edited, and reviewed, in the same
change.

## Rules

1. **No classical public-key cryptography**, through any feature or
   target: no elliptic curves, RSA, DSA or finite-field Diffie-Hellman, and
   no hybrid of a classical and a post-quantum algorithm. `deny.toml` bans
   the known crates by name and, since 0.7.1, allows only the crate names
   listed here.
2. **No locked version with an open advisory or a disclosed weakness.**
   That means: no RustSec advisory that applies to the locked version, no
   yanked version, and no security fix in a later release that the locked
   version lacks, unless the "Held versions" section says why it does not
   reach ZID. A green `cargo audit` is not enough: RustCrypto often ships
   side-channel fixes without an advisory, so the changelog of every
   cryptographic crate is read before its version moves.
3. **A crate with a past advisory may stay only if** the locked version is
   past the fix and the "History" column names the advisory. Whether to
   keep such a crate at all is decided here, crate by crate, not by
   default.
4. **Before changing a version**: read the changelog between the two
   versions, run the published vectors (`cargo test --lib
   standard_vectors`) and the known answers before and after, then update
   the row.

History was checked against the RustSec advisory database on 2026-12-09
(1,629 advisories) and against the changelogs of the published packages.
"None" in the History column means: no RustSec advisory has ever been
filed against the crate, and no security fix is known in any release.

## Roles

| Role | Meaning |
| --- | --- |
| `shipped` | Compiled into every build of ZID. |
| `shipped (serde)` | Compiled only with the `serde` feature (on by default). |
| `shipped (target)` | Compiled only on some targets, named in the row. |
| `build` | Runs at compile time (a procedural macro or a build script); not linked into ZID. |
| `tests` | Reached only through `[dev-dependencies]`; never part of a build of ZID as a dependency. |
| `lock-only` | Named by an optional dependency that ZID does not enable. Never downloaded for a build, never compiled. |

## Packages

<!-- ledger:begin -->
| Crate | Version | Role | Pulled in by | What it is | History |
| --- | --- | --- | --- | --- | --- |
| `aead` | 0.6.1 | shipped | aes-gcm | RustCrypto AEAD traits | None |
| `aes` | 0.9.1 | shipped | aes-gcm | AES block cipher: AES-NI or ARMv8 instructions when the CPU has them, constant-time bitsliced software otherwise | None. 0.9.2 to 0.9.4 change performance and backends only |
| `aes-gcm` | 0.11.1 | shipped | zid | AES-256-GCM, the AEAD of the HPKE suite | RUSTSEC-2023-0096 (`decrypt_in_place_detached` left plaintext in the buffer on a tag mismatch), fixed in 0.10.3; locked version is past it: it checks the tag before it decrypts and clears the buffer on failure |
| `autocfg` | 1.5.0 | build | num-traits | Build script helper: probes compiler features | None |
| `base64ct` | 1.8.3 | lock-only | spki | Constant-time Base64 | None |
| `bitflags` | 2.11.0 | shipped | zid, proptest | `MachineKeyCapabilities` flag type | None |
| `block-buffer` | 0.12.1 | shipped | digest, cipher | Block buffering for hashes; `zeroize` feature on | None filed. 0.12.1 fixed an exception-safety bug; locked version has the fix |
| `cfg-if` | 1.0.4 | shipped | getrandom, keccak, sha2 | `cfg` selection macro | None |
| `cipher` | 0.5.2 | shipped | aes, aes-gcm, ctr | RustCrypto block and stream cipher traits | None |
| `cmov` | 0.5.4 | shipped | ctutils | Constant-time conditional moves | RUSTSEC-2026-0003 (non-constant-time code generation on ARM32), fixed in 0.4.4; locked version is past it |
| `const-oid` | 0.10.3 | shipped | digest | Object identifier constants (compiled through ml-dsa's `digest/oid`; ZID uses no OID) | None |
| `cpubits` | 0.1.1 | shipped | aes, polyval | Compile-time word-size selection | None |
| `cpufeatures` | 0.3.1 | shipped | aes, keccak, polyval, sha2 | Run-time CPU feature detection | None |
| `crypto-common` | 0.2.2 | shipped | aead, cipher, digest, kem, ml-dsa, universal-hash | RustCrypto common traits (keys, output sizes) | None |
| `ctr` | 0.10.1 | shipped | aes-gcm | CTR mode for AES-GCM | None |
| `ctutils` | 0.4.8 | shipped | ml-dsa, module-lattice, aes-gcm, digest, hybrid-array, universal-hash | Constant-time comparison and selection | RUSTSEC-2026-0385 (non-constant-time masks and `u128` comparisons), fixed in 0.4.4; 0.4.7 and 0.4.8 hardened Thumb-1 and RISC-V 32; locked version has all three. 0.4.9 fixes an index overflow in `CtLookup`, which no crate in this tree calls |
| `der` | 0.8.3 | lock-only | pkcs8, spki | ASN.1 DER | None |
| `digest` | 0.11.3 | shipped | hmac, sha2, sha3, shake, signature | RustCrypto hash traits; `zeroize` feature on through sha2 | None |
| `getrandom` | 0.3.4 | tests | rand_core 0.9; floor in zid's dev-dependencies | OS randomness for proptest's runner | None |
| `getrandom` | 0.4.3 | shipped | zid | OS randomness: root key, hedged signing, encapsulation, Shamir coefficients | None |
| `ghash` | 0.6.0 | shipped | aes-gcm | GHASH for AES-GCM | None |
| `hkdf` | 0.13.0 | shipped | zid | HKDF (RFC 5869): key derivation (SHA-512) and the HPKE key schedule (SHA-384) | None |
| `hmac` | 0.13.0 | shipped | hkdf | HMAC (RFC 2104) | None |
| `hybrid-array` | 0.4.15 | shipped | block-buffer, crypto-common, inout, ml-dsa, ml-kem, module-lattice | Fixed-size arrays with type-level lengths | None |
| `inout` | 0.2.6 | shipped | aead, cipher | In-place buffer types | None |
| `keccak` | 0.2.2 | shipped | sha3, shake | Keccak-f permutation | RUSTSEC-2026-0012 (unsound opt-in ARMv8 assembly backend), fixed in 0.1.6; locked version is past it |
| `kem` | 0.3.0 | shipped | ml-kem | RustCrypto KEM traits | None |
| `libc` | 0.2.182 | shipped (target) | getrandom, cpufeatures | System call bindings, on Unix-like targets | None |
| `ml-dsa` | 0.1.2 | shipped | zid | ML-DSA-87 (FIPS 204) signatures. Pre-1.0 and not independently audited: an accepted, stated risk (finding H3 of the review record) | RUSTSEC-2025-0144 (timing side channel in decomposition), fixed in 0.1.0-rc.3; 0.1.2 "Fixed constant time issues" (RustCrypto/signatures#1386), no advisory; locked version has both |
| `ml-kem` | 0.3.7 | shipped | zid | ML-KEM-1024 (FIPS 203) key encapsulation. Pre-1.0 and not independently audited: same accepted risk | No advisory. Security fixes without one: 0.3.3 (secret-dependent table lookups in sampling), 0.3.4 (reduction, equality, zeroization), 0.3.5 (multiplication timing on Arm Cortex-M3), 0.3.7 (multiplication timing on RV32I); locked version has all of them |
| `module-lattice` | 0.2.6 | shipped | ml-dsa, ml-kem | Lattice arithmetic shared by ML-DSA and ML-KEM | No advisory. 0.2.4 hardened reduction, 0.2.6 fixed multiplication timing on RV32I; locked version has both |
| `num-traits` | 0.2.19 | shipped | module-lattice, zid (floor only), proptest | Numeric traits | None |
| `pkcs8` | 0.11.0 | lock-only | ml-dsa, ml-kem | PKCS#8 key encoding; the `pkcs8` features of ml-dsa and ml-kem are off | None |
| `polyval` | 0.7.3 | shipped | ghash | POLYVAL universal hash under GHASH | None |
| `ppv-lite86` | 0.2.21 | tests | rand_chacha | SIMD helper for ChaCha | None |
| `proc-macro2` | 1.0.106 | build | zeroize_derive, thiserror-impl, serde_derive, syn, quote, zerocopy-derive | Procedural macro support | None |
| `proptest` | 1.11.0 | tests | zid | Property tests | None |
| `quote` | 1.0.44 | build | zeroize_derive, thiserror-impl, serde_derive, syn, zerocopy-derive | Procedural macro support | None |
| `r-efi` | 5.3.0 | tests | getrandom 0.3 | UEFI bindings, on UEFI targets only | None |
| `r-efi` | 6.0.0 | shipped (target) | getrandom 0.4 | UEFI bindings, on UEFI targets only | None |
| `rand` | 0.9.5 | tests | proptest, zid (floor only) | Random number generators for proptest; ZID's own code does not use it | RUSTSEC-2026-0097 (unsound with a custom logger and `rand::rng()`), fixed in 0.9.3; locked version is past it |
| `rand_chacha` | 0.9.0 | tests | proptest, rand | ChaCha generator for proptest | None |
| `rand_core` | 0.9.5 | tests | rand, rand_chacha, rand_xorshift | RNG traits, proptest's generation | RUSTSEC-2019-0035 and RUSTSEC-2021-0023 concern 0.3 to 0.6.1; locked version is past them |
| `rand_core` | 0.10.1 | shipped | getrandom, crypto-common, kem, ml-kem, signature | RNG traits that ml-dsa and ml-kem take; ZID passes the OS generator | As the row above |
| `rand_xorshift` | 0.4.0 | tests | proptest | Generator for proptest | None |
| `regex-syntax` | 0.8.12 | tests | proptest | String strategies in proptest | None |
| `serde` | 1.0.228 | shipped (serde) | zid, serde_bytes, serde_test | Serialization of public keys, signatures, certificates and identifiers | None filed. 1.0.172 to 1.0.183 shipped a precompiled `serde_derive` binary; the floor in `Cargo.toml` is past them |
| `serde_bytes` | 0.11.19 | shipped (serde) | zid | Byte-string serialization | None |
| `serde_core` | 1.0.228 | shipped (serde) | serde, serde_bytes | serde's traits | None |
| `serde_derive` | 1.0.228 | build | serde | `Serialize` and `Deserialize` derive macros (with the `serde` feature) | As `serde` |
| `serde_test` | 1.0.177 | tests | zid | serde round-trip assertions | None |
| `sha2` | 0.11.3 | shipped | zid | SHA-512 (HKDF, share checksum) and SHA-384 (fingerprints, HPKE); `zeroize` feature on | RUSTSEC-2021-0100 (wrong results in the AVX2 backend of 0.9.7), fixed in 0.9.8. 0.11.1 fixed round-constant loading in the AArch64 backends (Stacked Borrows; no wrong output known). 0.11.2 was yanked; 0.11.3 fixes its big-endian AArch64 and 32-bit RISC-V backends. Locked version has all of these |
| `sha3` | 0.12.0 | shipped | ml-kem | SHA-3 and SHAKE inside ML-KEM. ZID's own code does not use it since 0.8.0, which removed the SHA3-256 version 2 fingerprints | None |
| `shake` | 0.1.0 | shipped | ml-dsa, ml-kem | SHAKE128 and SHAKE256 | None |
| `signature` | 3.0.0 | shipped | ml-dsa | RustCrypto signature traits | None |
| `spki` | 0.8.1 | lock-only | pkcs8 | X.509 SubjectPublicKeyInfo | None |
| `sponge-cursor` | 0.1.0 | shipped | sha3, shake | Sponge absorb and squeeze position | None |
| `subtle` | 2.6.1 | shipped | zid | Constant-time equality and selection in ZID's own code | None |
| `syn` | 2.0.117 | build | zeroize_derive, thiserror-impl, serde_derive, zerocopy-derive | Procedural macro support | None |
| `thiserror` | 2.0.18 | shipped | zid | `CryptoError` derive | None |
| `thiserror-impl` | 2.0.18 | build | thiserror | Procedural macro of thiserror | None |
| `typenum` | 1.20.1 | shipped | hybrid-array | Type-level integers | None |
| `unarray` | 0.1.4 | tests | proptest | Array helpers | None |
| `unicode-ident` | 1.0.24 | build | proc-macro2, syn | Procedural macro support | None |
| `universal-hash` | 0.6.1 | shipped | polyval | RustCrypto universal hash traits | None |
| `wasip2` | 1.0.4+wasi-0.2.12 | shipped (target) | getrandom | WASI preview 2 bindings, on `wasm32-wasip2` only | None |
| `wit-bindgen` | 0.57.1 | shipped (target) | wasip2 | WASI preview 2 bindings, on `wasm32-wasip2` only | None |
| `zerocopy` | 0.8.40 | tests | ppv-lite86 | Byte casts | RUSTSEC-2023-0074 (unsound `Ref` methods), fixed in 0.7.31; locked version is past it |
| `zerocopy-derive` | 0.8.40 | tests | zerocopy | Procedural macro of zerocopy | None |
| `zeroize` | 1.9.2 | shipped | zid and most RustCrypto crates above | Wiping secrets from memory | No advisory. 1.9.1 made `Zeroizing`'s `Debug` opaque (1.8 derived it and printed the secret inside) and fixed a read of uninitialized memory in code that 1.9.0 had added; locked version has both. 1.9 protects a wipe of a slice with an empty `asm!` block that may read the memory, where `asm!` is stable, and with volatile writes elsewhere; the source was read before the move and `tests/share_allocations.rs` checks the result |
| `zeroize_derive` | 1.5.0 | build | zeroize | `Zeroize` and `ZeroizeOnDrop` derive macros | RUSTSEC-2021-0115 (`#[zeroize(drop)]` did nothing for enums), fixed in 1.1.1; locked version is past it |
<!-- ledger:end -->

`zid` itself is the one package of `Cargo.lock` not listed.

## Held versions

Versions that are not the newest, and why. Rule 2 applies to each.

A new release is taken at once when it carries a fix that reaches ZID.
Otherwise it waits until it is at least 14 days old and its source diff
has been read: a release that fixes nothing for ZID can only add risk,
and a compromised upload is most likely to be found in its first days.
`ml-kem` 0.3.7 (one day old, timing fixes) and `sha2` 0.11.3 (nine days
old, AArch64 fixes) were taken under the first sentence.

| Crate | Locked | Newest | Why held | Does a missing fix reach ZID? |
| --- | --- | --- | --- | --- |
| `aes` | 0.9.1 | 0.9.4 | 0.9.3 and later need Rust 1.89. 0.9.2 builds on 1.88 but moves and rewrites every backend (about 10,000 changed lines), and has not been read | No: performance and backend selection only |
| `proptest` | 1.11.0 | 1.12.0 | Tests only; not read | No |
| `rand` | 0.9.5 | 0.10.4 | proptest 1.11 uses 0.9; tests only | No: 0.9.5 is past RUSTSEC-2026-0097 |
| `ctutils` | 0.4.8 | 0.4.9 | Published 2026-12-06. Diff read on 2026-12-09: a new `CtIndex` trait bounds the index type of `CtLookup` and stops its counter from overflowing; nothing else changes. Waiting out the 14 days | No: the fix is in `CtLookup`, which nothing here calls |
| `getrandom` | 0.4.3 | 0.4.4 | Published 2026-12-07. Diff read on 2026-12-09: the Linux backend is unchanged; macOS moves from `getentropy` to `CCRandomGenerateBytes`; `r-efi` goes to 7 (UEFI only); new targets. Waiting out the 14 days | No: the fixes are for ESP-IDF, WASI preview 1 error codes and custom backends |
| `block-buffer` | 0.12.1 | 0.12.2 | Published 2026-12-07. Diff read on 2026-12-09: an internal trait method is marked `unsafe`, with no change in behaviour. Waiting out the 14 days | No |

Other packages behind their newest patch release (`bitflags`, `cfg-if`,
`libc`, `serde`, `thiserror`, `r-efi`, `zerocopy` and the
procedural-macro crates) have no security content in the newer releases
and have not been read. Moving all of them at once would also add a
second major version of `syn`. They move one at a time, each with its
row here.

## Not in the tree, on purpose

- No elliptic-curve, RSA, DSA or Diffie-Hellman crate, and no TLS stack:
  see the `deny` list in `deny.toml`.
- No general-purpose HPKE crate: the ones published bundle classical KEMs.
  ZID implements the one suite it uses (`src/ops/hpke.rs`) and checks it
  against the published vectors.
- No `hex` crate since 0.7.1 and no `shamir-vault` since 0.5.0: both
  handled share bytes in ways ZID could not make safe from outside
  (`src/sharing/hex.rs`, `src/sharing/gf256.rs`).
- No JSON parser, even for tests: the published vectors are converted to
  `key = value` lines by a script that is not part of the build.
