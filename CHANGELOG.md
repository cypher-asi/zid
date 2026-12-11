# Changelog

## Unreleased

Tests, CI and documentation only; the library behaves as 0.9.0 does.

### Changed

- **The product is written ZID in prose.** The README, this changelog's
  text, `docs/`, rustdoc and comments (in `src/`, `tests/`, `fuzz/`,
  `Cargo.toml`, `deny.toml` and CI) and the cargo-deny ban reasons now
  say "ZID" where they named the product as "zid". No `Display` or error
  message named it, so none changed. Past release headings are kept as
  written. Lowercase `zid` stays wherever it is code or data: the crate
  and repository names, `zid::` paths, file names and paths such as
  `crates/zid`, `zid-fuzz`, the "pulled in by" column of the dependency
  ledger (package names), and every string that is hashed, signed,
  derived from or encoded: the `zid:v3:` signing-context prefix, the
  `zid:v2:` key-derivation labels, `zid:fingerprint:v3`,
  `zid:shamir-share:v1`, the HPKE labels `zid:v3:hpke-seal`,
  `zid:v3:hpke-export` and `zid:v3:hpke-signed`,
  `zid:testkit:shamir-coefficients:v1`, and the contexts, messages and
  seeds of the tests, fuzz targets and vectors. Changing any of those
  would change keys, fingerprints and signatures. `ZID_*` environment
  variables and the-grid's `ZidDescriptor` and `ZidMessage` are
  unchanged. `docs/the-grid-differences.md` tells a port from the-grid
  to keep the new spelling.

### Fixed

- **The Miri job failed on `main`.** A unit test compared the 0.7.0
  entropy formula, a sum of `log2` results, with 3.5 for exact equality.
  Rust does not promise that `log2` is correctly rounded, and Miri varies
  it on purpose, so the sum came out as 3.499999999999999 once the set of
  tests changed in 0.9.0. The test now compares within rounding. The
  library's own check is in integers and was not affected.
- **The daily Miri job named a test that 0.9.0 renamed**
  (`every_bit_flip_of_a_share_is_refused`), and would have failed on its
  count of tests.

## 0.9.0

The first release on `main` since 0.7.0. It brings the hardening work of
0.7.1 and 0.8.0 (below; neither was published or tagged on its own) onto
the main line with the checks added after 0.8.0, and, since backwards
compatibility is no longer a constraint, removes the last two things that
0.8.0 kept for old callers. Identity and machine keys do not change, and
neither does any encoding that 0.8.0 writes.

### What this breaks

Everything in "What this breaks" under 0.8.0 applies to anyone coming
from 0.7.0, the last release on `main`; convert with 0.7 first. In
addition:

- **Shamir shares of ZID 0.4.0 no longer decode.** They were 34 bytes
  (68 hex characters), `index ‖ y ‖ x`, with no checksum, and the only
  format ZID still read in two versions. `ShamirShare::from_bytes` takes
  exactly 38 bytes and `from_hex` exactly 76 characters. Recombine old
  shares with ZID 0.5.0 to 0.8.0 and split the root secret again; the
  secret, and every key, stays the same. The README section "Upgrading
  to 0.9.0" has the steps.
- **`ShamirShare::index` is the x-coordinate** of every share (it was a
  free label for 0.4.0 shares), and `Debug` of a share no longer names
  an encoding.
- **`MachineKeyCapabilities::SERVICE_ACCESS` is removed.** It was an
  alias of `SERVICE_MACHINE` (`0x23`); use that.

### Kept from main over the branch, and the other way round

- The HPKE work of 0.7.0 (`seal`, `open`, `SealedEnvelope`, `Transcript`,
  PR #18) is the base the hardening branch was built on; nothing of it
  was dropped. Its envelope encoding (version 1, the caller's `info`
  passed to HPKE unchanged and possibly empty) is replaced by envelope
  version 2 of 0.8.0, which binds every envelope to the recipient's
  fingerprint and a non-empty context. That is the one place where the
  branch's design replaces main's, on purpose.
- The removal of the `did:zid:` strings (0.6.0) stands; the branch was
  built after it.

### Added

- `zid::testkit::shamir_share_from_point(x, y)`: a share at a chosen
  point with a valid checksum, for tests and fuzzing that need every
  share value. It replaces the 0.4.0 encoding, which those tests used
  because it had no checksum.

### Fixed

- **The dependency allowlist named six words that are not crates.**
  `deny.toml`'s list, added in 0.7.1, had taken `build`, `lock-only`,
  `shipped`, `shipped (serde)`, `shipped (target)` and `tests` from the
  Role column of the ledger. Four of them are valid crate names, so a
  dependency by one of those names would have passed `cargo deny` without
  a ledger row. No such crate was ever in the tree. They are removed, and
  `tests/dependency_ledger.rs` now fails unless the allowlist is exactly
  the ledger's crates.

### Verification

Each of these runs in a short form on every change (`ci.yml`) and in a
long form daily (the new `assurance.yml`). None found a fault in ZID's
code. "Checks added after 0.8.0" in
`docs/security-review-post-quantum.md` has the numbers and what each
check does not show.

- **Property tests:** 256, 48 and 32 cases per property on every change
  (were 128, 12 and 8), and 1024 daily from a new seed.
- **Timing:** `tests/timing.rs` measures whether the time of Shamir
  split, combine and share hex coding depends on the secret bytes
  (Welch's t-test, with a control that must be flagged). No difference
  was measured on x86_64. It is a measurement on one machine, not a
  proof.
- **Fuzzing:** seven cargo-fuzz targets in `fuzz/`, a package with its
  own lock file, held to ZID's dependency policy by a test. They cover
  every decoder, the share code against a second implementation, opening
  envelopes and verifying certificates.
- **Miri:** 65 unit tests on every change and 13 slow ones daily, for
  undefined behaviour in the `unsafe` code of the dependencies. 40 unit
  tests are not run under it.
- **Known answers:** the three stored 0.4.0 shares are kept unchanged and
  must now be refused. Their points are stored again as 38-byte shares,
  with the checksum computed outside ZID (Python `hashlib`), and those
  recover the pinned root key, identity, machine keys and certificate as
  the 0.4.0 shares did. This is the first known answer for the share
  checksum.
- The property tests, `tests/timing.rs`, `tests/share_allocations.rs`
  and the `shamir` fuzz target build their shares with
  `shamir_share_from_point` instead of the 0.4.0 encoding. The timing
  tests pass in a release build on x86_64; the `shamir`, `share_hex` and
  `decoders` fuzz targets ran 20 seconds each without a finding.
- Tests: 311 with all features, 227 with none, 229 with `serde`, 309
  with `shamir`, on stable and on 1.88.

### Documentation

- **The grid's z2z transport was read against proposal 19** (forward
  secrecy), at grid commit `a4d09be4`, without changing it. It uses
  ephemeral ML-KEM-1024 keys, so a later theft of long-term keys does
  not open recorded connections. It does not authenticate with ZID
  machine keys or certificates, has no new key exchange inside a
  connection, states no compromise model, and uses ChaCha20-Poly1305
  and SHA3-256, which are outside the profile. Its node ids and
  signatures are the version 2 fingerprints and empty-context signatures
  that ZID 0.8.0 removed. The reading is in
  `docs/security-review-post-quantum.md`, and proposal 19 in
  `docs/upstream-proposals.md` lists what the-grid would change.
- **`docs/audit-scope.md`**: what an outside audit should cover, in
  order: the HPKE construction and the signed envelope, certificates,
  the Shamir code, derivation and contexts, and the use of `ml-dsa` and
  `ml-kem`.
- The review record lists what is left to the owner of the repository:
  no release is tagged, no run of the workflows on a hosted runner is
  recorded, and the two requests to RustCrypto are not filed.
- The compiled-code record was not redone for 0.9.0. Its one change to
  the library's code is the removal of the 0.4.0 share decoder; the
  functions that were disassembled for 0.8.0 (the Shamir engine, the hex
  codec, `validate_entropy`) are otherwise unchanged.

## 0.8.0

A breaking security release. It fixes the findings of the review of 0.7.0
that 0.7.1 could not fix without changing an API or an encoding, adds a
signed envelope, and removes everything that was kept only to read
ZID 0.4.0 data. Identity and machine keys do not change: the same
NeuralKey, ids and epoch derive the same keys, and every derivation known
answer passes unchanged.

### What this breaks

Convert stored data **before** upgrading, with ZID 0.7, which still reads
it. The README section "Upgrading to 0.8.0" has the steps.

- **Every machine certificate must be reissued.** That needs the identity
  key: the root secret, or enough shares.
- **Version 1 HPKE envelopes (ZID 0.7) no longer open**, and an envelope
  sealed by 0.7 under the same `info` bytes does not open either.
- **Signatures made with an empty context (ZID 0.4.0) no longer verify.**
- **Version 2 fingerprints (32 bytes, ZID 0.4.0) no longer decode.**
- **Version 1 machine public keys (ZID 0.4.0) can no longer be read.**
- **Derived keys and HPKE exports shorter than 32 bytes are refused.**
- **Rust 1.88** or later.

### Security

- **Machine certificates say when and which, and `verify` checks it.** A
  certificate was valid for ever, and `verify` returned what the
  certificate said: an older certificate of the same machine key, from
  before a rotation or with wider capabilities, verified like the current
  one. Version 2 (4807 bytes) adds `serial`, `not_before` and `not_after`.
  `MachineCertificate::issue` takes `CertificateClaims`, and `verify`
  takes `CertificateExpectations`: the identity key, the machine key, both
  ids, the lowest epoch and serial still accepted, the time, and the
  capabilities the verifier is about to rely on. It returns a
  `VerifiedCertificate`, or `CryptoError::CertificateRejected` with a
  `CertificateRejection` that says which expectation failed. The keys
  are matched and the signature is checked before any claim is compared,
  so a forged certificate fails on its signature and learns nothing about
  the expectations. ZID keeps
  no state: there is no revocation list, and the minimum epoch and serial
  are the caller's to store and raise.
- **HPKE envelopes are bound to the recipient and to a context.** `seal`
  and `send_export` passed the caller's `info` to HPKE unchanged, and it
  could be empty: an envelope was then bound to the ML-KEM key alone, not
  to the machine's signing key or to any protocol. Envelope version 2
  builds `info = lp(label) ‖ lp(recipient fingerprint) ‖ lp(context)`,
  with the label `zid:v3:hpke-seal` or `zid:v3:hpke-export`, so a sealed
  message and an exported secret can never be taken for each other. The
  context must not be empty. `seal`, `open`, `send_export` and
  `receive_export` take `context` where they took `info`.
- **No key shorter than 256 bits.** `MIN_DERIVED_KEY_LEN` is 32 (was 16),
  for `SharedSecret::derive_key` and for the HPKE exports.
- **Version 2 fingerprints are gone.** Any 32 bytes decoded as one, and
  were accepted as the expected identity when recovering from shares; a
  machine's covered only its signing key. `Fingerprint::from_bytes` takes
  exactly 49 bytes starting with `0x03`. Removed: `fingerprint_v2`,
  `FingerprintVersion`, `Fingerprint::version`, `Fingerprint::V2_LEN`.
- **`verify_legacy` is gone.** An empty-context signature is bound to no
  role and no purpose, so it verified in any protocol that used the key.
- **`MachinePublicKeyV1` is gone**: the reader of the 0.4.0 encoding,
  whose capabilities and epoch nothing authenticated.
- **`SharedSecret::as_bytes` is gone** (deprecated since 0.5.0). Use
  `derive_key`, or `expose_raw` as the input of a derivation of your own.
- `IdentitySigningKey::from_seed` stays (callers build keys from seeds of
  their own), and its documentation now says that the caller owns the
  quality and the lifetime of the seed.

### Added

- **Signed envelopes.** `MachineKeyPair::seal_signed(recipient, context,
  aad, plaintext)` encrypts like `seal` and signs the envelope with the
  sender's ML-DSA-87 key (it needs `SIGN`).
  `MachineKeyPair::open_signed(sender, context, aad, envelope)` checks
  the signature of the sender the caller names, then decrypts (it needs
  `ENCRYPT`), and returns an `OpenedEnvelope` with the plaintext and the
  message id. Both fingerprints and a random 16-byte message id are in
  the HPKE `info` and under the signature, so replacing the signature
  with one's own does not yield an envelope that opens. `SignedEnvelope`
  is `version (1) = 1 ‖ message id (16) ‖ enc (1568) ‖ signature (4628) ‖
  ciphertext`, at least 6229 bytes. Constants `HPKE_SIGNED_LABEL`,
  `SIGNED_ENVELOPE_PURPOSE`, `SIGNED_ENVELOPE_VERSION`, `MESSAGE_ID_LEN`.
  What it does not give is in the README: no replay protection (ZID
  keeps no state; refuse a sender fingerprint and message id you have
  already accepted), no forward secrecy, no deniability.
- `CertificateClaims`, `CertificateExpectations`, `CertificateRejection`,
  `VerifiedCertificate`, `CryptoError::CertificateRejected`,
  `MachineCertificate::claimed_identity_fingerprint` and
  `claimed_machine_fingerprint`.
- `HPKE_SEAL_LABEL`, `HPKE_EXPORT_LABEL`.

### Dependencies

- **MSRV 1.88** (was 1.87), for `sha2` 0.11.1 and later.
- **`sha2` 0.11.0 → 0.11.3.** 0.11.1 fixed how the AArch64 backends load
  round constants; 0.11.3 fixed what the yanked 0.11.2 broke. Before the
  move, 87,570 digests of all six SHA-2 variants were compared between
  the two versions, with the default x86_64 backends, the software
  backend and `target-cpu=native`.
- **`zeroize` 1.8.2 → 1.9.2** (with `zeroize_derive` 1.4.3 → 1.5.0).
  From 1.9.1 `Zeroizing` has an opaque `Debug`; 1.8 derived it, so `{:?}`
  printed the secret inside. 1.9 also changed how a wipe is protected
  from the optimizer; its source was read, and
  `tests/share_allocations.rs` now checks at the moment a share buffer is
  freed that it holds only zeros, in debug and release builds.
- **`sha3` is no longer a direct dependency.** Version 2 fingerprints
  were its only use in ZID's code. It stays in the tree under `ml-kem`.
- **A rule for new releases** (`docs/dependency-ledger.md`): a release
  with a fix that reaches ZID is taken at once; any other waits 14 days
  and a read of its diff. Held under it: `ctutils`, `getrandom`,
  `block-buffer`, `aes` and `proptest`, each with the reason.

### Verification

- Known answers: `tests/vectors/machine_certificate.hex` is a version 2
  certificate; the 0.5.0 certificate is kept as
  `machine_certificate_v1.hex` and must be refused. New stored vectors
  `sealed_envelope.hex` and `signed_envelope.hex`. The `info` layouts of
  both envelope kinds are pinned by known answers whose ciphertexts were
  recomputed outside ZID (HKDF-SHA384 and AES-256-GCM in Python, from the
  shared secret of the draft-ietf-hpke-pq vector).
- No stored 0.4.0 value was changed or deleted. The empty-context
  signatures are still checked with `ml-dsa` directly, and ZID must now
  refuse them under every context; the version 1 machine public key is
  still rebuilt by hand from the derived keys, and ZID must refuse to
  decode it; the 32-byte fingerprints must not decode.
- Tests: 303 with all features, 224 with none, 226 with `serde`, 301 with
  `shamir`, on stable and on 1.88.
- A lint that only the newest clippy has (`chunks_exact_to_as_chunks`,
  active once `rust-version` is 1.88) would have failed CI, which lints
  with the latest stable. Fixed, and the three functions it touched were
  disassembled again.
- The compiled-code record was redone for this release: see "Compiled
  code inspected for ZID 0.8.0" in `docs/security-review-post-quantum.md`.

### Not done

- No fuzzing, no timing measurement, no Miri run yet.
- No outside audit. `ml-dsa` and `ml-kem` are still pre-1.0 and
  unaudited.
- ZID is still not a session protocol: no forward secrecy, no replay
  state, no revocation list.

## 0.7.1

Hardening only. No API is added, removed or changed, and every key,
fingerprint, signature, certificate, share, bundle and envelope encodes
as in 0.7.0: `tests/known_answers.rs` passes unchanged. It follows a
second security review of 0.7.0, whose findings that need a breaking
change are left for 0.8.0.

### Security

- **Shares in hex no longer pass through the `hex` crate.**
  `ShamirShare::from_hex` decoded with `hex::decode`, which grew its
  output buffer three times per share; with an allocator that moves on
  `realloc`, 8, 16 and 32 bytes of the share stayed in released memory.
  It also looked digits up by value and quoted a bad character in its
  error. ZID now has its own codec (`src/sharing/hex.rs`): digits are
  mapped by arithmetic, the share is decoded into one fixed buffer that
  is wiped, and errors say only which rule was broken. `from_hex` takes
  exactly 76 or 68 hex characters, in either case, as before; `to_hex`
  output is unchanged. `tests/share_allocations.rs` pins that decoding a
  share does not touch the heap.
- **GF(2^8) multiplication keeps both operands away from the optimizer.**
  In the x86_64 release build of 0.7.0 the masks derived from the second
  operand of `gf256::mul` had become branches on its bits. Every caller
  passes a public value there (an x-coordinate or a Lagrange basis), so
  nothing leaked, but the safety depended on argument order. Both masks
  now go through `core::hint::black_box`, the compiled function has no
  conditional jump, and the rule "secrets go in the first argument" is
  written down.
- **`NeuralKey::validate_entropy` no longer indexes tables with key
  bytes.** It built a frequency table and a seen table indexed by the
  bytes of the candidate root key and left them on the stack. It now
  compares bytes pairwise in constant time, keeps one wiped table of
  occurrence counts, and decides the 3.5-bit threshold in exact integers
  instead of floating-point logarithms. The same keys pass and fail: a
  test compares every check with the 0.7.0 code on 60,000 keys.
- **More key material is wiped.** `sha2` is built with `zeroize`, so the
  SHA-2 states inside HKDF and HMAC (which absorb the root key, machine
  seeds and HPKE secrets) are wiped on drop. The pseudorandom key that
  HKDF-Extract returns is wiped in key derivation and in the HPKE key
  schedule. HPKE's base nonce is zeroizing, and the AEAD key and nonce
  are used by reference instead of through a stack copy. What is still
  not wiped is listed in the README.
- **A failing OS generator during signing is `RandomnessUnavailable`**,
  as everywhere else, instead of the generic `SigningFailed`. Signing
  still stops; there is no fallback to deterministic signing.

### Dependencies

- **`ml-kem` 0.3.4 → 0.3.7** (with `module-lattice` 0.2.4 → 0.2.6, which
  `ml-dsa` uses too). 0.3.5 and 0.3.7 remove operand-dependent
  multiplication timing on Arm Cortex-M3 and plain RV32I; neither has a
  RustSec advisory. 0.3.5 also replaced the NTT arithmetic, so the move
  was gated on the vectors below and on the known answers, before and
  after, on stable and on Rust 1.87.
- **`hex` removed.** The `shamir` feature has no dependency of its own
  any more.
- `sha2` gains the `zeroize` feature. No new package.
- Test-only: a floor of `getrandom` 0.3.4 for the copy that `proptest`
  reaches through `rand_core` 0.9, so that a minimal-versions resolution
  stays inside the allowlist. `Cargo.lock` holds the same packages.

### Verification

- **NIST ACVP and Wycheproof vectors**, 979 cases, run through the
  functions ZID itself calls (`src/standard_vectors.rs`, files in
  `tests/vectors/standard/` with their source commit and SHA-256):
  ML-KEM-1024 key generation, encapsulation, decapsulation (with implicit
  rejection) and encapsulation-key checks; ML-DSA-87 key generation and
  verification (boundary values, malformed hints, wrong contexts); HPKE
  base mode with ML-KEM-1024 / HKDF-SHA384 / AES-256-GCM, both sides.
  They gate every change of the `ml-kem` and `ml-dsa` pins.
- **Dependency allowlist and ledger.** `deny.toml` allows only the crate
  names in the graph today, next to the list of banned classical crates.
  `docs/dependency-ledger.md` lists every package of `Cargo.lock` with
  its role, advisory history and unadvertised security fixes, and the
  versions held back; `tests/dependency_ledger.rs` fails when it and
  `Cargo.lock` differ.
- **Every feature set is tested.** ZID's dev-dependency on itself asked
  for the default features, which a self dependency adds to every test
  build: `cargo test --no-default-features --features testkit` ran the
  same tests as `--all-features`, and the library was never tested
  without `serde` or without `shamir`. It now asks for `testkit` only,
  and tests that need a feature are gated on it (195 tests with no
  feature, 197 with `serde`, 270 with `shamir`, 272 with all).
- **CI** (`.github/workflows/ci.yml`, `advisories.yml`): rustfmt, and
  rustdoc with warnings denied; clippy and the tests for each feature
  set, on stable and on 1.87; `cargo audit` and `cargo deny`; both
  minimal-versions resolutions; the advisory checks daily. The only
  action used is `actions/checkout`, pinned to a commit.
- **Compiled code read.** The x86_64 release build of the Shamir engine,
  the hex codec and `validate_entropy` was disassembled and every
  conditional jump traced to a public value; the record, with what was
  not read, is in `docs/security-review-post-quantum.md` ("Compiled code
  inspected for ZID 0.7.1"). No timing was measured.

### Known and left for 0.8.0

- `sha2` stays at 0.11.0 under MSRV 1.87; 0.11.1 and 0.11.3 fix the
  AArch64 backends. A dependent on Rust 1.88 or later should resolve
  0.11.3, which the requirement allows.
- Machine certificates have no validity period or serial, HPKE `info`
  may be empty, `derive_key` and HPKE exports may be 16 bytes, and
  version 2 (SHA3-256) fingerprints are still read.

## 0.7.0

Adds standardized post-quantum encryption to a machine key, and a
transcript encoder for signed messages. Taken from a review of
cypher-asi/zauth#1, which pins ZID 0.5.0 and built both by hand. Nothing
existing changes: keys, derivation, fingerprints and every encoding stay
as in 0.6.0.

### Added

- **HPKE (RFC 9180) to a machine key.** `MachinePublicKey::seal(info,
  aad, plaintext)` returns a `SealedEnvelope`; `MachineKeyPair::open`
  decrypts it (needs `ENCRYPT`) into a zeroizing buffer.
  `MachinePublicKey::send_export` / `MachineKeyPair::receive_export` give a
  16- to 64-byte shared secret without a payload. One suite, base mode,
  single shot: ML-KEM-1024 (KEM `0x0042`, draft-ietf-hpke-pq),
  HKDF-SHA384 (`0x0002`) and AES-256-GCM (`0x0002`), all inside the CNSA
  2.0 profile. Checked against the draft-ietf-hpke-pq-05 A.3 test vectors
  (open, deterministic seal, key schedule, exports) and the RFC 9180 A.6.1
  key schedule. Prefer it to an envelope of your own from `encapsulate`,
  `derive_key` and a cipher.
- `SealedEnvelope`: `version (1) = 1 ‖ enc (1568) ‖ ciphertext`, strict
  `from_bytes`, and `from_parts` / `enc` / `ciphertext` to exchange the
  parts with another HPKE implementation. Constants `HPKE_KEM_ID`,
  `HPKE_KDF_ID`, `HPKE_AEAD_ID`, `SEALED_ENVELOPE_VERSION`,
  `AES_256_GCM_TAG_LEN`.
- `Transcript`: fields behind their length as u32 big-endian (the `lp`
  rule of ZID's own formats), with a fallible `push` instead of a panic.
  It encodes zauth's `zero-auth/v1` frame byte for byte.
- `CryptoError::EncryptionFailed` and `CryptoError::DecryptionFailed`
  (the enum is `#[non_exhaustive]`).

### Dependencies

- `aes-gcm` 0.11.1 (default features off; `aes`, `alloc`, `zeroize`), the
  digest 0.11 / cipher 0.5 generation that ml-dsa and ml-kem use. It brings
  `aead`, `aes`, `cipher`, `ctr`, `ghash`, `polyval`, `universal-hash`,
  `inout` and `cpubits`, all MIT OR Apache-2.0, with no duplicate versions.
  MSRV stays 1.87 (`cargo +1.87 test --locked --all-features` passes).

## 0.6.0

Removes the `did:zid:` string representation of fingerprints. Keys, key
derivation, fingerprint bytes, signature, share and certificate encodings
are unchanged.

### Breaking changes

- **No more DIDs.** ZID no longer issues, parses or matches `did:zid:`
  strings. Use a key's `fingerprint()` and compare typed `Fingerprint`
  values; persist `Fingerprint::as_bytes()` and load it with
  `Fingerprint::from_bytes`. `IdentityBundle` and `IdentityInfo` expose
  `fingerprint: Fingerprint` instead of `did`.
- **`Fingerprint` `Display` and `Debug` change.** `Display` now prints the
  fingerprint bytes as lowercase hex, and `Debug` prints
  `Fingerprint(<hex>)`, where both used to print the `did:zid:` string.
  Neither is a storage format.
- **Removed APIs:**
  - `Fingerprint::to_did`, `Fingerprint::from_did` and
    `Fingerprint::matches_did`;
  - the `did()` methods on `IdentityVerifyingKey`, `IdentitySigningKey` and
    `MachinePublicKey`;
  - `DID_PREFIX`;
  - the `matches_did` methods on those keys;
  - `CryptoError::InvalidDid`;
  - the `bs58` (base58) dependency.
- **Migrate stored DIDs before upgrading.**
  1. Use ZID 0.5.0 (git rev `73113c0`) to parse each trusted stored DID with
     `Fingerprint::from_did` and export `Fingerprint::as_bytes()`.
  2. After upgrading, load those bytes with `Fingerprint::from_bytes`.
  See [Migrating stored DIDs](README.md#migrating-stored-dids).

### Still present, migration only

The 0.5.0 deprecation list (below) said these would go in 0.6.0. They do
not: 0.6.0 keeps them, so records can still be migrated after the DID
removal, and 0.6.0 is the last release that has them. Their docs say so.
`from_did` was on that list; it is removed (above).

- `fingerprint_v2()` on `IdentityVerifyingKey`, `IdentitySigningKey` and
  `MachinePublicKey`; version 2 `Fingerprint` values read with
  `from_bytes`; and the version 2 expected identity in `verify_shares`,
  `sign_with_shares`, `derive_machine_keypair_from_shares` and
  `issue_machine_certificate_with_shares`.
- `MachinePublicKeyV1`.
- `SharedSecret::as_bytes` (still `#[deprecated]`).

Reading ZID 0.4.0 Shamir shares (34 bytes) stays after 0.6.0 too.

## 0.5.0

The security review's release. ZID diverges from the-grid: `src/` and
`tests/it/` are no longer the grid's copy, and the review's proposals 3,
4, 7, 8 and 10 to 17 are implemented here (see
`docs/upstream-proposals.md` and `docs/security-review-post-quantum.md`).
This is a breaking release: callers change once, for all of them.

**Keys do not change.** The same root key derives the same identity and
machine keys, every 0.4.0 known-answer value and vector is unchanged, and
0.4.0 Shamir shares still decode. **DIDs and the machine public key
encoding do change** (proposal 11): ZID issues version 3 DIDs and writes
`MachinePublicKey` version 2, and reads the 0.4.0 forms through
explicitly named migration APIs until 0.6.0 (see Deprecations). New
shares from `shamir_split` use a new, checksummed encoding (proposal 7).
The shares API draws its coefficients from the OS RNG and checks the
identity it recovers (proposals 8 and 12). ZID moves to hkdf 0.13, sha2
0.11 and sha3 0.12 (proposal 10) with no change to any output.
Signatures made by 0.5.0 do not verify in 0.4.0 (proposal 13).

### Breaking changes

- **Version 3 DIDs (proposal 11; code H1, M1 and M2, dependency M1).** A
  fingerprint is now 49 bytes: `0x03 ‖ SHA-384(input)`, where every input
  field is `lp(x)` (`x` behind its length as u32 big-endian): the label
  `zid:fingerprint:v3`, a role (1 identity, 2 machine), then the
  signature algorithm id and verifying key, and for a machine also the KEM
  algorithm id and encapsulation key. A DID is `did:zid:` + base58 of the
  49 bytes. So every identity and machine DID changes once; a machine DID
  now covers both public keys, and never equals the identity DID of the
  same ML-DSA key. `did()`, `fingerprint()` and `matches_did()` on
  `IdentityVerifyingKey`, `IdentitySigningKey` and `MachinePublicKey`
  return or check v3 only. `IdentityBundle.did` and `IdentityInfo.did` are
  v3 DIDs.
- **`Fingerprint` API.** A `Fingerprint` is v2 or v3 (`version()`).
  `Fingerprint::from_bytes` takes `&[u8]` (32 or 49 bytes) and returns a
  `Result`; `as_bytes()` returns `&[u8]`. `From<[u8; 32]>` and the const
  `from_bytes([u8; 32])` are removed. `from_did` reads v2 and v3 DIDs, and
  refuses a suffix over 67 characters before decoding. A v2 and a v3
  fingerprint are never equal.
- **`MachinePublicKey` version 2 (4171 bytes):** `0x02 ‖ sig_alg ‖
  lp(ML-DSA-87 vk) ‖ kem_alg ‖ lp(ML-KEM-1024 ek)`.
  `MACHINE_PUBLIC_KEY_VERSION` is 2, and `from_bytes` reads only version
  2. Capabilities and epoch left the public key: `capabilities()` and
  `epoch()` are removed from `MachinePublicKey` (they stay on
  `MachineKeyPair`) and come from a `MachineCertificate` instead.
- **`SignatureAlgorithm` and `KemAlgorithm` are `#[non_exhaustive]`**, so
  a later algorithm is a new variant, not a breaking release.
- **Signing contexts (proposal 13, code M2).** Every signature is made and
  checked under a `SigningContext`, encoded `zid:v3:<role>:<purpose>` and
  passed as the FIPS 204 context string of pure ML-DSA-87. Roles are
  `identity` and `machine` (`SigningRole`); a purpose is non-empty and uses
  `a-z 0-9 - . _ :`; the context is at most 255 bytes.
  `IdentitySigningKey::sign`, `MachineKeyPair::sign` and `sign_with_shares`
  take `&SigningContext`, and `IdentityVerifyingKey::verify` and
  `MachinePublicKey::verify` take it first. A key accepts only contexts of
  its own role, so a machine signature no longer verifies through the same
  ML-DSA key taken as an identity key. 0.4.0 signatures (empty context)
  verify only through the new `verify_legacy`, for migration. The
  signature byte layout is unchanged, but signatures made by 0.5.0 do not
  verify in 0.4.0.
- **`MachinePublicKey::signing_key()` is removed** (proposal 4), with no
  replacement: handing a machine key out as an `IdentityVerifyingKey` was
  the role confusion of code M2.
- **Capabilities are enforced (proposal 15, code L3).**
  `MachineKeyPair::sign` fails without `SIGN` and `decapsulate` without
  `ENCRYPT`, with the new `CryptoError::CapabilityDenied`. This guards the
  key's holder against mistakes; a verifier must not rely on the flags in
  a key it was handed. `MachineKeyPair::from_seeds` needs the `testkit`
  feature.
- **`CryptoError` is `#[non_exhaustive]` (proposal 3).** New variants:
  `InvalidSigningContext`, `InvalidKeyDerivation`, `CapabilityDenied`.
  `InsufficientEntropy` holds a `&'static str`
  instead of a `String`.
- **Secrets by reference (proposal 16, code L5).** `NeuralKey::from_bytes`
  and `testkit::derive_identity_signing_key_from_seed` /
  `derive_machine_keypair_from_seed` take `&[u8; 32]`.
- **No RNG parameter in the Shamir API (proposal 8; dependency H2, code
  M3).** `shamir_split(secret, total, threshold)` and
  `generate_identity(threshold, total, identity_id)` draw the polynomial
  coefficients from the OS RNG (`getrandom`), like the root key. A failing
  OS RNG is `CryptoError::RandomnessUnavailable` (it was
  `ShamirSplitFailed`). `rand_core` 0.6 is no longer in ZID's API or
  build; callers no longer need a rand 0.8 RNG.
- **Recovery from shares requires the expected identity (proposal 12,
  code H2).** `verify_shares(shares, identity_id, expected)`,
  `sign_with_shares(shares, identity_id, expected, ctx, msg)` and
  `derive_machine_keypair_from_shares(shares, identity_id, expected,
  machine_id, epoch, capabilities)` take `expected: &Fingerprint` and fail
  with `CryptoError::FingerprintMismatch` before the recovered key signs
  or derives anything when the shares give another identity (wrong,
  damaged or too few shares). `expected` is the identity's v3
  fingerprint, or the v2 one for a DID stored by ZID 0.4.0, accepted until
  0.6.0 (compared with `fingerprint_v2()`); a machine fingerprint never
  matches. Pass `Fingerprint::from_did(&bundle.did)?`.
- **`ShamirShare` is no longer `Clone`, and `to_hex` returns
  `Zeroizing<String>`** (the API part of proposal 7, code L5). Copy a
  share with `ShamirShare::from_bytes(&share.to_bytes())`.
- **Shares are decoded strictly (proposal 7).** `ShamirShare::from_bytes`
  and `from_hex` accept exactly 34 bytes (a ZID 0.4.0 share) or 38 bytes
  (a new share) and refuse x = 0; `shamir_split` writes the new 38-byte
  encoding, which ZID 0.4.0 cannot read. See Security.

### Added

- **`SharedSecret::derive_key::<N>(purpose, recipient, bundle)` (proposal
  14, code L2).** HKDF-SHA-512 of the shared secret, with an info string of
  u32 big-endian length-prefixed fields: `zid:v3:kem-derive-key`, the
  purpose, the recipient's tagged ML-DSA-87 and ML-KEM-1024 public keys,
  the tagged bundle, then N (16 to 64). The recipient is named by its keys,
  not by its fingerprint, which in 0.4.0 covered only the ML-DSA key and
  changed with v3 DIDs; the value is pinned, so it stays that way. The docs
  of `decapsulate` now say that `Ok` does not mean the bundle was meant for
  this key.
- **`MachineCertificate` (proposal 11, code H1).** The identity key's
  signed statement about a machine key: `1 ‖ lp(identity fingerprint) ‖
  identity_id ‖ machine_id ‖ epoch (u64 BE) ‖ capabilities (u32 BE) ‖
  lp(machine fingerprint) ‖ lp(signature)`, 4783 bytes, signed under
  `zid:v3:identity:machine-cert` over every byte before the signature.
  `MachineCertificate::issue` is its own function (derivation does not
  return a certificate); `verify` takes the identity verifying key and the
  machine public key and fails with `FingerprintMismatch` if either does
  not match, or `SignatureVerifyFailed`. Strict `from_bytes` accepts only
  v3 fingerprints inside. ZID does not check that the certified key was
  derived with the stated epoch and capabilities: the identity vouches for
  what it signs.
- **`identity_from_shares(shares, identity_id)`** returns the identity
  the shares recover without checking it, for callers with nothing to
  compare with yet (what `verify_shares` did before).
- **`issue_machine_certificate_with_shares(shares, identity_id, expected,
  machine_key, machine_id, epoch, capabilities)`** issues a
  `MachineCertificate` with the identity key recovered from shares, after
  the same identity check.
- **`testkit::shamir_split_from_seed(secret, total, threshold, seed)`**
  (with `testkit` and `shamir`): a reproducible split for tests, its
  coefficients HKDF-SHA-512 of the seed with info
  `zid:testkit:shamir-coefficients:v1`. Never for real secrets.
- **Migration APIs** (see Deprecations): `fingerprint_v2()` on
  `IdentityVerifyingKey`, `IdentitySigningKey` and `MachinePublicKey`
  computes the 0.4.0 fingerprint, to recognise a stored v2 DID.
  `MachinePublicKeyV1` reads the 4173-byte 0.4.0 encoding (`from_bytes`,
  `key()`, `into_key()`), with `claimed_capabilities()` and
  `claimed_epoch()` named for what they are: unauthenticated claims. It
  has no encoder. `IdentityVerifyingKey::verify_legacy` and
  `MachinePublicKey::verify_legacy` check 0.4.0 empty-context signatures.
- New public items: `SigningContext`, `SigningRole`,
  `SIGNING_CONTEXT_PREFIX`, `MAX_SIGNING_CONTEXT_LEN`,
  `KEM_DERIVE_KEY_LABEL`, `MIN_DERIVED_KEY_LEN`, `MAX_DERIVED_KEY_LEN`,
  `MAX_DERIVE_KEY_PURPOSE_LEN`, `SharedSecret::expose_raw`,
  `FingerprintVersion`, `FINGERPRINT_VERSION` (3), `Fingerprint::LEN` (49)
  and `Fingerprint::V2_LEN` (32), `MACHINE_CERTIFICATE_VERSION` (1),
  `MACHINE_CERTIFICATE_PURPOSE` (`machine-cert`),
  `MachinePublicKey::matches_did`, `KemAlgorithm::encapsulation_key_len`.

### Deprecations (planned for removal in 0.6.0; see 0.6.0)

0.5.0 reads what ZID 0.4.0 wrote, so stored identities can be migrated.
These paths were planned to go together in 0.6.0; 0.6.0 kept all but
`from_did` (see "Still present, migration only" above). Their docs said
"Migration only, removed in 0.6.0". They carry no `#[deprecated]`
attribute (except `SharedSecret::as_bytes`), because they are the
only migration path and a warning on every migrating call would push
callers to `allow(deprecated)`.

- Version 2 identifiers: `fingerprint_v2()` on all three key types,
  `Fingerprint` values of version 2 (`FingerprintVersion::V2`,
  `Fingerprint::V2_LEN`, 32-byte `from_bytes`, v2 `from_did`, removed in
  0.6.0 with all DID parsing), and so a v2
  expected identity in `verify_shares`, `sign_with_shares`,
  `derive_machine_keypair_from_shares` and
  `issue_machine_certificate_with_shares`.
- `MachinePublicKeyV1`, the 0.4.0 machine public key encoding.
- `SharedSecret::as_bytes`, `#[deprecated]` since 0.5.0 in favour of
  `derive_key` or, for the raw KEM output, `expose_raw`.

Kept after 0.6.0: reading ZID 0.4.0 Shamir shares (34 bytes), because
they hold the root secret and refusing them would lock their owners out.
Not yet decided: `verify_legacy`, which checks 0.4.0 signatures.

### Tests

- **Known-answer tests.** `tests/known_answers.rs` and `tests/vectors/` pin
  ZID's outputs to bytes recorded once from ZID 0.4.0 (grid `ce78353`,
  ml-dsa 0.1.2, ml-kem 0.3.4) for a fixed root key, identity id, machine
  id, epoch and capabilities: the HKDF-SHA-512 seeds (also recomputed
  independently from the documented labels), the identity verifying key
  and machine public key encodings, fingerprints and `did:zid:` DIDs,
  ML-KEM-1024 decapsulation of a fixed ciphertext and its
  implicit-rejection secret, stored identity and machine signatures, 2-of-3
  Shamir shares recombining to the root key, and the wire constants and
  strict decoders. The 0.4.0 values are read through `fingerprint_v2()`,
  `MachinePublicKeyV1` and `verify_legacy`, unchanged. Added next to them
  for 0.5.0: signatures under `zid:v3:identity:known-answer` and
  `zid:v3:machine:known-answer` (also checked with `ml-dsa` directly and
  the literal context bytes), a `derive_key` value for the fixed
  ciphertext (also recomputed from the documented layout), v3 identity and
  machine fingerprints and DIDs (also recomputed with `sha2::Sha384`),
  `machine_public_key_v2.hex`, and a stored `machine_certificate.hex` that
  must verify. **A mismatch is a compatibility break**: fix the code, or
  add a new derivation version on purpose and keep the old one. Never
  regenerate the vectors to make the tests pass.
- **Property tests.** `tests/properties/` checks ZID's invariants with
  proptest (a new dev-dependency, held below 1.12 for the 1.87 MSRV, with
  its subprocess and tempfile features off; `serde_test` is added for serde
  round trips). Derivation separation: distinct root keys, identity ids,
  machine ids, epochs, swapped ids and roles give distinct keys and DIDs,
  and capabilities never change key material. Round trips and strict
  decoding for every public encoded type: DIDs (only canonical ones parse),
  identity verifying keys, machine public keys, certificates, signatures,
  encapsulation bundles, Shamir shares in bytes and hex, and the serde
  implementations. Shamir: every subset of at least the threshold, in any
  order, recovers the secret, `split` accepts exactly the valid
  parameters, and the shares API matches direct derivation. The review's
  findings each have a test that failed against 0.4.0 and passes now:
  `machine_did_covers_kem_key`,
  `machine_did_differs_from_identity_did_of_same_key`,
  `share_with_x_zero_is_refused`,
  `corrupted_share_never_recovers_other_secret` and
  `recovery_never_yields_other_identity`; a certificate with a changed
  capability or epoch never verifies. No test is ignored. Runs use a fixed
  seed and write no regression files; set `PROPTEST_RNG_SEED` or
  `PROPTEST_CASES` to explore. The seeded split is
  `testkit::shamir_split_from_seed`.
- **New integration tests.** `tests/it/certificates.rs` covers issuing,
  verifying, wrong keys and strict decoding of certificates. Every checking
  shares function refuses a wrong expected identity (another identity's v3
  or v2 fingerprint, the identity's own machine fingerprint, another
  identity id); the stored 0.4.0 shares are accepted with both the pinned
  v3 and v2 DIDs; a certificate issued from the stored shares matches the
  stored certificate in every byte before its hedged signature; a machine
  signature does not verify as an identity signature.
- **README examples are compiled and run.** `tests/readme.rs` holds a test
  for each `rust` example in `README.md`, copied verbatim, and fails if an
  example in the README no longer matches its copy (or if the number of
  `rust` blocks changes). This replaces the README doctests that 0.4.0
  dropped. Change a README example and its test together.

### Security

- **Post-quantum security review.** `docs/security-review-post-quantum.md`
  records the review of ZID 0.4.0 in two parts, dependencies (REV71) and
  code and design (REV72), with each finding executed where it could be
  run, its severity and its final status, what was checked, by whom, and
  what nobody verified. No classical public-key cryptography is anywhere
  in the tree. `docs/upstream-proposals.md` turns the findings into 20
  numbered proposals; the ones for ZID's code are implemented in this
  release, and 18 to 20 are records for the-grid (an SLH-DSA evaluation,
  forward secrecy in the grid's protocol, key wrapping with AES-256).
- **ZID's own Shamir engine replaces `shamir-vault`** (proposal 7;
  dependency H1 and N1 to N3, code L8 and the share-format part of code
  H2 and L5). `src/sharing/gf256.rs` does GF(256) arithmetic in constant
  time (shift-and-xor with masks, inversion by a fixed exponent chain, no
  tables, no branches on secrets), in the same field, so existing shares
  keep working. Coefficients and the rebuilt secret are zeroized, and
  `combine` reads shares in place. Behaviour changes:
  - **A share with x-coordinate 0 is refused** when it is decoded and in
    `shamir_combine`. Before, one such forged share chose the recovered
    root key.
  - **Wrong lengths are refused early**, when a share is decoded, instead
    of at recovery. `shamir_combine` also refuses more than 255 shares.
  - **New shares carry a version byte and a checksum.** `shamir_split`
    writes `0x01 ‖ x ‖ 32 bytes ‖ 4-byte SHA-512 checksum` (38 bytes, 76
    hex characters), so a mistyped or damaged share is refused when it is
    decoded. This catches accidents, not tampering; the identity check
    below does that.
  - **The share number is the x-coordinate.** `shamir_split` numbers
    shares 1, 2, 3… and `index()` is the x-coordinate the mathematics
    uses. A 0.4.0 share keeps its old index, which recovery ignores.
  - Error messages for splitting and recovery changed.
- **Shamir coefficients from the OS RNG, and recovery checks the identity
  (proposals 8 and 12; dependency H2, code H2 and M3).** A caller can no
  longer hand `shamir_split` a predictable RNG, with which one share
  revealed the root key. Wrong, damaged or too few shares, which recover
  another root key without an error, can no longer sign, derive machine
  keys or issue certificates: every such call compares the recovered
  identity with the expected one first. `identity_from_shares` is the only
  unchecked path, and says so.
- **A machine is named and certified by its identity (proposal 11, code
  H1, M1 and M2).** A swapped KEM key now changes the machine's DID, a
  machine DID never equals an identity DID, new DIDs use SHA-384 instead
  of SHA3-256 (SHA3-256 stays only to compute and read v2 DIDs during
  migration), and capabilities, epoch and the machine's identity are
  authenticated by a `MachineCertificate`.
- **`Fingerprint::from_did` refuses a long suffix before decoding it
  (proposal 16, code L6).** Base58 decoding is quadratic, and a
  one-million-character DID used to take 200 s to reject; anything over
  67 characters, the longest 49-byte value, is now rejected at once.
- **The entropy check reports no measurements (proposal 16, code L4).**
  Every check runs on every candidate, and the error is a fixed message
  per check. It is documented as a sanity check for a broken generator,
  not an SP 800-90B health test. Keys recovered from shares are still not
  checked, on purpose.
- **No stack copy of the shared secret (proposal 16, code L5).** The
  `SharedSecret` is built first and filled in place.
- **Hidden and hazmat calls are isolated (proposal 17, code L7 and
  dependency L2).** `ml-dsa`'s hidden `expanded_key()` and `ml-kem`'s
  hazmat `encapsulate_deterministic` each sit in one function with a
  comment on why and what must hold; a unit test checks the hidden signing
  path against `ml-dsa`'s public verifier. The two RustCrypto requests that
  would remove them are written, ready to file, in the review record.
- **README Security section.** What a caller must still do, one point
  each: check a machine's certificate before using its key; pass the
  identity you expect when recovering from shares; give every protocol
  message its own signing purpose; get keys from a `SharedSecret` with
  `derive_key`; trust capabilities only from a verified certificate;
  accept version 2 DIDs only for migration; there is no forward secrecy,
  and ZID is not a session protocol; the final binary chooses the
  `getrandom` backend. ZID "uses the CNSA 2.0 algorithms for signatures
  and key establishment", with two caveats (the v2 DIDs read for migration
  are SHA3-256; the implementations are not validated), and does not
  claim to comply with CNSA 2.0.
- **Classical public-key crates are banned.** `deny.toml` denies 52 crates
  by name: elliptic curves, RSA, DSA and their big-integer crates,
  libraries and TLS stacks that bundle them, classical hybrids, and the
  round-3 Kyber and Dilithium drafts. None is in the tree; the ban keeps
  one from arriving unnoticed.
- **`ml-dsa` and `ml-kem` are an accepted, stated risk.** Both are
  unaudited and pre-1.0, and have shipped security fixes without RustSec
  advisories. The pins do not change (they are the newest); the comments on
  them now name the real safe floors (`ml-dsa` 0.1.2, `ml-kem` 0.3.3 and
  0.3.4).

### Dependencies

- **hkdf 0.13, sha2 0.11, sha3 0.12 (proposal 10).** ZID now uses the
  same `digest` 0.11 generation as `ml-dsa` and `ml-kem`. sha2 is locked
  at 0.11.0: 0.11.1 and later declare Rust 1.88, above ZID's 1.87, and
  `resolver = "3"` (new in `Cargo.toml`) keeps `cargo update` from moving
  past it. The requirement `sha2 = "0.11.0"` lets a downstream build on
  Rust 1.88 or later take 0.11.3, which fixed AArch64 and RISC-V backend
  issues. The hold is lifted when ZID's MSRV reaches 1.88. Every
  known-answer value is unchanged.
- **Removed:** `shamir-vault`, `rand_core` 0.6 (it was the Shamir RNG
  type) and the rand 0.8 dev-dependency. No rand 0.8 or `getrandom` 0.2 is
  left in the tree. The shipped build has one version of every crate
  (`cargo tree -d`); only proptest, in the tests, adds `rand_core` 0.9 and
  `getrandom` 0.3. `BSD-2-Clause` and `Apache-2.0 WITH LLVM-exception` are
  no longer needed and left the `deny.toml` allow list.
- **Version floors.** A project that depends on ZID resolves against
  `Cargo.toml`, not ZID's lock file, and the 0.4.0 minimums (`sha3 =
  "0.10"`, `zeroize = "1"`, `serde = "1"`) allowed releases with RustSec
  advisories and did not build. Now every direct dependency names the
  version in `Cargo.lock` (which also puts `serde` past 1.0.172 to
  1.0.183, whose `serde_derive` shipped a precompiled binary), and two
  crates that only ZID's dependencies name get a floor-only dependency,
  declared but not used by ZID's code: `num-traits` 0.2.19, because
  `ml-dsa` does not compile with 0.2.0, and `zeroize_derive` 1.4.3,
  because 1.3 fails builds that deny warnings. A dev-dependency floor on
  rand 0.9.5 (proptest's rand) keeps the tests off RUSTSEC-2026-0097. Both
  `-Z minimal-versions` and `-Z direct-minimal-versions` resolutions have
  no RustSec advisory and pass the tests on stable and 1.87.0; the check
  is in `docs/security-review-post-quantum.md`. If you depend on ZID,
  `cargo update` may raise some versions in your lock file.
- **Dependency policy.** New `deny.toml` for `cargo deny --all-features
  check`: permissive licenses only (MIT, Apache-2.0, BSD-3-Clause,
  Unicode-3.0), crates.io as the only source, no wildcard versions on
  registry dependencies, the classical-crate ban above, and no advisory
  ignores. Duplicate crate versions are warnings, not errors. `cargo audit`
  and `cargo deny` both pass.

### the-grid

- **Ported up to grid `3bee265`.** Instead of copying the grid's
  `crates/zid` over this repo, its changes are now ported by hand (see
  `docs/the-grid-differences.md`). Since `42336fa`, the commit 0.4.0
  matched, the grid changed `crates/zid` once: `1f5477e` takes
  `rust-version` from the grid workspace (1.93). Not taken: ZID is a
  standalone crate with an MSRV of 1.87. No source or test change was
  pending.

## 0.4.0

ZID now tracks the post-quantum-only ZID of the-grid instead of keeping the
hybrid crate. `src/` and `tests/` are copied unchanged from the-grid's
`crates/zid` at grid commit `ce78353`
(`ce78353d4f9cfbd8571f411b6209154c270d4091`, 2026-12-06), which matches its
last ZID change `42336fa`. See `docs/the-grid-differences.md`.

### Version

The-grid's crate calls itself 0.3.0, but this repo already released a
different, hybrid 0.3.0. To keep one version number per API, this release is
**0.4.0**. Otherwise `Cargo.toml` is the grid's manifest plus the empty
`[workspace]` table.

### Breaking changes

This release breaks every earlier version. Nothing made by 0.3 or earlier
can be decoded or verified by 0.4.0.

- **Zero-id compatibility is gone.** Derivation is HKDF-SHA-512 with
  `zid:v2:*` labels (`zid:v2:identity`, `zid:v2:machine`,
  `zid:v2:machine:sign`, `zid:v2:machine:kem`) instead of HKDF-SHA256 with
  the `cypher:*:v1` labels. **Keys derived from the same NeuralKey change**:
  every identity key, machine key, DID and fingerprint is new. Store the
  NeuralKey (or its Shamir shares) and re-derive. Shares themselves are
  unchanged.
- **Algorithms:** Ed25519, X25519, ML-DSA-65 and ML-KEM-768 are removed.
  Identity and machine keys sign with ML-DSA-87 only. Machine keys
  encapsulate with ML-KEM-1024 only. `ed25519-dalek` and `x25519-dalek` are
  no longer dependencies.
- **Signatures:** `HybridSignature` is replaced by `Signature`, encoded as
  `alg_id ‖ ML-DSA-87 signature` (4628 bytes) with `SignatureAlgorithm`.
  Identity keys, machine keys, `sign_with_shares` and the testkit return it.
- **Encapsulation:** `EncapBundle` is `alg_id ‖ ML-KEM-1024 ciphertext`
  (1569 bytes) with `KemAlgorithm`. `MachinePublicKey::encapsulate()` no
  longer takes a sender `MachineKeyPair`: key agreement is anonymous, and
  the X25519 sender authentication and HKDF combination are gone.
  `MachineKeyPair::decapsulate` takes only the bundle (no sender public
  key). `EncapBundle` has
  `new`, `algorithm` and `ciphertext`, and `EncapBundle::ENCODED_LEN` is
  removed.
- **Public key encodings:** `IdentityVerifyingKey` is `alg_id ‖ ML-DSA-87 vk`
  (2593 bytes) and `IDENTITY_VERIFYING_KEY_VERSION` is removed.
  `MachinePublicKey` is `version 1 ‖ ML-DSA-87 vk ‖ ML-KEM-1024 ek ‖ caps ‖
  epoch` (4173 bytes).
- **Key API:** `IdentitySigningKey::from_seeds(ed25519, ml_dsa)` becomes
  `from_seed(&[u8; 32])`. `MachineKeyPair::from_seeds` takes a 32-byte
  ML-DSA seed and a 64-byte ML-KEM seed (instead of four 32-byte seeds) and
  returns `Self` instead of `Result`. Removed:
  `IdentitySigningKey::ed25519_public_bytes`,
  `IdentityVerifyingKey::ed25519_bytes`, `MachinePublicKey::ed25519_bytes`
  and `x25519_bytes`, and `MachineKeyPair::ed25519_signing_key`.
- **DIDs:** `did:key` is replaced by `did:zid:` (base58 of a SHA3-256
  fingerprint of the ML-DSA-87 key). Removed: the `did` module,
  `ed25519_to_did_key`, `did_key_to_ed25519` and `verify_did_ed25519`.
  `IdentityBundle::did` and `IdentityInfo::did` now hold `did:zid:` strings.
- **NeuralKey:** `compute_commitment` and `verify_commitment` (BLAKE3) are
  removed.
- **Ids:** the `uuid` conversions for `IdentityId` and `MachineId` are
  removed.
- **Features:** `did`, `commitment`, `uuid` and `server` are removed. The
  features are `serde` and `shamir` (default) and `testkit`. `bs58`, `sha3`
  and `subtle` are now always used, and `blake3` and `uuid` are no longer
  dependencies. `rand_core` 0.6 is now only pulled in by `shamir`.
- **Errors:** `CryptoError` is no longer `#[non_exhaustive]`. Removed:
  `Ed25519VerifyFailed`, `MlDsaVerifyFailed`, `HybridVerifyFailed`,
  `MlKemDecapFailed`, `X25519ZeroSharedSecret`, `InvalidKeyLength`,
  `InvalidCiphertextLength`, `UnknownVersion` and `CommitmentMismatch`.
  Added: `SignatureVerifyFailed`, `UnknownAlgorithm { kind, id }` (also used
  for unknown versions), `InvalidLength { what, expected, got }` and
  `FingerprintMismatch`.
- **Constants:** `ML_DSA_65_VERIFYING_KEY_LEN` and
  `ML_KEM_768_ENCAPSULATION_KEY_LEN` are removed.
- **Docs:** the crate-level docs are the grid's and no longer include the
  README, so README examples are not run as doctests.

### Added

- `Fingerprint` (constant-time equality, `to_did`, `from_did`,
  `matches_did`) and `DID_PREFIX`.
- `fingerprint()` and `did()` on `IdentitySigningKey`,
  `IdentityVerifyingKey` and `MachinePublicKey`; `matches_did()` on
  `IdentityVerifyingKey`; `MachinePublicKey::signing_key()`.
- `SignatureAlgorithm`, `KemAlgorithm`, `ML_DSA_87_SIGNATURE_LEN`,
  `ML_DSA_87_VERIFYING_KEY_LEN`, `ML_KEM_1024_CIPHERTEXT_LEN` and
  `ML_KEM_1024_ENCAPSULATION_KEY_LEN`.

### Removed tests

- `tests/it/compat.rs` and its 0.2 known-answer vectors
  (`tests/it/fixtures/kat_v0_2.txt`), and `tests/it/encodings.rs`. The tests
  are now the grid's: unit tests in each module and `tests/it/` for
  derivation, DIDs, encapsulation, shares and signatures.

### Security

- RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend), listed as a known
  issue in 0.3.0, no longer applies: no curve25519 crate is linked.
- ml-dsa `=0.1.2` (RUSTSEC-2025-0144 fix), ml-kem `=0.3.4`, hedged signing,
  OS-RNG NeuralKey generation, zeroization and strict decoding carry over
  from 0.3.0.

## 0.3.0

Syncs ZID with the ZID hardening done in the-grid (PQ hardening phase 3),
without the-grid's switch to post-quantum-only cryptography. See
`docs/the-grid-differences.md`.

### Compatibility

- **Derived keys are unchanged.** The same NeuralKey, identity id, machine id
  and epoch derive byte-identical Ed25519, X25519, ML-DSA-65 and ML-KEM-768
  keys. Signatures and encapsulation bundles made by 0.2 still verify and
  decapsulate, and tampered ciphertexts decapsulate to the same implicit-
  rejection secret. `tests/it/compat.rs` pins this with vectors generated by
  0.2.0.
- Wire formats of `HybridSignature` and `EncapBundle` are unchanged.

### Security

- ml-dsa 0.0.4 to `=0.1.2`, which fixes RUSTSEC-2025-0144 (a timing side
  channel in signing). ml-kem 0.2 to `=0.3.4`. Both are pinned exactly, as in
  the-grid.
- ML-DSA-65 signing is now hedged (randomized with OS randomness, empty
  context), as FIPS 204 recommends. Signatures are no longer reproducible;
  verification is unaffected.
- `NeuralKey::generate` draws from the OS RNG and rejects samples that fail
  `validate_entropy`, redrawing up to 4 times.
- Intermediate seeds, HKDF output, KEM secrets, Shamir shares and the
  recovered root secret held by ZID are zeroized, and secret key types no
  longer skip zeroization. Not covered: `shamir-vault` frees its internal
  polynomial buffers without wiping them, `ShamirShare::to_hex` returns a
  plain `String`, and a few by-value seed copies passed to the underlying
  crates live briefly on the stack.
- Decoders are strict: `HybridSignature::from_bytes` and
  `EncapBundle::from_bytes` require the exact length (trailing bytes used to
  be ignored), and the ML-DSA-65 component must be well formed.
  `ShamirShare::from_bytes` / `from_hex` reject a zero index and empty data.
  `MachineKeyCapabilities` deserialization rejects unknown bits instead of
  dropping them.
- `verify_did_ed25519` rejects small-order and non-canonical Ed25519 keys; a
  small-order key used to accept one forged signature for every message.
- The `commitment` feature compares in constant time with `subtle`.

### Added

- `IdentityVerifyingKey::{to_bytes, from_bytes, ENCODED_LEN, ml_dsa_bytes}`
  and `MachinePublicKey::{to_bytes, from_bytes, ENCODED_LEN}`: versioned,
  strictly decoded public key encodings (layouts in the README).
- `IDENTITY_VERIFYING_KEY_VERSION`, `MACHINE_PUBLIC_KEY_VERSION`,
  `ML_DSA_65_VERIFYING_KEY_LEN`, `ML_KEM_768_ENCAPSULATION_KEY_LEN`,
  `HybridSignature::ENCODED_LEN`, `EncapBundle::ENCODED_LEN`.
- `CryptoError::{RandomnessUnavailable, SigningFailed, InvalidEncoding, UnknownVersion}`.
- Serde support for `IdentityId` and `MachineId`; `Hash` for
  `MachineKeyCapabilities`; `PartialEq` for `IdentityVerifyingKey`,
  `MachinePublicKey` and `EncapBundle`; `Debug` for `IdentityBundle` and
  `IdentityInfo`.
- `keys::capabilities` module (`keys::machine::MachineKeyCapabilities` still
  works).

### Breaking changes

These follow the API the-grid chose for the same hardening.

- `NeuralKey::generate()` takes no RNG and returns `Result<NeuralKey, CryptoError>`.
- `NeuralKey::to_bytes()` returns `Zeroizing<[u8; 32]>`.
- `IdentitySigningKey::sign` and `MachineKeyPair::sign` return
  `Result<HybridSignature, CryptoError>`.
- `IdentitySigningKey::from_seeds` and `MachineKeyPair::from_seeds` take
  their seeds by reference (`&[u8; 32]`).
- `shamir_combine` returns `Zeroizing<[u8; 32]>`; `ShamirShare::to_bytes`
  returns `Zeroizing<Vec<u8>>`.
- `generate_identity` draws the NeuralKey from the OS RNG; its `rng` argument
  now only supplies the Shamir coefficients.
- `CryptoError` is `#[non_exhaustive]`. `CryptoError::MlKemDecapFailed` is no
  longer produced (ML-KEM decapsulation uses implicit rejection).
- Minimum supported Rust version is 1.87 (required by ml-dsa 0.1).

### Build

- The crate declares an empty `[workspace]` so it builds when checked out
  inside another Cargo workspace.
- Integration tests live in one binary under `tests/it/`. README examples run
  as doctests.

### Known issues

- RUSTSEC-2026-0620 (curve25519-dalek 4.1.3, via ed25519-dalek and
  x25519-dalek) affects only the AVX-512 backend, which 4.x enables only on
  nightly with `--cfg curve25519_dalek_backend="unstable_avx512"`. The fix is
  in curve25519-dalek 5.1, which needs a major ed25519-dalek upgrade; it is
  left for a later release.
