# Changelog

## Unreleased

Part of the 0.5.0 API break (the version number moves when the release is
cut). zid now diverges from the-grid: `src/` and `tests/it/` are no longer
the grid's copy, and the security review's proposals land here as code.
No key changes: the same root key derives the same keys, every 0.4.0
known-answer value and vector is unchanged, and 0.4.0 Shamir shares still
decode. DIDs and the machine public key encoding do change (proposal 11,
below): zid now issues version 3 DIDs and writes `MachinePublicKey`
version 2, and reads the 0.4.0 forms through explicitly named migration
APIs until 0.6.0. New shares from `shamir_split` use a new, checksummed
encoding (proposal 7, below). The shares API draws its coefficients from
the OS RNG and checks the identity it recovers (proposals 8 and 12), and
zid moves to hkdf 0.13, sha2 0.11 and sha3 0.12 (proposal 10) with no
change to any output.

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
  refuses a suffix over 67 characters before decoding (was 44). A v2 and
  a v3 fingerprint are never equal.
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
- **`MachinePublicKey::signing_key()` is removed**, with no replacement.
- **Capabilities are enforced (proposal 15, code L3).**
  `MachineKeyPair::sign` fails without `SIGN` and `decapsulate` without
  `ENCRYPT`, with the new `CryptoError::CapabilityDenied`. This guards the
  key's holder against mistakes; a verifier must not rely on the flags in
  a key it was handed. `MachineKeyPair::from_seeds` needs the `testkit`
  feature.
- **`CryptoError` is `#[non_exhaustive]` (proposal 3).** New variants:
  `InvalidSigningContext`, `InvalidKeyDerivation`, `CapabilityDenied`.
  `InsufficientEntropy` holds a `&'static str` instead of a `String`.
- **Secrets by reference (proposal 16, code L5).** `NeuralKey::from_bytes`
  and `testkit::derive_identity_signing_key_from_seed` /
  `derive_machine_keypair_from_seed` take `&[u8; 32]`.
- **`SharedSecret::as_bytes` is deprecated** in favour of `derive_key` or,
  for the raw KEM output, `expose_raw`.
- **No RNG parameter in the Shamir API (proposal 8; dependency H2, code
  M3).** `shamir_split(secret, total, threshold)` and
  `generate_identity(threshold, total, identity_id)` draw the polynomial
  coefficients from the OS RNG (`getrandom`), like the root key. A failing
  OS RNG is `CryptoError::RandomnessUnavailable` (it was
  `ShamirSplitFailed`). `rand_core` 0.6 is no longer in zid's API or
  build; callers no longer need a rand 0.8 RNG.
- **Recovery from shares requires the expected identity (proposal 12,
  code H2).** `verify_shares(shares, identity_id, expected)`,
  `sign_with_shares(shares, identity_id, expected, ctx, msg)` and
  `derive_machine_keypair_from_shares(shares, identity_id, expected,
  machine_id, epoch, capabilities)` take `expected: &Fingerprint` and fail
  with `CryptoError::FingerprintMismatch` before the recovered key signs
  or derives anything when the shares give another identity (wrong,
  damaged or too few shares). `expected` is the identity's v3
  fingerprint, or the v2 one for a DID stored by zid 0.4.0, accepted until
  0.6.0 (compared with `fingerprint_v2()`); a machine fingerprint never
  matches. Pass `Fingerprint::from_did(&bundle.did)?`.
- **`ShamirShare` is no longer `Clone`, and `to_hex` returns
  `Zeroizing<String>`** (the API part of proposal 7, code L5). Copy a
  share with `ShamirShare::from_bytes(&share.to_bytes())`.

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
- New public items: `SigningContext`, `SigningRole`,
  `SIGNING_CONTEXT_PREFIX`, `MAX_SIGNING_CONTEXT_LEN`,
  `KEM_DERIVE_KEY_LABEL`, `MIN_DERIVED_KEY_LEN`, `MAX_DERIVED_KEY_LEN`,
  `MAX_DERIVE_KEY_PURPOSE_LEN`, `SharedSecret::expose_raw`,
  `IdentityVerifyingKey::verify_legacy`, `MachinePublicKey::verify_legacy`.
- **Known-answer vectors for 0.5.0**, added next to the 0.4.0 ones, which
  are unchanged: signatures under `zid:v3:identity:known-answer` and
  `zid:v3:machine:known-answer` (`tests/vectors/*_signature_ctx.hex`, also
  checked with `ml-dsa` directly and the literal context bytes) and a
  `derive_key` value for the fixed ciphertext, also recomputed from the
  documented layout. The 0.4.0 signatures are checked with `verify_legacy`
  and with `ml-dsa` and an empty context.
- **`MachineCertificate` (proposal 11, code H1).** The identity key's
  signed statement about a machine key: `1 ‖ lp(identity fingerprint) ‖
  identity_id ‖ machine_id ‖ epoch (u64 BE) ‖ capabilities (u32 BE) ‖
  lp(machine fingerprint) ‖ lp(signature)`, 4783 bytes, signed under
  `zid:v3:identity:machine-cert` over every byte before the signature.
  `MachineCertificate::issue` is its own function (derivation does not
  return a certificate); `verify` takes the identity verifying key and the
  machine public key and fails with `FingerprintMismatch` if either does
  not match, or `SignatureVerifyFailed`. Strict `from_bytes` accepts only
  v3 fingerprints inside. zid does not check that the certified key was
  derived with the stated epoch and capabilities: the identity vouches for
  what it signs.
- **Migration APIs, removed in 0.6.0.** `fingerprint_v2()` on
  `IdentityVerifyingKey`, `IdentitySigningKey` and `MachinePublicKey`
  computes the 0.4.0 fingerprint, to recognise a stored v2 DID.
  `MachinePublicKeyV1` reads the 4173-byte 0.4.0 encoding (`from_bytes`,
  `key()`, `into_key()`), with `claimed_capabilities()` and
  `claimed_epoch()` named for what they are: unauthenticated claims. It
  has no encoder.
- **`identity_from_shares(shares, identity_id)`** returns the identity
  the shares recover without checking it, for callers with nothing to
  compare with yet (what `verify_shares` did before).
- **`issue_machine_certificate_with_shares(shares, identity_id, expected,
  machine_key, machine_id, epoch, capabilities)`** issues a
  `MachineCertificate` with the identity key recovered from shares, after
  the same identity check. This closes the item proposal 11 left open.
- **`testkit::shamir_split_from_seed(secret, total, threshold, seed)`**
  (with `testkit` and `shamir`): a reproducible split for tests, its
  coefficients HKDF-SHA-512 of the seed with info
  `zid:testkit:shamir-coefficients:v1`. Never for real secrets.
- New public items: `FingerprintVersion`, `FINGERPRINT_VERSION` (3),
  `Fingerprint::LEN` (49) and `Fingerprint::V2_LEN` (32),
  `MACHINE_CERTIFICATE_VERSION` (1), `MACHINE_CERTIFICATE_PURPOSE`
  (`machine-cert`), `MachinePublicKey::matches_did`,
  `KemAlgorithm::encapsulation_key_len`.
- **Known-answer vectors for v3**, next to the 0.4.0 ones: v3 identity and
  machine fingerprints and DIDs (also recomputed independently with
  `sha2::Sha384` from the documented layout),
  `tests/vectors/machine_public_key_v2.hex`, and a stored
  `tests/vectors/machine_certificate.hex` that must verify. The 0.4.0
  fingerprints, DIDs and machine key encoding are read through
  `fingerprint_v2()` and `MachinePublicKeyV1`, with their values unchanged.

### Tests

- **Property tests.** `tests/properties/` checks zid's invariants with
  proptest (a new dev-dependency, held below 1.12 for the 1.87 MSRV, with
  its subprocess and tempfile features off; `serde_test` is added for serde
  round trips). Derivation separation: distinct root keys, identity ids,
  machine ids, epochs, swapped ids and roles give distinct keys and DIDs,
  and capabilities never change key material. Round trips and strict
  decoding for every public encoded type: DIDs (only canonical ones parse),
  identity verifying keys, machine public keys, signatures, encapsulation
  bundles, Shamir shares in bytes and hex, and the serde implementations.
  Shamir: every subset of at least the threshold, in any order, recovers
  the secret, `split` accepts exactly the valid parameters, and the shares
  API matches direct derivation. Runs use a fixed seed and write no
  regression files, so CI sees the same cases every time; set
  `PROPTEST_RNG_SEED` or `PROPTEST_CASES` to explore. Five tests for
  invariants that 0.4.0 breaks are `#[ignore]`d with their finding and
  proposal, and all fail today (`cargo test --test properties --
  --ignored`): `machine_did_covers_kem_key` (code H1, proposal 11),
  `share_with_x_zero_is_refused` and
  `corrupted_share_never_recovers_other_secret` (code H2, proposal 7),
  `recovery_never_yields_other_identity` (code H2, proposal 12) and
  `machine_did_differs_from_identity_did_of_same_key` (code M2, proposals
  11 and 13). Remove an `#[ignore]` when its fix ships. Review note N3 is
  closed.
- **Version 3 identifiers are tested.** `machine_did_covers_kem_key` and
  `machine_did_differs_from_identity_did_of_same_key` are no longer
  ignored and pass. A new property test checks that a certificate with a
  changed capability or epoch never verifies, and `tests/it/certificates.rs`
  covers issuing, verifying, wrong keys and strict decoding.
- **The share tests are switched on; no test is ignored any more.**
  `share_with_x_zero_is_refused`,
  `corrupted_share_never_recovers_other_secret` and
  `recovery_never_yields_other_identity` (code H2, proposals 7 and 12) run
  without `--ignored`; the last one passes the expected identity and also
  checks certificates issued from damaged shares. New tests: every
  checking function refuses a wrong expected identity (another identity's
  v3 or v2 fingerprint, the identity's own machine fingerprint, another
  identity id); the stored 0.4.0 shares are accepted with both the pinned
  v3 and v2 DIDs; a certificate issued from the stored shares verifies and
  matches the stored certificate in every byte before its hedged
  signature. The property tests split with
  `testkit::shamir_split_from_seed` instead of a seeded rand 0.8 `StdRng`.
  No known-answer value or vector changed.
- **README examples are compiled and run.** `tests/readme.rs` holds a test
  for each `rust` example in `README.md`, copied verbatim, and fails if an
  example in the README no longer matches its copy (or if the number of
  `rust` blocks changes). This replaces the README doctests that 0.4.0
  dropped. Change a README example and its test together.
- **Known-answer tests.** `tests/known_answers.rs` and `tests/vectors/` pin
  zid's outputs to bytes recorded once from zid 0.4.0 (grid `ce78353`, ml-dsa
  0.1.2, ml-kem 0.3.4) for a fixed root key, identity id, machine id, epoch
  and capabilities: the HKDF-SHA-512 seeds (also recomputed independently
  from the documented labels), the identity verifying key and machine public
  key encodings, fingerprints and `did:zid:` DIDs, ML-KEM-1024
  decapsulation of a fixed ciphertext and its implicit-rejection secret,
  stored identity and machine signatures, 2-of-3 Shamir shares recombining
  to the root key, and the wire constants and strict decoders. **A mismatch
  is a compatibility break**: fix the code, or add a new derivation version
  on purpose and keep the old one. Never regenerate the vectors to make the
  tests pass.

### Security

- **zid's own Shamir engine replaces `shamir-vault`** (proposal 7;
  dependency H1 and N1 to N3, code L8 and the share-format part of code
  H2 and L5). `src/sharing/gf256.rs` does GF(256) arithmetic in constant
  time (shift-and-xor with masks, inversion by a fixed exponent chain, no
  tables, no branches on secrets), in the same field, so existing shares
  keep working. Coefficients and the rebuilt secret are zeroized, and
  `combine` reads shares in place. Behaviour changes:
  - **A share with x-coordinate 0 is refused** when it is decoded and in
    `shamir_combine`. Before, one such forged share chose the recovered
    root key.
  - **Wrong lengths are refused early.** `ShamirShare::from_bytes` and
    `from_hex` accept exactly 34 bytes (a zid 0.4.0 share) or 38 bytes (a
    new share); before, any length from 2 bytes was accepted and refused
    only at recovery. `shamir_combine` also refuses more than 255 shares.
  - **New shares carry a version byte and a checksum.** `shamir_split`
    writes `0x01 ‖ x ‖ 32 bytes ‖ 4-byte SHA-512 checksum` (38 bytes, 76
    hex characters), so a mistyped or damaged share is refused when it is
    decoded. This catches accidents, not tampering (compare the DID, see
    proposal 12). zid 0.4.0 cannot read these shares; 0.4.0 shares still
    decode, and the stored-share known-answer test passes unchanged.
  - **The share number is the x-coordinate.** `shamir_split` numbers
    shares 1, 2, 3… and `index()` is the x-coordinate the mathematics
    uses. A 0.4.0 share keeps its old index, which recovery ignores.
  - Error messages for splitting and recovery changed; the error variants
    did not.

  The API part (no `Clone`, a zeroizing `to_hex`) and the RNG parameter
  (proposal 8) followed in the same release; see Breaking changes.
- **Shamir coefficients from the OS RNG, and recovery checks the identity
  (proposals 8 and 12; dependency H2, code H2 and M3).** A caller can no
  longer hand `shamir_split` a predictable RNG, with which one share
  revealed the root key. Wrong, damaged or too few shares, which recover
  another root key without an error, can no longer sign, derive machine
  keys or issue certificates: every such call compares the recovered
  identity with the expected one first. `identity_from_shares` is the only
  unchecked path, and says so. The README duties for both are replaced by
  one: pass an expected identity you already trust.
- **`Fingerprint::from_did` refuses a suffix over 44 characters before
  decoding it (proposal 16, code L6).** Base58 decoding is quadratic, and a
  one-million-character DID used to take 200 s to reject; it is now
  rejected at once. With v3 DIDs the bound is 67 characters, the longest
  49-byte value.
- **A machine is named and certified by its identity (proposal 11, code
  H1, M1 and M2).** A swapped KEM key now changes the machine's DID, a
  machine DID never equals an identity DID, new DIDs use SHA-384 instead
  of SHA3-256 (SHA3-256 stays only to compute and read v2 DIDs during
  migration), and capabilities, epoch and the machine's identity are
  authenticated by a `MachineCertificate`. The README duties and the
  review record say what is left: check the certificate, and accept v2
  DIDs only for migration.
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
- **Review record and README updated.** The status of code H1, M1, M2,
  L2 to L7 and N1 and dependency M1 and L2 in
  `docs/security-review-post-quantum.md`, a status line on proposals 3, 4,
  11 and 13 to 17 in `docs/upstream-proposals.md`, and the README Security
  duties for contexts, `derive_key`, capabilities, machine certificates
  and v2 DIDs.
- **README Security section.** What a caller must do with zid 0.4.0 today,
  one point each: authenticate the whole `MachinePublicKey` before
  encapsulating (its DID covers only the ML-DSA key); compare the identity
  recovered from shares with the expected DID (a bad or missing share gives
  a wrong key silently); put role and purpose in signed messages (no
  signing context); give `shamir_split` a cryptographic RNG; derive keys
  from a `SharedSecret` with a KDF bound to recipient and purpose
  (`decapsulate` succeeds on a wrong-key ciphertext); capabilities are not
  enforced; no forward secrecy, and zid is not a session protocol; the
  final binary chooses the `getrandom` backend. The CNSA 2.0 sentence is
  now: zid "uses the CNSA 2.0 algorithms for signatures and key
  establishment", with both caveats (SHA3-256 fingerprints; implementations
  not validated).
- **Post-quantum security review, code and design part.** Part 2 of
  `docs/security-review-post-quantum.md`: REV72's findings, each executed
  against zid 0.4.0 where it could be run, with severity and status;
  whether identity authentication is post-quantum end to end; algorithm
  foundations and replaceability; the CNSA 2.0 documents read, with their
  URLs, and what stayed unread. Corrections to the review: a wrong share
  length is refused, only late; a single share is refused, while two below
  the threshold give a wrong key; `Fingerprint::from_did` takes time
  quadratic in its input (a one-million-character DID took 200 s), which
  is worse than reported. Nothing in `src/` changed. The findings
  that need code are proposed to the-grid as proposals 11 to 20 in
  `docs/upstream-proposals.md` (M3 joins proposal 8, and M4, validation,
  is documented with an open question instead), and proposal 7 now also
  covers the share index, a share checksum and extra share copies. A table there says
  which proposals break DIDs, wire formats or the API; proposals 3, 8, 11,
  12, 13 and 15 should ship together in one breaking release.
- **Post-quantum security review, dependency part.** Recorded in
  `docs/security-review-post-quantum.md`: no classical public-key
  cryptography anywhere in the tree; each finding with its status; what was
  checked, by whom, and what nobody verified. **Two findings are open in
  the shipped crate**, because they are in code copied from the-grid: `shamir-vault`
  handles the root key in variable time, zeroizes nothing and accepts a
  forged share with x = 0 that chooses the recovered key (proposal 7), and
  `shamir_split` accepts a non-cryptographic RNG (proposal 8). Until they
  are fixed upstream, pass only an OS-seeded cryptographic RNG, and compare
  the DID from `verify_shares` with one you already trust.
- **Classical public-key crates are banned.** `deny.toml` denies 52 crates
  by name: elliptic curves, RSA, DSA and their big-integer crates,
  libraries and TLS stacks that bundle them, classical hybrids, and the
  round-3 Kyber and Dilithium drafts. None is in the tree; the ban keeps
  one from arriving unnoticed.
- **`ml-dsa` and `ml-kem` are an accepted, stated risk.** Both are
  unaudited and pre-1.0, and have shipped security fixes without RustSec
  advisories. The pins do not change (they are the newest); the comments on
  them now name the real safe floors (`ml-dsa` 0.1.2, `ml-kem` 0.3.3 and
  0.3.4). zid says it uses the CNSA 2.0 algorithms, not that it complies
  with CNSA 2.0 (see the README for the exact wording).

### Dependencies

- **hkdf 0.13, sha2 0.11, sha3 0.12 (proposal 10).** zid now uses the
  same `digest` 0.11 generation as `ml-dsa` and `ml-kem`. sha2 is locked
  at 0.11.0: 0.11.1 and later declare Rust 1.88, above zid's 1.87, and
  `resolver = "3"` (new in `Cargo.toml`) keeps `cargo update` from moving
  past it. The requirement `sha2 = "0.11.0"` lets a downstream build on
  Rust 1.88 or later take 0.11.3, which fixed AArch64 and RISC-V backend
  issues. Every known-answer value is unchanged.
- **Removed:** `rand_core` 0.6 (it was the Shamir RNG type), the rand 0.8
  dev-dependency, and the floor-only `keccak` (sha3 0.12 uses keccak 0.2,
  past RUSTSEC-2026-0012). No rand 0.8 is left in the tree. The rand 0.9.5
  dev-dependency floor stays under the name `rand`. The shipped build now
  has one version of every crate (`cargo tree -d`): the duplicates of
  `digest`, `crypto-common`, `block-buffer`, `cpufeatures`, `hmac`,
  `keccak`, `sha3`, `rand_core` and `getrandom` 0.2 are gone, and only
  proptest (tests) still adds `rand_core` 0.9 and `getrandom` 0.3.
  `Apache-2.0 WITH LLVM-exception` left the `deny.toml` allow list: only
  `wasi` 0.11 (through rand 0.8's `getrandom` 0.2) needed it.
- **`shamir-vault` and rand 0.8 removed from the shipped build.** With
  zid's own Shamir engine, `shamir-vault` and the floor-only `rand`
  dependency are gone from `Cargo.toml`, so no feature set builds rand 0.8
  or `getrandom` 0.2 any more. `rand_core` 0.6 and the rand 0.8
  dev-dependency went later, with proposal 8 (above). `BSD-2-Clause` left the `deny.toml` allow
  list, since no crate in the tree needs it now. A dev-dependency floor on
  rand 0.9.5 (proptest's rand) keeps the minimal-versions resolution off
  rand 0.9.0 (RUSTSEC-2026-0097, tests only).
- **Version floors.** A project that depends on zid resolves against
  `Cargo.toml`, not zid's lock file, and the old minimums (`sha3 = "0.10"`,
  `zeroize = "1"`, `serde = "1"`) allowed releases with RustSec advisories:
  a minimal-versions resolution contained rand 0.8.5 (RUSTSEC-2026-0097),
  keccak 0.1.0 (RUSTSEC-2026-0012) and anyhow 1.0.72 (RUSTSEC-2026-0190),
  and did not build. Now:
  - every direct dependency names the version in `Cargo.lock`. Those are
    the only versions this repo builds and tests, all bumps stay inside the
    same semver range, and one rule ("the floor is the locked version") is
    easier to keep than a floor argued per crate. It also puts `serde` past
    1.0.172 to 1.0.183, whose `serde_derive` shipped a precompiled binary;
  - four crates that only zid's dependencies name get a floor-only
    dependency, declared but not used by zid's code: `rand` 0.8.6
    (optional, with `shamir`) and `keccak` 0.1.6 for the advisories,
    `num-traits` 0.2.19 because `ml-dsa` does not compile with 0.2.0, and
    `zeroize_derive` 1.4.3 because 1.3 fails builds that deny warnings. A
    floor-only dependency is the only way a manifest can raise a transitive
    minimum without patching `src/`; none adds a crate or a feature to any
    build.

  Both `-Z minimal-versions` and `-Z direct-minimal-versions` resolutions
  now have no RustSec advisory and pass the tests on stable and 1.87.0. The
  check is in `docs/security-review-post-quantum.md`. If you depend on zid,
  `cargo update` may raise some versions in your lock file; no version in
  zid's own lock file changed except the next item.
- **shamir-vault 1.3.1.** It differs from 1.3.0 only in moving to
  `thiserror` 2 (the published sources were compared), which removes the
  duplicate `thiserror` and `thiserror-impl`. Shares and outputs are
  unchanged; the known-answer tests pass as they are.
- **rand 0.8.6 (RUSTSEC-2026-0097).** `Cargo.lock` resolves rand 0.8.6
  instead of 0.8.5, which is affected by RUSTSEC-2026-0097. rand reaches zid
  through `shamir-vault` (the default `shamir` feature) and the `rand`
  dev-dependency. `Cargo.toml` now sets the floor too (see above).
- **Dependency policy.** New `deny.toml` for `cargo deny --all-features
  check`: permissive licenses only (MIT, Apache-2.0, BSD-2/3-Clause,
  Unicode-3.0), crates.io as the only source, no wildcard versions on
  registry dependencies, and no advisory ignores. Duplicate crate versions
  from the RustCrypto `rand_core` / `digest` migration are warnings, not
  errors. `cargo audit` and `cargo deny` both pass.

## 0.4.0

zid now tracks the post-quantum-only ZID of the-grid instead of keeping the
hybrid crate. `src/` and `tests/` are copied unchanged from the-grid's
`crates/zid` at grid commit `ce78353`
(`ce78353d4f9cfbd8571f411b6209154c270d4091`, 2026-12-06), which matches its
last zid change `42336fa`. See `docs/the-grid-differences.md`.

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

Syncs zid with the ZID hardening done in the-grid (PQ hardening phase 3),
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
  recovered root secret held by zid are zeroized, and secret key types no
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
