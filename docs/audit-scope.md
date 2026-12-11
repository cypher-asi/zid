# Scope for an independent audit of ZID

ZID has been reviewed by the people and tools that wrote it
([`security-review-post-quantum.md`](security-review-post-quantum.md)).
Nobody outside has read it, and its two post-quantum dependencies,
`ml-dsa` and `ml-kem`, say of themselves that they are unaudited. This
page says what an outside audit should cover, in order of importance,
and what it can leave out. It is a request, not a result: no audit has
been commissioned.

## What to audit

The 0.9.0 release on `main`. Its code under `src/` is that of the 0.8.0
release commit (`zid 0.8.0: README, CHANGELOG, review record, version`)
with one comment changed, the decoder of ZID 0.4.0 shares removed from
`src/sharing/shamir.rs`, a `testkit` constructor for shares added, and
the `SERVICE_ACCESS` alias removed. About 7,000
lines of Rust in `src/`, unit tests included, with
`#![forbid(unsafe_code)]`. One target has been examined in compiled
form: `x86_64-unknown-linux-gnu`, rustc 1.90.0, release profile.

## In scope, most important first

### 1. The HPKE construction (`src/ops/hpke.rs`, 1,414 lines)

ZID implements RFC 9180 itself, because the HPKE libraries available
bring elliptic curves with them. One suite: ML-KEM-1024 (KEM id
`0x0042`, draft-ietf-hpke-pq), HKDF-SHA384, AES-256-GCM, base mode,
single-shot.

- Is the key schedule RFC 9180's, byte for byte? It passes the
  Wycheproof HPKE vectors for this suite and the test vector of
  draft-ietf-hpke-pq (appendix A.3); is that enough to rely on?
- The `info` ZID builds (label, recipient fingerprint, context): does
  it bind an envelope to one machine key and one purpose, and keep
  `seal` and `export` apart?
- **The signed envelope is ZID's own design** and has no standard to
  check against. ML-KEM has no authenticated HPKE mode, so the sender
  signs with ML-DSA-87; both fingerprints and a random message id go
  into `info`, and the signature covers the whole envelope. Questions:
  can a third party re-sign, re-address or re-wrap an envelope so that
  it opens as theirs or for someone else? Is checking the signature
  before decapsulating the right order? What does a recipient learn
  that it should not? Is there a known construction this should be
  replaced by?
- One AEAD nonce per key (sequence number 0): can any call path use a
  key twice?
- Handling of the secrets: what is wiped, what a dependency keeps on
  the stack, and whether the README says so correctly.

### 2. Machine certificates, version 2 (`src/keys/certificate.rs`, 648 lines)

- The signed encoding: is it unambiguous, and is anything a verifier
  relies on left outside the signature?
- `verify` takes expectations (keys, ids, lowest epoch and serial, time,
  capabilities) and checks them in a documented order after the
  signature. Can a certificate that should be refused pass? Does the
  order of the checks leak anything to someone probing?
- ZID keeps no revocation list; a verifier retires certificates by
  raising the lowest epoch or serial it accepts. Is that workable, and
  is it described well enough for a caller to get right?

### 3. Shamir secret sharing (`src/sharing/`, about 1,470 lines)

Written for ZID, to replace the `shamir-vault` crate: GF(2^8)
arithmetic, split, combine, the share encoding and a hex codec.

- Correctness of the field and of the interpolation. Every product of
  the field is tested against a second implementation; split and
  combine are tested by properties and by a fuzz target that compares
  them with a second implementation.
- Constant time on the secret, the coefficients and the share values.
  The x86_64 build was disassembled and timed (no difference found);
  other targets and compilers were not. `gf256::mul` relies on
  `black_box` to keep the compiler from turning masks into branches: is
  that sound, and what would be better?
- The checksum on a share catches damage, not tampering, and recovery
  checks the result against an expected identity fingerprint. Is that
  the right defence against a forged share?

### 4. Key derivation, fingerprints and signing contexts (`src/ops/derivation.rs`, `src/ops/context.rs`, `src/fingerprint.rs`, the rest of `src/keys/`, about 1,800 lines)

- Every key comes by HKDF-SHA-512 from one 32-byte root secret, with
  labels, ids and an epoch. Are the derivations separated from each other, and
  is anything derived twice under one label?
- The version 3 fingerprint (SHA-384 over length-prefixed fields, 49
  bytes) and the difference between an identity and a machine
  fingerprint.
- Signing contexts (`src/ops/context.rs`): can a signature made for one
  role or purpose verify for another?
- The entropy check on an imported root secret
  (`src/keys/neural.rs`): what it can and cannot catch.

### 5. How ZID uses `ml-dsa` and `ml-kem` (`src/ops/signing.rs`, `src/ops/encapsulation.rs`, about 720 lines)

ZID pins `ml-dsa` `=0.1.2` and `ml-kem` `=0.3.7` (RustCrypto, pre-1.0).
Both pass the NIST ACVP and Wycheproof vectors through ZID's wrappers.

- ZID calls two functions that the crates hide: `expanded_key()` with
  `sign_randomized` in `ml-dsa`, and `encapsulate_deterministic` in
  `ml-kem`, fed with ZID's own random bytes. Are these calls correct,
  and is the randomness handled as FIPS 203 and 204 require?
- Input validation at the boundary: encapsulation-key and ciphertext
  checks, signature and key decoding.
- **An audit of the two crates themselves is the larger job**, and the
  one that would change ZID's risk most. Their history is in
  [`dependency-ledger.md`](dependency-ledger.md): one advisory in
  `ml-dsa` (fixed), and timing fixes in `ml-kem` 0.3.3 to 0.3.7 and
  `ml-dsa` 0.1.2 that had none. If the budget allows one thing beyond
  ZID, it should be the constant-time behaviour of those two on the
  targets ZID will run on. ZID has read nothing inside them in
  compiled form.

## Out of scope

- The algorithms: ML-KEM, ML-DSA, AES-GCM, HKDF, SHA-2.
- The-grid and zauth, which use ZID. They pin older releases (0.5.0 and
  0.6.0) and have their own cryptography; the-grid's transport was read
  once against one proposal (see the review record), not audited.
- Forward secrecy, replay protection and revocation lists. ZID keeps no
  state and says so; these belong to the protocol that uses it.
- The `fuzz/` package's tool dependencies, which are in no build of ZID.

## What the auditor gets

- The review record, with every finding, how it was shown and where it
  went, and what was not checked.
- Known answers for every derivation and encoding
  (`tests/known_answers.rs`), 979 standard vectors
  (`tests/vectors/standard/`), 44 property tests, seven fuzz targets,
  a timing test for the Shamir code, and Miri runs of 78 unit tests.
- The dependency ledger: every crate in the lock file, why it is there,
  its advisory history, and the releases held back.

## What to ask for

- Findings with a severity and a way to reproduce each one.
- A statement of what was read and what was not, by file.
- For the constant-time questions: which targets and compilers the
  statement holds for.
- A second look after the fixes.
