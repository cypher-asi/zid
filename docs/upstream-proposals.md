# Proposals for the-grid's `crates/zid`

Changes this repo proposes upstream, one per finding from the 0.4.0 sync
(see [`the-grid-differences.md`](the-grid-differences.md)). They are
written against the-grid commit `ce78353`, where `crates/zid` last changed
in `42336fa`.

`src/` and `tests/it/` here are copies of the grid's, so none of this is
patched in this repo. Each change lands in the-grid first and arrives here
with the next re-sync.

## 1. Add known-answer vectors

**Problem.** No test in `crates/zid` compares an output with fixed bytes.
Every test derives keys and checks them against other values from the same
code (sign then verify, encapsulate then decapsulate, DID round trips).

**Why it matters.** A change to a derivation label (`zid:v2:*`), the HKDF
hash, a seed length, the epoch byte order, the fingerprint label or the DID
encoding passes every test while silently changing every user's identity
keys, machine keys and DIDs. The same goes for an `ml-dsa` or `ml-kem`
upgrade that changes key expansion. Users only find out when their stored
NeuralKey or shares no longer produce their published DID.

**Suggested change.** Port this repo's `tests/known_answers.rs` and
`tests/vectors/` into `crates/zid/tests/it/` as a starting point. They use a
fixed root key, identity id, machine id, a non-palindromic epoch and fixed
capabilities, and pin:

- the four HKDF-SHA-512 seeds, also recomputed independently from the
  documented labels, so a failure says which layer moved;
- the identity verifying key and machine public key encodings, both
  fingerprints and both `did:zid:` DIDs;
- ML-KEM-1024 decapsulation of a fixed (deterministically encapsulated)
  ciphertext, and the implicit-rejection secret of a tampered one;
- stored identity and machine signatures that must keep verifying (signing
  is hedged, so only verification can be pinned);
- stored 2-of-3 Shamir shares that must recombine to the root key and
  derive the pinned keys;
- wire constants, capability bits and strict-decoder rejections.

The vectors were recorded from `ce78353` and pass against it unchanged.
Keep the rule from their header in the grid too: a mismatch is a
compatibility break; fix the code or add a new derivation version, never
regenerate the vectors.

## 2. Bump the crate version to 0.4.0

**Problem.** `crates/zid/Cargo.toml` says `version = "0.3.0"`. This repo
released a different zid 0.3.0 earlier: a hybrid crate (Ed25519 +
ML-DSA-65, X25519 + ML-KEM-768) with other keys and wire formats.

**Why it matters.** Two incompatible APIs share one version number. Error
reports, lock files and `cargo tree` output that say "zid 0.3.0" are
ambiguous, and publishing the grid's crate as 0.3.0 would be refused or
would collide. This repo already ships the grid's code as 0.4.0.

**Suggested change.** Set `version = "0.4.0"` in `crates/zid/Cargo.toml`
(and in any grid crate that pins zid by version). From then on both repos
use the same number, and the next breaking change is 0.5.0 in both.

## 3. Mark `CryptoError` as `#[non_exhaustive]`

**Problem.** `CryptoError` in `src/error.rs` is a plain public enum. zid
0.3.0 in this repo had `#[non_exhaustive]`; the grid's fork dropped it.

**Why it matters.** Any downstream `match` on `CryptoError` without a
wildcard arm breaks when a variant is added, so every new error (a new
algorithm, a new length check) is a semver-breaking release. Crypto error
enums grow often.

**Suggested change.** Add `#[non_exhaustive]` to `CryptoError` now, while
the crate is being bumped to 0.4.0 anyway (adding it is itself breaking
once, then never again). Grid code that matches on it exhaustively needs a
`_ =>` arm.

## 4. Rename `MachinePublicKey::signing_key()`

**Problem.** `MachinePublicKey::signing_key()` returns an
`IdentityVerifyingKey`: the public ML-DSA-87 verifying key of the machine.

**Why it matters.** "Signing key" means the secret key everywhere else in
the crate (`IdentitySigningKey`, `derive_identity_signing_key`). A reader
of `pk.signing_key()` can reasonably think a secret is being handled, or
look for the verifying key under another name and not find it.

**Suggested change.** Add `MachinePublicKey::verifying_key()` with the same
body, mark `signing_key()` as
`#[deprecated(note = "use verifying_key()")]`, and remove it in the next
breaking release. Update the callers in `src/keys/machine.rs` and
`tests/it/` (and this repo's `tests/known_answers.rs` on the next sync).

## 5. Compile the README example

**Problem.** The grid's crate README has a Rust example, but the crate has
no doctests and no test that builds it. The crate-level docs in
`src/lib.rs` do not include the README.

**Why it matters.** The API changed completely in the PQ-only fork
(signatures, encapsulation, DIDs). An example that no longer compiles is
the first thing a new user copies.

**Suggested change.** Either add `#![doc = include_str!("../README.md")]`
to `src/lib.rs` so the examples run as doctests (with hidden
`# Ok::<(), zid::CryptoError>(())` lines), or add a test like this repo's
`tests/readme.rs`: each `rust` block copied into a test, plus a test that
extracts the README's `rust` blocks and fails if one is missing from the
test file or the block count changes. The second keeps `src/lib.rs` docs
independent of the README.

## 6. One RNG stack for Shamir, and rand at least 0.8.6

**Problem.** ml-dsa and ml-kem use `rand_core` 0.10, and zid gets OS
randomness through `getrandom` 0.4. The `shamir` feature (on by default)
adds `shamir-vault` 1.3, which depends on `rand = "0.8.5"`, so zid also
pulls in `rand_core` 0.6: `shamir_split` takes a `rand_core` 0.6
`&mut dyn RngCore` and `generate_identity` takes a `rand_core` 0.6
`RngCore + CryptoRng`. Nothing raises the floor of that rand 0.8. This
repo's lock file now pins 0.8.6 by hand (`cargo update -p rand@0.8.5
--precise 0.8.6`), but `Cargo.toml` still sets no floor, so a downstream
lock file can still resolve 0.8.5.

**Why it matters.** Callers need two RNG stacks (a rand 0.8 RNG for Shamir
next to the rand_core 0.10 world of the rest of the crate), which is easy
to get wrong and doubles the RNG code in the build. And rand below 0.8.6 is
affected by RUSTSEC-2026-0097, so a default zid build can link a flagged
rand through `shamir-vault`.

**Suggested change.**

- Now: make every build use rand 0.8.6 or later. In the grid, run
  `cargo update -p rand@0.8.5 --precise 0.8.6` and keep `cargo deny` /
  `cargo audit` failing on the advisory. In `crates/zid/Cargo.toml`, add a
  floor that also protects downstream lock files, for example an optional
  `rand = { version = "0.8.6", default-features = false, optional = true }`
  enabled by the `shamir` feature, with a comment naming the advisory.
- Later: take a `rand_core` 0.10 RNG in the Shamir API (or draw from the OS
  RNG inside zid, as `NeuralKey::generate` does), either by implementing
  the GF(256) split in zid or by moving to a sharing crate on `rand_core`
  0.10. This is breaking for `shamir_split` and `generate_identity`, so do
  it with the next breaking release. Existing shares stay valid as long as
  the share format (`index ‖ data`) and field arithmetic are kept, which
  this repo's stored-share known-answer test checks.
