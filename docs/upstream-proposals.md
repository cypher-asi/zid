# Proposals for the-grid's `crates/zid`

Changes this repo proposes upstream. Proposals 1 to 6 come from the 0.4.0
sync (see [`the-grid-differences.md`](the-grid-differences.md)); proposals
from 7 on come from the post-quantum security review (see
[`security-review-post-quantum.md`](security-review-post-quantum.md), which
names the finding behind each). They are written against the-grid commit
`ce78353`, where `crates/zid` last changed in `42336fa`.

`src/` and `tests/it/` here are copies of the grid's, so none of this is
patched in this repo. Each change lands in the-grid first and arrives here
with the next re-sync.

Numbers are stable: a proposal keeps its number, and new ones are appended.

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
`RngCore + CryptoRng`. Nothing in the grid's manifest raises the floor of
that rand 0.8.

**Why it matters.** Callers need two RNG stacks (a rand 0.8 RNG for Shamir
next to the rand_core 0.10 world of the rest of the crate), which is easy
to get wrong and doubles the RNG code in the build. And rand below 0.8.6 is
affected by RUSTSEC-2026-0097, so a default zid build can link a flagged
rand through `shamir-vault`.

**Status in this repo.** The floor is set here now: `Cargo.toml` has an
optional `rand = { version = "0.8.6", default-features = false }` enabled
by the `shamir` feature, and `Cargo.lock` resolves 0.8.6. A
`-Z minimal-versions` resolution of this repo no longer contains rand
0.8.5. The grid's manifest still needs the same line (proposal 9).

**Suggested change.**

- Now: make every build use rand 0.8.6 or later. In the grid, run
  `cargo update -p rand@0.8.5 --precise 0.8.6` and keep `cargo deny` /
  `cargo audit` failing on the advisory. In `crates/zid/Cargo.toml`, take
  the floor from this repo's manifest (proposal 9).
- Later: remove the second RNG stack. Proposal 8 (draw the coefficients
  from the OS RNG) removes it from zid's API, and proposal 7 (replace
  `shamir-vault`) removes rand 0.8 from the build. Both are breaking for
  `shamir_split` and `generate_identity`, so do them with the next breaking
  release. Existing shares stay valid as long as the share format and field
  arithmetic are kept, which this repo's stored-share known-answer test
  checks.

## 7. Replace `shamir-vault`

Review findings H1, N1, N2, N3, and the x = 0 finding of the code review.

**Problem.** The root secret (the NeuralKey) is split and recombined by
`shamir-vault`, called from `src/sharing/shamir.rs`. Read in the published
1.3.0 source (`src/lib.rs`; 1.3.1 differs only in its `thiserror` version):

- **Variable-time field arithmetic on secret bytes.** `mult` and `div`
  (lines 70-91) return early when an operand is 0 and otherwise index
  `LOG_TABLE` and `EXP_TABLE` by their operands. In `split` the operands are
  the secret bytes and the polynomial coefficients; in `combine` they are
  the share bytes and the secret being rebuilt.
- **Nothing is zeroized.** `split` keeps each byte's coefficients (the
  first is the secret byte) in a plain `Vec` (line 169). `combine` builds
  `y_samples` and the secret in plain `Vec`s (lines 205-209). zid wraps what
  it gets back in `Zeroizing`, but cannot reach the crate's own buffers.
- **`combine` accepts a share with x = 0** (lines 183-225 check only count,
  equal lengths and distinct x). Interpolating at 0 with a sample at x = 0
  returns that sample: every other Lagrange basis has the factor
  `(0 + 0) / (x_i + 0) = 0`. zid does not stop it, because
  `ShamirShare::from_bytes` checks only zid's own leading index byte, never
  the x-coordinate, which is the last byte. **Executed against zid 0.4.0
  for this proposal:** in a 2-of-3 identity, one honest share plus a forged
  share `09 ‖ a5…a5 (32 bytes) ‖ 00` makes `shamir_combine` return
  `a5…a5`, and `verify_shares` succeeds and returns the DID of that chosen
  key. One tampered share chooses the root key.
- **Share length is not checked when a share is decoded.** `from_bytes`
  accepts any length from 2 bytes up. A wrong length is only caught later:
  `shamir-vault` rejects mixed lengths, and zid rejects a result that is
  not 32 bytes (executed: two 20-byte shares fail with "expected 32 bytes,
  got 18"). So this one is a late, indirect check, not a hole.
- **Panics.** `div` and `eval_polynomial` contain `panic!` for a zero
  divisor and for x = 0 (lines 82, 95), and `interpolate_polynomial` for
  mismatched lengths (line 107). No path from zid's API to them was found
  (duplicate x is rejected first), but none was proven absent.
- **Biased shuffle.** x-coordinates are shuffled with
  `rng.next_u32() % (i + 1)` (line 135). Not a security problem, since
  x-coordinates are public, but it shows the level of care.
- **The crate itself.** One owner on crates.io, 2,389 downloads in total,
  no reverse dependencies (crates.io, 2026-12-06), no audit, and no licence
  file in the package (its `Cargo.toml` declares MIT, so `cargo deny`
  passes).

The reviewer checked the two tables and found them correct for all 65,536
products, so the arithmetic gives right answers. The problem is how it
computes them and what it accepts.

**Why it matters.** This is the code that touches the one secret every zid
key is derived from. A timing or cache side channel on `split` or `combine`
is suspected, not demonstrated: nobody measured it. The x = 0 forgery is
demonstrated. Whoever can alter one stored or transmitted share (a
custodian, a backup, a UI that pastes hex) decides which identity is
"recovered", and the caller gets a valid-looking `IdentityInfo` for it
unless it compares the DID with one it already trusts.

**Suggested change.** Implement the GF(256) split and combine in
`crates/zid` (about a hundred lines), or move to a vetted crate that meets
the same requirements:

1. Constant-time field arithmetic: no table indexed by a secret, no branch
   or early return on a secret. Multiplication by shift-and-xor with masks
   over the same polynomial, inversion by exponentiation.
2. Coefficients, intermediate samples and the rebuilt secret are zeroized
   on every path, including errors.
3. No `panic!`, indexing or slicing that can fail on outside data;
   everything returns `CryptoError`.
4. Strict decoding in `ShamirShare::from_bytes`: exactly 34 bytes (index,
   32 data bytes, x-coordinate), index not 0, **x-coordinate not 0**.
   `combine` rejects duplicate x and fewer than two shares, as today.
5. The same share format and field (x-coordinate as the last byte, the same
   reduction polynomial), so existing shares keep working. This repo's
   stored-share known-answer test (`tests/known_answers.rs`) must pass
   unchanged.
6. Tests: the forged x = 0 share and wrong lengths are rejected, and a
   check of the multiplication against a simple reference for all 65,536
   products.

Rejecting x = 0 does not make shares authenticated: with enough valid-looking
shares a tampered one still changes the result. That is the code review's
subject (an expected DID in the shares API) and gets its own proposal.

## 8. Draw the Shamir coefficients from the OS RNG

Review finding H2.

**Problem.** The randomness that hides the root key inside the shares comes
from the caller. `shamir::split` (`src/sharing/shamir.rs:68-73`, exported
as `shamir_split`) takes `rng: &mut dyn RngCore` from `rand_core` 0.6, with
no `CryptoRng` bound, so it accepts any generator, including a seeded or
counting one. `generate_identity` (`src/sharing/shares_api.rs:47-52`) does
require `RngCore + CryptoRng`, and passes its RNG on to `split`. The
NeuralKey itself is not affected: `NeuralKey::generate` draws it from
`getrandom` with entropy checks.

`rand` 0.8 is compiled with no features in a normal zid build, so that RNG
stack has no OS generator of its own: the caller has to bring one from
another crate (the tests use `rand::thread_rng()` from the dev-dependency).

**Why it matters.** Shamir's guarantee, that fewer than `threshold` shares
say nothing about the secret, holds only if the coefficients are uniformly
random and secret. If an attacker can predict them (a non-cryptographic
RNG, a fixed seed, a test RNG left in production), one share is enough to
solve for the root key. Nothing detects this: the shares look normal and
recombine correctly. `CryptoRng` on `generate_identity` is only a marker
trait; it narrows the mistake but does not rule out a seeded ChaCha.

**Suggested change.** Draw the coefficients inside zid from `getrandom`
0.4, as `NeuralKey::generate`, signing and encapsulation already do, and
drop the `rng` parameter from `shamir_split` and `generate_identity`. A
failure becomes `CryptoError` ("randomness unavailable"), as elsewhere.
Deterministic splitting for tests goes behind the `testkit` feature, like
the seed-based key derivation.

This is breaking for both functions, so it goes with the next breaking
release, together with proposal 7. It also removes `rand_core` 0.6 from
zid's public API, and with proposal 7 it removes `rand` 0.8, `rand_core`
0.6 and `getrandom` 0.2 from the tree.

## 9. Carry the dependency floors in the grid's manifest

Review findings M3 and L1.

**Problem.** `crates/zid/Cargo.toml` names loose minimums (`sha3 = "0.10"`,
`zeroize = "1"`, `serde = "1"`, `getrandom = "0.4"`), and nothing covers
the crates only its dependencies name. Reproduced on this repo at
`b6d1803`, whose manifest was the grid's:

- `cargo generate-lockfile -Z minimal-versions` gave a lock file that
  `cargo audit` flags three times: `rand` 0.8.5 (RUSTSEC-2026-0097, through
  `shamir-vault`), `keccak` 0.1.0 (RUSTSEC-2026-0012, through `sha3` 0.10)
  and `anyhow` 1.0.72 (RUSTSEC-2026-0190, in the lock file through
  `getrandom` 0.4.0's WASI dependencies, not compiled). It did not build:
  `ml-dsa` 0.1.2 fails with `num-traits` 0.2.0.
- `cargo generate-lockfile -Z direct-minimal-versions` did not resolve at
  all: `zeroize = "1"` selects 1.0.0, which has no `derive` feature.
- `serde = "1"` allows 1.0.172 to 1.0.183, whose `serde_derive` ships a
  precompiled `x86_64-unknown-linux-gnu` binary in the package (checked in
  the published 1.0.172 and 1.0.183; 1.0.171 and 1.0.184 have none).
- The comment on the `ml-dsa` pin names only RUSTSEC-2025-0144, which
  suggests any version from 0.1.0-rc.3 is safe. The `ml-dsa` 0.1.2
  changelog lists "Fixed constant time issues" under Security, and
  `ml-kem` 0.3.3 "Eliminate secret-dependent CBD table lookups"; neither
  has a RustSec advisory.

**Why it matters.** The grid's own lock file hides this, but the manifest
is what a consumer of the crate resolves against, and it is what this repo
copies. The declared minimums were never built, and some are known bad.

**Suggested change.** Take this repo's `[dependencies]` section as it is:

- every direct dependency's floor at the version in the lock file;
- the floor-only dependencies `rand` 0.8.6 (optional, under `shamir`),
  `keccak` 0.1.6, `num-traits` 0.2.19 and `zeroize_derive` 1.4.3, each with
  its comment;
- `shamir-vault` 1.3.1 (it moves to `thiserror` 2 and changes nothing else,
  which removes the duplicate `thiserror` and `thiserror-impl`);
- the corrected comments on the `ml-dsa` and `ml-kem` pins.

Add the two minimal-versions checks from
[`security-review-post-quantum.md`](security-review-post-quantum.md) to the
grid's CI for this crate. After that, the re-sync diff of `Cargo.toml` is
again only `version` and `[workspace]`.

## 10. Move to `hkdf` 0.13 and `sha2` 0.11

Review finding L3.

**Problem.** `ml-dsa` and `ml-kem` are on the new RustCrypto generation
(`digest` 0.11, `sha3` 0.12, `rand_core` 0.10), while zid's own hashing
uses the old one (`hkdf` 0.12, `sha2` 0.10, `sha3` 0.10 on `digest` 0.10).
With the Shamir stack this compiles seven crates twice: `cpufeatures`,
`crypto-common`, `digest`, `getrandom`, `keccak`, `rand_core` and `sha3`.

**Why it matters.** Two copies of the hash and RNG plumbing mean twice the
code to watch for advisories, and the `keccak` 0.1 line needs a floor of
its own (RUSTSEC-2026-0012, proposal 9). It is not a vulnerability.

**Suggested change.** Move `crates/zid` to `hkdf` 0.13, `sha2` 0.11 and
`sha3` 0.12 (all three are published; `hkdf` 0.13.0 depends on `hmac` 0.13
and `sha2` 0.11). That leaves `cpufeatures`,
`crypto-common`, `digest`, `keccak` and `sha3` once; `getrandom` and
`rand_core` follow with proposals 7 and 8. The outputs must not change:
HKDF-SHA-512 and SHA3-256 are fixed functions, and every vector in this
repo's `tests/known_answers.rs` has to pass unchanged. Then drop the
`keccak` floor-only dependency.
