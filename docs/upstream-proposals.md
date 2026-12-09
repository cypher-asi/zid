# Proposals for the-grid's `crates/zid`

Changes this repo proposes upstream. Proposals 1 to 6 come from the 0.4.0
sync (see [`the-grid-differences.md`](the-grid-differences.md)); proposals
from 7 on come from the post-quantum security review (see
[`security-review-post-quantum.md`](security-review-post-quantum.md), which
names the finding behind each). They are written against the-grid commit
`ce78353`, where `crates/zid` last changed in `42336fa`.

`src/` and `tests/it/` here were copies of the grid's in 0.4.0, so these
were written as changes for the-grid to make first. **Since then the user
decided that zid diverges from the-grid for now:** the proposals for zid's
code were implemented in this repo and released in zid 0.5.0, and each
proposal ends with its **Status**. They remain valid proposals for the
grid's copy, which has none of them yet.

Numbers are stable: a proposal keeps its number, and new ones are appended.

## Status in zid 0.5.0

Final statuses as released in zid 0.5.0. "For the-grid" means the grid's
copy still lacks the change: the grid's `crates/zid` has none of these
proposals as of grid `3bee265`, checked when 0.5.0 was cut (see
[`the-grid-differences.md`](the-grid-differences.md)).

| No. | Proposal | In zid 0.5.0 | For the-grid |
| --- | --- | --- | --- |
| 1 | Known-answer vectors | Done (`tests/known_answers.rs`, `tests/vectors/`; v3 vectors added) | Open |
| 2 | Version 0.4.0 | Done in 0.4.0; zid is now 0.5.0 | Open (the grid's crate says 0.3.0) |
| 3 | `#[non_exhaustive]` on `CryptoError` | Done | Open |
| 4 | Rename `signing_key()` | Done: removed, no replacement | Open |
| 5 | Compile the README example | Done (`tests/readme.rs`) | Open |
| 6 | One RNG stack, rand 0.8.6 | Done: no rand 0.8 or `rand_core` 0.6 left | Open |
| 7 | Replace `shamir-vault` | Done, all nine items | Open |
| 8 | Shamir coefficients from the OS RNG | Done | Open |
| 9 | Dependency floors | Done (this repo's manifest) | Open |
| 10 | `hkdf` 0.13, `sha2` 0.11 | Done; sha2 held at 0.11.0 until the MSRV is 1.88 | Open |
| 11 | Version 3 identifiers | Done; v2 read until 0.6.0 | Open |
| 12 | Expected identity for shares | Done; a v2 expected identity accepted until 0.6.0 | Open |
| 13 | Signing contexts | Done | Open |
| 14 | KDF helper for the shared secret | Done | Open |
| 15 | Enforce capabilities | Done | Open |
| 16 | Smaller hardening | Done | Open |
| 17 | Hidden and hazmat calls | Points 1 and 2 done; point 3 (two RustCrypto requests) written, not filed: needs a GitHub account | Open |
| 18 | Evaluate SLH-DSA | Record: option A kept (ML-DSA-87 only) | For the-grid to decide |
| 19 | Forward secrecy in the grid's protocol | Record: nothing to change in zid | Open |
| 20 | Key wrapping in the-grid | Record: nothing to change in zid | Open |

## What each proposal breaks

"DIDs" means an existing `did:zid:` string stops naming its key. "Wire"
means bytes written by 0.4.0 stop decoding, or new bytes do not decode in
0.4.0. "API" means code calling zid 0.4.0 has to change.

| No. | Proposal | DIDs | Wire | API |
| --- | --- | --- | --- | --- |
| 1 | Known-answer vectors | no | no | no |
| 2 | Version 0.4.0 | no | no | no (version number only) |
| 3 | `#[non_exhaustive]` on `CryptoError` | no | no | yes, once |
| 4 | Rename `signing_key()` | no | no | deprecation, then yes |
| 5 | Compile the README example | no | no | no |
| 6 | One RNG stack, rand 0.8.6 | no | no | the floor: no; the RNG change: see 8 |
| 7 | Replace `shamir-vault` | no | old shares keep working; shares with x = 0 or a wrong length are refused; the checksummed share is a new encoding | small (`ShamirShare`) |
| 8 | Shamir coefficients from the OS RNG | no | no | yes (`shamir_split`, `generate_identity`) |
| 9 | Dependency floors | no | no | no |
| 10 | `hkdf` 0.13, `sha2` 0.11 | no | no | no |
| 11 | Version 3 identifiers | **yes, once** | yes (`MachinePublicKey`; new certificate) | yes |
| 12 | Expected identity for shares | no | no | yes |
| 13 | Signing contexts | no | signature bytes keep their layout, but an empty-context signature no longer verifies by default | yes |
| 14 | KDF helper for the shared secret | no | no | additive, plus a deprecation |
| 15 | Enforce capabilities | no | no | behaviour (`sign`, `decapsulate`), `from_seeds` |
| 16 | Smaller hardening | no | no | small (`NeuralKey::from_bytes`, `to_hex`) |
| 17 | Hidden and hazmat APIs | no | no | no |
| 18 | Evaluate SLH-DSA | only if adopted: a second DID per identity | only if adopted | only if adopted |
| 19 | Forward secrecy in the grid's protocol | no | no zid change | no zid change |
| 20 | Key wrapping in the-grid | no | grid storage formats, not zid's | no zid change |

Proposals 3, 8, 11, 12, 13 and 15 break the API. Ship them in one breaking
release (0.5.0), so callers change once.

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

**Status: done in this repo.** In zid 0.5.0 the 0.4.0 vectors pass
unchanged (read through `fingerprint_v2()`, `MachinePublicKeyV1` and
`verify_legacy`), and v3 fingerprints and DIDs, the version 2 machine
public key, a machine certificate, signatures under signing contexts and a
`derive_key` value have vectors of their own. Still a proposal for
the-grid.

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

**Status: done in this repo** for 0.4.0. zid is now 0.5.0, with the
review's breaking changes; the grid's crate still says 0.3.0. If the grid
takes these proposals, its crate should become 0.5.0 too.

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

**Status.** Done in zid 0.5.0.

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

**Status.** In zid 0.5.0 `signing_key()` was removed outright, with no
replacement, as part of proposal 13 (the user's decision), so there is
nothing left to rename here. Proposal 11 adds nothing either: a machine
key verifies through `MachinePublicKey::verify` and gives its bytes
through `ml_dsa_bytes()`, and handing it out as an `IdentityVerifyingKey`
would be the role confusion of code M2.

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

**Status: done in this repo** with `tests/readme.rs` (the second option),
which compiles and runs every `rust` example of the README in zid 0.5.0.
Still a proposal for the-grid.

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

**Status: done in zid 0.5.0.** The floor was set here first: `Cargo.toml` had
an optional `rand = { version = "0.8.6", default-features = false }`
enabled by the `shamir` feature, and `Cargo.lock` resolved 0.8.6. A
`-Z minimal-versions` resolution of this repo no longer contains rand
0.8.5. The grid's manifest still needs the same line (proposal 9).
**The second RNG stack is gone here too:** proposal 7 removed rand 0.8
from the build and proposal 8 removed `rand_core` 0.6 from the API, so
this repo has no rand 0.8 or `rand_core` 0.6 left, not even in the tests.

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

**Status: done in zid 0.5.0** (the user decided that zid diverges from
the-grid for this), all nine items. The engine (items 1 to 8, and item 9
inside `combine`) came first; see "After proposal 7" in
[`security-review-post-quantum.md`](security-review-post-quantum.md#after-proposal-7).
The API part of item 9 landed with the shares API change for 0.5.0:
`ShamirShare` is no longer `Clone` (a copy is made through
`from_bytes(&share.to_bytes())`) and `to_hex` returns
`Zeroizing<String>`. `share_with_x_zero_is_refused` and
`corrupted_share_never_recovers_other_secret` are no longer ignored.
Still a proposal for the-grid.

Review findings: dependency H1, N1, N2 and N3; code H2 (the share format
part), L5 (the `shamir-vault` and share-copy items) and L8.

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

7. **One number per share, and it is the x-coordinate** (code L8). Today
   a share carries two: zid's index byte in front, which `split` sets to
   1, 2, 3… and nothing ever reads, and the x-coordinate at the end, which
   is what the mathematics uses. Executed against 0.4.0: in a 3-of-5 split
   the shares had `(index, x)` = (1, 149), (2, 21), (3, 83), (4, 116),
   (5, 227); changing a share's index from 1 to 200, and giving two shares
   the same index, both recovered the right identity. So the number a user
   sees ("share 3") identifies nothing and protects nothing. For new
   shares, assign x = 1, 2, 3… in order and show that as the share number;
   for old shares, keep decoding the index byte and ignore it, and say so
   in the docs.
8. **A checksum in a new share encoding.** Old shares are `index ‖ 32
   bytes ‖ x` and stay decodable. New shares get a version byte and a
   4-byte truncated SHA-512 over the rest, so a mistyped or damaged share
   is refused when it is decoded, with an error that says which share.
   This catches accidents only: whoever alters a share on purpose can
   recompute the checksum. Deliberate tampering is caught by proposal 12.
9. **Fewer copies of share data** (code L5). `combine` in
   `src/sharing/shamir.rs:105-113` copies every share twice before the
   call (one `Zeroizing` copy, one plain `Vec` that it then wipes by hand);
   with in-tree arithmetic it can read the shares in place. `ShamirShare`
   should not be `Clone` unless a caller needs it, and `to_hex` should
   return `Zeroizing<String>`: today it returns a plain `String` holding a
   share.

Rejecting x = 0 does not make shares authenticated: a share altered in any
other way still changes the result silently. That needs the expected
identity, which is [proposal 12](#12-require-the-expected-identity-when-recovering-from-shares).

**Test.** Remove the `#[ignore]` of `share_with_x_zero_is_refused` and
`corrupted_share_never_recovers_other_secret` in `tests/properties/open_findings.rs`
when this lands; both fail against 0.4.0.

**Breaks.** DIDs: no. Wire: 34-byte shares made by 0.4.0 keep working (this
repo's stored-share known-answer test is the check); the checksummed share
is a new encoding that 0.4.0 cannot read. API: `ShamirShare` loses `Clone`
and `to_hex` changes its return type.

## 8. Draw the Shamir coefficients from the OS RNG

Review findings: dependency H2 and code M3, which are the same finding
reached from both sides.

**Problem.** The randomness that hides the root key inside the shares comes
from the caller. `shamir::split` (`src/sharing/shamir.rs:68-73`, exported
as `shamir_split`) takes `rng: &mut dyn RngCore` from `rand_core` 0.6, with
no `CryptoRng` bound, so it accepts any generator, including a seeded or
counting one. `generate_identity` (`src/sharing/shares_api.rs:47-52`) does
require `RngCore + CryptoRng`, and passes its RNG on to `split`. The
NeuralKey itself is not affected: `NeuralKey::generate` draws it from
`getrandom` with entropy checks.

Executed against 0.4.0: `shamir_split` accepts an RNG that returns only
zeros, and then every share's 32 data bytes are the secret itself (all
coefficients are 0, so the polynomial is constant).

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

**Breaks.** DIDs: no. Wire: no. API: yes, `shamir_split` and
`generate_identity` lose a parameter.

**Status: done in zid 0.5.0.** `shamir_split(secret, total, threshold)`
and `generate_identity(threshold, total, identity_id)` fill the
coefficients with `getrandom::fill`; a failure is
`CryptoError::RandomnessUnavailable`, as for `NeuralKey::generate`. One
private function evaluates the polynomials, with the coefficient source
passed in, so the OS split and the test split share every line but the
fill. The deterministic split is
`testkit::shamir_split_from_seed(secret, total, threshold, seed)`, whose
coefficients are HKDF-SHA-512 of a 32-byte seed (info
`zid:testkit:shamir-coefficients:v1`; at most 8128 bytes, within HKDF's
16320), so no RNG crate is needed for it. `rand_core` 0.6 and the rand
0.8 dev-dependency are removed; the property tests use the testkit split.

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
grid's CI for this crate. After that, the grid's manifest and this
repo's differ only in `version`, `rust-version` and `[workspace]`.

**Status: done in this repo.** zid 0.5.0's manifest has changed since:
`shamir-vault` and the `rand` 0.8.6 floor went with proposal 7, the
`keccak` floor with proposal 10, and a rand 0.9.5 dev-dependency floor was
added for proptest. So the floor-only dependencies are `num-traits` and
`zeroize_derive`. For the-grid, take zid 0.5.0's `[dependencies]` as they
are when it takes proposals 7 and 10, and the list above otherwise.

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

**Status: done in zid 0.5.0**, with one hold. `hkdf` 0.13.0, `sha3`
0.12.0 and `sha2` 0.11.0; no source change was needed, and every
known-answer value passes unchanged. sha2 0.11.1 and later declare Rust
1.88, above zid's MSRV of 1.87 (the plan's risk), so `Cargo.lock` holds
0.11.0 and `Cargo.toml` sets `resolver = "3"`, which makes `cargo update`
choose versions that fit `rust-version`. The requirement stays
`sha2 = "0.11.0"`, so a build on Rust 1.88 or later can take 0.11.3
(AArch64 and RISC-V backend fixes). The hold goes when the MSRV reaches
1.88. The `keccak` floor-only dependency is removed (sha3 0.12 uses
keccak 0.2). With proposal 8, the shipped build has one version of every
crate; only proptest, in the tests, adds `rand_core` 0.9 and `getrandom`
0.3.

## 11. Version 3 identifiers: one break, built for replacing algorithms

Review findings: code H1 and M1 (dependency M1), and the requirement that
the signature scheme, the KEM and the fingerprint hash can each be replaced
later.

**Problem.** Three things are wrong with what a `did:zid:` names today, and
fixing any of them changes DIDs, so they are fixed together.

- **A machine DID covers only the ML-DSA key** (H1).
  `MachinePublicKey::fingerprint` (`src/keys/machine.rs:117-120`) hashes
  the ML-DSA verifying key alone. The ML-KEM key, the capabilities and the
  epoch in the encoding (`:152-161`) are covered by no hash and no
  signature, and nothing ties a machine key to its identity key. The grid's
  tests assert it (`tests/it/derivation.rs:52`, `tests/it/dids.rs:44`).
  **Executed against 0.4.0:** in the 4173-byte encoding of a machine key
  with `SIGN` only and epoch 7, the 1568 ML-KEM bytes were replaced with
  another machine's, the capabilities set to `FULL_DEVICE` and the epoch to
  99. The result decodes, `did()` is unchanged, the victim's signatures
  still verify under it, and a secret encapsulated to it is read by the
  other machine (the victim's `decapsulate` returns `Ok` with a different
  secret).
- **The hash is SHA3-256** (M1, `src/fingerprint.rs:25-31`). CNSA 2.0 does
  not allow it: "No, neither SHA-3 nor SHAKE are approved for use in CNSA
  2.0 as a general-purpose hash algorithm", and "Use SHA-384 or SHA-512
  for all classification levels" (FAQ v2.2; sources in the review record).
  A 256-bit digest also makes "two keys with one DID" the weakest link,
  below ML-DSA-87 (the reviewer cites NIST IR 8547 Table 8: collision
  resistance category 2).
- **Nothing in a DID can change without breaking it again.** See the next
  section.

**How replaceable zid 0.4.0 is.** Partly for signatures and the KEM, not at
all for the hash:

| Part | Today | Replaceable? |
| --- | --- | --- |
| `Signature`, `IdentityVerifyingKey`, `EncapBundle` | one algorithm byte in front | The byte is there, but `SignatureAlgorithm` and `KemAlgorithm` are not `#[non_exhaustive]`, and the types hold ML-DSA-87 and ML-KEM-1024 values directly |
| `MachinePublicKey` | one version byte, then both keys at fixed offsets | Only by a new version of the whole encoding; the keys carry no algorithm bytes |
| Fingerprint | `[u8; 32]`; the label `zid:fingerprint:v2` and the key's algorithm byte are inside the hash | No. Neither the 32 bytes nor the DID string say which hash or version made them, and `from_did` accepts exactly 32 bytes |
| `did:zid:` string | prefix + base58 of the 32 bytes | No version, no algorithm |
| Derivation labels | `zid:v2:identity`, `zid:v2:machine:sign`, `zid:v2:machine:kem` | The labels name no algorithm, so a second algorithm would be derived from the same seed |
| Root secret and shares | 32 bytes, independent of any algorithm | Yes: replacing an algorithm needs no new root secret and no new shares |

**Suggested change.**

1. **A fingerprint that says what it is.** A v3 fingerprint is 49 bytes:
   `version (1) = 3 ‖ SHA-384(input) (48)`. The DID stays `did:zid:` +
   base58 of those bytes. The version byte fixes the hash and the input
   layout; a later hash is version 4, with no change to the format. SHA-384
   or SHA-512 only: SHA3-384 and SHA3-512 are not an option under the
   profile. v2 DIDs decode to 32 bytes and v3 to 49, so the two cannot be
   confused.
2. **Inputs that name role and algorithms**, each field length-prefixed:
   - identity: `"zid:fingerprint:v3" ‖ role = identity ‖ sig_alg ‖ vk`;
   - machine: `"zid:fingerprint:v3" ‖ role = machine ‖ sig_alg ‖ vk ‖
     kem_alg ‖ ek`.

   The machine fingerprint covers **both public keys with their algorithm
   bytes**, so a swapped KEM key changes the DID. The role byte means an
   identity DID and a machine DID can never be equal, which they can today
   (see proposal 13).
3. **A machine-key certificate for everything else.** Capabilities and
   epoch stay out of the fingerprint, so changing them does not change the
   machine's DID. They are authenticated by a certificate signed by the
   identity key, with its own signing context (proposal 13):
   `version ‖ identity fingerprint ‖ identity_id ‖ machine_id ‖ epoch ‖
   capabilities ‖ machine fingerprint ‖ signature`. `derive_machine_keypair`
   already has the root secret in hand, so it can derive the identity key
   and return the certificate with the key pair. A verifier that trusts an
   identity DID checks the certificate and then knows the machine's keys,
   capabilities and epoch, and that the machine belongs to that identity.
4. **`MachinePublicKey` version 2:** `version (1) = 2 ‖ sig_alg ‖ vk ‖
   kem_alg ‖ ek`. Capabilities and epoch move to the certificate; an
   unauthenticated copy in the key encoding is what H1 is.
5. **Open enums and labels.** `SignatureAlgorithm` and `KemAlgorithm`
   become `#[non_exhaustive]`; key and signature types hold an enum, not a
   concrete ML-DSA or ML-KEM value. New derivation labels name the
   algorithm (`zid:v3:identity:ml-dsa-87`), so two algorithms never share a
   seed. The v2 labels stay as they are for ML-DSA-87 and ML-KEM-1024:
   **no key changes**, only identifiers and encodings, and this repo's
   known-answer vectors for seeds and keys must pass unchanged.

**How old and new coexist.**

- *This bump (v2 to v3 DIDs).* The keys are the same, so anyone holding a
  verifying key can compute both its v2 and its v3 DID. Accept v2 DIDs for
  reading and verification during a stated migration period, issue only
  v3, then remove v2.
- *A later algorithm change.* **Separate keys and separate credentials per
  algorithm**, not one composite: an identity gets a second key under a
  label naming the new algorithm, with its own DID and its own machine
  certificates. The link between old and new is a pair of signed
  statements (the old key names the new DID as its successor; the new key
  names the old). A verifier supports the algorithms it chooses and
  ignores the rest. This follows the profile's line that PKI "should not
  use novel mechanisms to support multiple algorithms within a single
  certificate" (FAQ v2.2). No strong reason for a composite DID was found:
  it would make every identifier and signature as large as the sum of its
  parts, and removing a broken algorithm would again change every DID.

**Test.** Remove the `#[ignore]` of `machine_did_covers_kem_key` in
`tests/properties/open_findings.rs` when this lands; it fails against 0.4.0.
The certificate needs a test of its own, that a changed capability or
epoch fails verification.

**Breaks.** DIDs: yes, once, for every identity and machine. Wire: yes
(`MachinePublicKey` version 2 and the new certificate; `Signature`,
`IdentityVerifyingKey` and `EncapBundle` keep their bytes). API: yes
(`Fingerprint` is no longer 32 bytes; machine capabilities and epoch are
read from a verified certificate).

**Status.** Done in zid 0.5.0, with these choices (the full list is in
[Fixed in zid 0.5.0](security-review-post-quantum.md#fixed-in-zid-050-proposals-3-11-and-13-to-17)):

- Items 1 and 2 as suggested: 49 bytes, `0x03 ‖ SHA-384(input)`, every
  input field behind a u32 big-endian length, role 1 for an identity and 2
  for a machine.
- Item 4 with length prefixes: an algorithm or version byte before each
  key, a u32 big-endian length before any field whose length depends on an
  algorithm or version, and no prefix on fixed-width ids and big-endian
  integers. So `MachinePublicKey` version 2 is 4171 bytes, not 4163.
- Item 3 as a separate function, `MachineCertificate::issue`, not returned
  with the key pair (the user's decision): derivation keeps its return
  type. Certificate version 1, signing context
  `zid:v3:identity:machine-cert`, big-endian epoch (settles review note
  N1), v3 fingerprints only. zid does not check that the certified key was
  derived with the stated epoch and capabilities; the identity vouches for
  what it signs.
- Item 5 in part: both algorithm enums are `#[non_exhaustive]`, but key
  types still hold ML-DSA-87 and ML-KEM-1024 values (their fields are
  private, so an enum later breaks nothing), and the derivation labels are
  unchanged. A second algorithm gets its own labels when it is added.
- Old identifiers are read only through explicit names until 0.6.0:
  `fingerprint_v2()`, `MachinePublicKeyV1` (with `claimed_capabilities()`
  and `claimed_epoch()`), and `Fingerprint::from_did` with `version()`.
  `did()`, `matches_did()` and `MachinePublicKey::from_bytes` are v3 and
  version 2 only. No key changed, and every 0.4.0 known answer passes
  unchanged; v3 values have new vectors.
- `machine_did_covers_kem_key` and
  `machine_did_differs_from_identity_did_of_same_key` are no longer
  ignored, and a certificate test checks that a changed capability or
  epoch fails verification.
- Issuing a certificate from shares, left open here, is done with
  proposal 12: `issue_machine_certificate_with_shares`.

## 12. Require the expected identity when recovering from shares

Review finding: code H2.

**Problem.** Shares carry no integrity, and recovery never checks which
identity it produced. `sign_with_shares` and
`derive_machine_keypair_from_shares` (`src/sharing/shares_api.rs:83-105`)
take shares and an `identity_id` and return a signature or a key pair for
whatever root secret the shares happen to give.

**Executed against 0.4.0**, on a 3-of-5 identity:

| Input | Result |
| --- | --- |
| Three shares, one with a single flipped bit | `verify_shares` returns `Ok` with a different DID; `sign_with_shares` returns a signature that does not verify under the real key; `derive_machine_keypair_from_shares` returns a key pair |
| Two of the five shares (below the threshold) | `verify_shares` returns `Ok` with a different DID |
| One share | Error: `shamir-vault` needs at least two |
| One honest share and one forged share with x = 0 | The forger's 32 bytes become the root secret (proposal 7) |
| Shares of the wrong length | Error, late (proposal 7) |

So the finding holds, with two corrections to how it was reported: "fewer
than threshold" returns a wrong key only from two shares up, and a wrong
length is rejected.

**Why it matters.** A user who mistypes a share, brings too few, or is
handed an altered one gets a working key for an identity that is not
theirs: signatures nobody accepts, or machine keys nobody can reach, with
no error anywhere.

**Suggested change.** Every function that recovers from shares takes the
expected identity fingerprint (or DID) and fails with
`CryptoError::FingerprintMismatch` before doing anything else with the
key:

```rust
pub fn sign_with_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
    expected: &Fingerprint,
    msg: &[u8],
) -> Result<Signature, CryptoError>;
```

The same for `derive_machine_keypair_from_shares`. `verify_shares` becomes
the function that checks: it takes `expected` and returns `Ok` only on a
match; a separate, plainly named function (`identity_from_shares`) returns
the recovered identity for callers that have nothing to compare with yet.
`IdentityBundle` already carries the DID to store next to the shares.

**Test.** `recovery_never_yields_other_identity` in
`tests/properties/open_findings.rs` fails against 0.4.0. When this lands,
pass the expected identity to the three calls and remove its `#[ignore]`.

**Breaks.** DIDs: no. Wire: no. API: yes, a new parameter on three
functions.

**Status: done in zid 0.5.0**, with these choices (recorded in
[the review](security-review-post-quantum.md#fixed-in-zid-050-proposals-7-api-8-10-and-12)):

- `expected: &Fingerprint` comes right after `identity_id` in
  `verify_shares`, `sign_with_shares` and
  `derive_machine_keypair_from_shares`. The recovered identity key's
  fingerprint is compared with it before anything else is done with the
  key; a mismatch is `CryptoError::FingerprintMismatch`.
- A **v2** `expected` (the DID that zid 0.4.0 stored next to its shares)
  is accepted until 0.6.0 and compared with `fingerprint_v2()`; a v3 one
  with `fingerprint()`. Both are constant-time `Fingerprint` comparisons,
  and a machine fingerprint never matches.
- `identity_from_shares` is the unchecked function.
- `issue_machine_certificate_with_shares` issues a `MachineCertificate`
  from shares after the same check, a separate function as
  `MachineCertificate::issue` is (the open item of proposal 11).
- `recovery_never_yields_other_identity` is no longer ignored; it passes
  the expected identity and also checks certificates.

## 13. Signing contexts for role and purpose

Review finding: code M2.

**Problem.** Every signature is made and checked with an empty context
(`src/ops/signing.rs:133-146`, `:158`), and the API has no context
parameter. Identity and machine keys are the same type underneath and use
the same fingerprint function (`src/keys/machine.rs:128`). **Executed
against 0.4.0:** a machine key's signature verifies under the same key
taken as an `IdentityVerifyingKey`, that key round-trips through the
identity key encoding, and both views have the same DID. A DID does not
say whether it names an identity or a machine.

**Why it matters.** A signature is bound to its key and nothing else. One
made for one purpose (a login challenge, a sector append, a key envelope)
verifies as any other message with the same bytes, in any protocol that
uses the key.

**Suggested change.** Use the context parameter of **pure ML-DSA** (FIPS
204 `ML-DSA.Sign`, up to 255 bytes), which `ml-dsa` exposes on the calls
zid already makes. Not a pre-hash: HashML-DSA is not allowed by the
profile ("Not at the present time", FAQ v2.2), and zid does not use it
today (checked in the pinned source; see the review record).

- A `SigningContext` type built from a role and a purpose, encoded as
  `"zid:v3:" ‖ role ‖ ":" ‖ purpose`, for example
  `zid:v3:identity:machine-cert` or `zid:v3:machine:sector-append`. Roles
  are fixed by zid; purposes are constants defined by the protocol that
  uses them.
- `sign` and `verify` take a `&SigningContext`. There is no default.
- Verifying an empty-context signature made by 0.4.0 stays possible
  through a separately named function, for the migration only.
- The role byte in the v3 fingerprint (proposal 11) makes the DID say
  which role a key has.

**Test.** Remove the `#[ignore]` of
`machine_did_differs_from_identity_did_of_same_key` in
`tests/properties/open_findings.rs` when this and the v3 fingerprint of
proposal 11 land; it fails against 0.4.0.

**Breaks.** DIDs: no. Wire: the signature layout is unchanged, but a
signature made with a context does not verify in 0.4.0, and the reverse.
API: yes, `sign` and `verify` gain a parameter.

**Status.** Done in zid 0.5.0 for signatures: `SigningContext` and
`SigningRole`, a context on `sign`, `verify` and `sign_with_shares`,
`verify_legacy` for 0.4.0 signatures, and a role check in each key (a
machine context on an identity key, or the reverse, is
`InvalidSigningContext`). `MachinePublicKey::signing_key()` is removed with
no replacement. The DID part is done by proposal 11 in 0.5.0: the role
id in the v3 fingerprint gives an identity and a machine different DIDs
for the same key, and `machine_did_differs_from_identity_did_of_same_key`
is no longer ignored.

## 14. A KDF helper bound to recipient and purpose

Review finding: code L2.

**Problem.** `SharedSecret::as_bytes` (`src/ops/encapsulation.rs:52`)
hands out the raw ML-KEM shared secret. It is bound to nothing: not to the
recipient's DID, the bundle or a purpose. The sender is anonymous.
`decapsulate` returns `Ok` for a ciphertext made for another key
(**executed:** `Ok`, with a secret different from the sender's), which is
ML-KEM's implicit rejection and correct, but easy to mistake for success.

**Suggested change.** Add
`SharedSecret::derive_key::<N>(purpose, recipient, bundle)`: HKDF-SHA-512
over the shared secret with an info string of a label, the purpose, the
recipient's machine fingerprint and the ciphertext. Document it as the way
to get a key, and deprecate `as_bytes` in favour of a name that says what
it is (`expose_raw`). Say in the docs of `decapsulate` that only an
authenticated decryption with the derived key shows the ciphertext was
meant for this key, and that a sender who must be known signs the bundle
(with a context, proposal 13).

**Breaks.** DIDs: no. Wire: no. API: additive, plus one deprecation.

**Status.** Done in zid 0.5.0, with one change to the suggestion: the
recipient is named by its two public keys, each behind its algorithm id,
not by its fingerprint, because the 0.4.0 fingerprint covered only the
ML-DSA key (code H1) and proposal 11 changed it. Since proposal 11 the
derived value is pinned by a known answer, so the recipient stays named by
its keys. The info string is a list of
u32 big-endian length-prefixed fields: label `zid:v3:kem-derive-key`,
purpose, recipient keys, tagged bundle, then the output length. Output
lengths are 16 to 64 bytes.

## 15. Enforce capabilities

Review finding: code L3.

**Problem.** `MachineKeyPair::sign` (`src/keys/machine.rs:56`) and
`decapsulate` (`src/ops/encapsulation.rs:149`) do not look at the
capability flags. **Executed:** a key pair with only `FETCH` signs and
decapsulates. The public `MachineKeyPair::from_seeds` (`machine.rs:38`)
builds a key pair with any capabilities and any epoch (executed with
`FULL_DEVICE` and `u64::MAX`). Capabilities are not part of the key
derivation either, so they are a label, not a property of the key.

**Suggested change.** `sign` fails without `SIGN` and `decapsulate`
without `ENCRYPT`, with a new `CryptoError::CapabilityDenied`. Move
`from_seeds` behind the `testkit` feature: the grid's
`tests/it/encapsulation.rs` and this repo's `tests/known_answers.rs` call
it, and both already build with `testkit`.
Say in the docs what this is: a guard against mistakes on the holder's
side. What a *verifier* may rely on is the capabilities in the
identity-signed certificate of proposal 11, never the flags in a key it
was handed.

**Breaks.** DIDs: no. Wire: no. API: behaviour of `sign` and `decapsulate`
for keys without the flag; `from_seeds` needs `testkit`.

**Status.** Done in zid 0.5.0.

## 16. Smaller hardening: DID input length, entropy errors, secret copies

Review findings: code L6, L4 and L5 (the items not in proposal 7). Grouped
because each is a few lines.

**DID input length (L6).** `Fingerprint::from_did`
(`src/fingerprint.rs:52-67`) base58-decodes its whole input before checking
the length, and base58 decoding takes time quadratic in the input.
**Executed against 0.4.0** (release build, one run each, 4-core AMD EPYC
VM): a `did:zid:` followed by 10,000 `z` characters took 20 ms to reject,
100,000 took 2.0 s, and 1,000,000 took 200 s. A real DID is 51 or 52
characters. Any service that parses a DID from untrusted input can be
stalled by one request, so this is worth fixing first, ahead of its "low"
rating. Fix: reject a suffix longer than 44 characters (v2) before
decoding; for v3 fingerprints (49 bytes) the bound is 67.

**Entropy errors (L4).** `NeuralKey::validate_entropy`
(`src/keys/neural.rs:56-87`) puts measurements of the candidate key into
its error strings. Executed: "Shannon entropy 2.00 bits/byte (minimum
3.5)" and "suspicious sequential pattern (run length 32)". The checks also
return early on secret data. The values describe a key that is being
rejected, so the leak is small, but error strings get logged. Fix: one
fixed message per check, with no numbers. Say in the docs that this is a
sanity check for a broken generator, not an SP 800-90B health test, and
decide whether keys recovered from shares should pass it too (today they
are never checked).

**Secret copies (L5).**

- `NeuralKey::from_bytes([u8; 32])` (`neural.rs:47`) and the two `testkit`
  functions take the secret by value, which leaves the caller's copy and
  any moved temporaries unwiped. Take `&[u8; 32]` or `Zeroizing<[u8; 32]>`.
- `shared_secret` (`src/ops/encapsulation.rs:123-128`) fills a stack array
  and moves it into `SharedSecret`; the moved-from bytes may stay on the
  stack. Build the `SharedSecret` first and copy into it.

Nobody inspected memory at run time, so how much of this survives in a
real build is not known; the changes remove the copies in the source.

**Breaks.** DIDs: no. Wire: no. API: the parameter type of
`NeuralKey::from_bytes` and the `testkit` functions.

**Status.** Done in zid 0.5.0: the 44-character cap (raised to 67 with
the v3 fingerprints of proposal 11), fixed entropy
messages (every check runs; `InsufficientEntropy` holds a `&'static str`),
`&[u8; 32]` parameters and the in-place `SharedSecret`. Decided: keys
recovered from shares are not entropy-checked, since refusing a properly
generated key at recovery would lock its owner out. `ShamirShare::to_hex`
was left to proposal 7, and done there.

## 17. Guard the hidden and hazmat calls

Review findings: code L7 and dependency L2.

**Problem.** zid depends on two parts of its dependencies that their
authors do not treat as stable API:

- Signing calls `SigningKey::expanded_key()` (`src/ops/signing.rs:139`),
  which `ml-dsa` 0.1.2 marks `#[doc(hidden)]` (`src/signing.rs:123-125`).
  zid needs it because hedged signing with a context
  (`sign_randomized(msg, ctx, rng)`) exists only on `ExpandedSigningKey`.
- Encapsulation turns on `ml-kem`'s `hazmat` feature and calls
  `encapsulate_deterministic` with 32 bytes zid draws from `getrandom`
  (`src/ops/encapsulation.rs:131-140`). The crate's own warning on that
  function: "If you fail to use all uniform random bytes even once, you
  can have catastrophic security failure." zid's use is correct (fresh OS
  bytes for each call, wiped afterwards) and is exactly what the crate's
  public `encapsulate_with_rng` does internally. zid goes through the
  hazmat function so that a failing OS generator is an error
  (`RandomnessUnavailable`): the public `Encapsulate::encapsulate` wraps
  the generator in `UnwrapErr`, which panics instead.

Both are correct today, with exact version pins. Either can change or
disappear in a patch release.

**Suggested change.** Not a rewrite, since the public alternatives are
worse (a panic on a failing generator, or no context parameter):

1. A comment at each call saying why the hidden or hazmat function is used
   and what must hold (fresh, uniform, single-use `m`).
2. Keep the exact pins, and move them only with the known-answer tests
   passing unchanged (this repo's `tests/known_answers.rs` pins a
   decapsulation and stored signatures).
3. Ask RustCrypto for the two missing public functions: randomized signing
   with a context on `SigningKey`, and a fallible encapsulation that
   returns the generator's error. Drop `hazmat` and `expanded_key()` when
   they exist.

**Breaks.** DIDs: no. Wire: no. API: no.

**Status.** Points 1 and 2 done in zid 0.5.0, with a unit test of the
hidden signing path against `ml-dsa`'s public verifier. Point 3: both
requests are written, ready to file, under code L7 in
[`security-review-post-quantum.md`](security-review-post-quantum.md);
filing them needs a GitHub account, so it is left to the user. Until
then the hidden and hazmat calls stay, behind exact pins.

## 18. Evaluate SLH-DSA for the identity key

Decision record: a second signature foundation is to be evaluated, not
adopted.

**First: SLH-DSA is outside CNSA 2.0.** It "is not part of CNSA and is not
approved for any use in NSS", and "NSA does not currently plan to add
future NIST post-quantum standards to CNSA" (FAQ v2.2). Using it for the
identity key, alone or next to ML-DSA-87, would take zid out of the
profile it targets. Inside the profile, the hedge against an advance on
lattices is replaceability (proposal 11), not a second scheme today. This
proposal is so that the-grid can decide with the costs in front of it.

**Why consider it at all.** ML-DSA and ML-KEM both rest on module
lattices. SLH-DSA (FIPS 205, final since 13 August 2024; a draft SP
800-230 with additional parameter sets is dated 13 April 2026, both per
NIST's CSRC pages as read for the review) rests only on hash functions.
The identity key is the long-lived one: it signs rarely and its signatures
must hold for years, which is the case SLH-DSA's costs fit least badly.

**Costs, measured here** with the published `slh-dsa` 0.2.0 crate at the
category 5 parameter sets, against zid's ML-DSA-87. Release build, one run
each on a 4-core AMD EPYC VM: an indication, not a benchmark.

| Scheme | Public key | Signature | Key generation | Sign | Verify |
| --- | --- | --- | --- | --- | --- |
| ML-DSA-87 (zid 0.4.0) | 2,592 B | 4,627 B | 1.6 ms | 2.5 ms | 0.19 ms |
| SLH-DSA-SHA2-256s | 64 B | 29,792 B | 30 ms | 429 ms | 0.55 ms |
| SLH-DSA-SHA2-256f | 64 B | 49,856 B | 1.9 ms | 41 ms | 1.2 ms |
| SLH-DSA-SHAKE-256s | 64 B | 29,792 B | 115 ms | 1.41 s | 1.8 ms |
| SLH-DSA-SHAKE-256f | 64 B | 49,856 B | 7.0 ms | 144 ms | 4.9 ms |

The secret key is 128 bytes in all four. Signatures are 6 to 11 times the
size of ML-DSA-87's, and signing is 16 to 560 times slower.

**Effect on derivation and Shamir recovery.** None on Shamir: shares hold
the root secret, not keys. Derivation needs a new label and 96 bytes of
HKDF output (three 32-byte seeds). But `slh-dsa` 0.2.0 builds a key from
chosen seeds only through `slh_keygen_internal`, which is `#[doc(hidden)]`
and documented as "not intended for general use": the same kind of
dependency proposal 17 is about. `sign_with_shares` would take as long as
one signature plus recovery.

**State of the Rust implementations.**

- `slh-dsa` 0.2.0 (RustCrypto, released 2026-12-03, MSRV 1.87). Its README
  says: "The implementation contained in this crate has never been
  independently audited!" It supports contexts and hedged signing, and
  needs `sha2` 0.11 and `digest` 0.11, so it fits only after proposal 10.
  Its docs say it keeps signatures and intermediate values on the stack;
  the measurements above ran on a thread with a 64 MB stack, and the
  default stack was not tried.
- `fips205` 0.5.0 (integritychain) is also published. It was not examined.

**Options for the-grid.**

- A. Stay with ML-DSA-87 only, inside the profile, with proposal 11 making
  a later change cheap. This is the current decision.
- B. A second, separate SLH-DSA identity key with its own DID (per
  proposal 11's rule of separate keys per algorithm), used only for rare,
  long-lived statements: machine-key certificates and successor
  statements. Day-to-day signatures stay ML-DSA-87. Outside the profile
  for whatever the SLH-DSA key signs.
- C. Replace ML-DSA-87 for the identity key. Outside the profile, and
  every identity signature grows to 30 or 50 kB.

**Questions to answer before choosing B or C:** how often the identity key
signs in the grid and whether 30 to 50 kB per signature fits its messages
and storage; small or fast parameter set; SHA2 or SHAKE variants; whether
an audit of `slh-dsa` is in reach; and whether leaving the profile is
acceptable to the user at all.

**Breaks.** Nothing unless adopted. If adopted as B: a second DID per
identity, new wire types, additive API.

**Status: kept as a record; option A stands.** zid 0.5.0 signs with
ML-DSA-87 only. What changed is the cost of a later choice: since
proposal 11, an identifier names its algorithms, so a second signature
scheme would be a new algorithm id and a separate key with its own DID,
not a new format. The questions above are open, for the-grid and the
user; nothing is planned in zid.

## 19. Forward secrecy belongs to the grid's messaging protocol

Review finding: code L1. A proposal for the-grid's protocols, not a change
to `crates/zid`.

**Problem.** zid's machine KEM keys are long-term keys. Every machine key
of every epoch is a function of the 32-byte root secret
(`src/ops/derivation.rs:40-70`). Whoever later obtains the root secret, or
a threshold of shares, can derive every machine KEM key that ever existed
and decrypt every ciphertext recorded against them. Rotating the epoch
does not help: the new key comes from the same root. zid cannot fix this
inside itself, because deterministic recovery from the root secret is what
zid is for.

**Requirements on the protocol that uses zid** (the grid's messaging and
channel key distribution; that code was not read when this was written,
and the transport, z2z, was read later: see the end of this proposal):

1. Session and message keys come from **ephemeral** ML-KEM-1024 key pairs
   generated from the OS generator, never derived from the root secret,
   and deleted after use.
2. zid's machine keys **authenticate** the exchange: ML-DSA-87 signatures
   with a signing context (proposal 13), by machine keys certified under
   the identity (proposal 11). The long-term machine KEM key is used at
   most for first contact, never as the only source of a message key.
3. Keys move forward with a ratchet, so that a key compromised today
   decrypts neither earlier nor, after the next exchange, later messages.
4. The protocol states what a compromise of the root secret reveals
   (after this: identities can be impersonated from then on; recorded
   traffic stays closed), and what it reveals for data at rest, where
   forward secrecy in this sense is not available (sector key envelopes
   addressed to a long-term key).
5. Everything stays inside the algorithm profile: ML-KEM-1024, ML-DSA-87,
   SHA-384 or SHA-512, AES-256.

This repo's README now says that zid has no forward secrecy and is not a
session protocol.

**Breaks.** Nothing in zid.

**Status: kept as a record for the-grid.** Nothing to change in zid.
zid 0.5.0 provides what requirement 2 needs: machine keys certified under
the identity (`MachineCertificate`, proposal 11), signing contexts
(proposal 13), and `SharedSecret::derive_key` (proposal 14) for keys taken
from a KEM secret.

**Read against the-grid's z2z** (commit `a4d09be4`, December 2026;
nothing changed there). The full reading is in
`docs/security-review-post-quantum.md`, "The grid's z2z transport, read
against proposal 19". In short:

| Requirement | z2z |
| --- | --- |
| 1. Ephemeral ML-KEM-1024 keys from the OS generator | Met |
| 2. Authentication by certified zid machine keys with signing contexts | Partly: ML-DSA-87 signatures over the transcript, but by a node key of its own, with no certificate and the empty context |
| 3. A ratchet | Half: a one-way rekey by record count; no new key exchange inside a connection |
| 4. A stated compromise model | Not met |
| 5. The algorithm profile | Not met: ChaCha20-Poly1305 and SHA3-256 |

What the-grid would change to meet them:

- Sign the handshake, channel messages and peer records through zid
  machine keys with a `SigningContext` each, and carry and check a
  `MachineCertificate` (version 2, with `CertificateExpectations`) in
  the handshake, so that a node is tied to an identity. This changes the
  wire format, and node ids become 49-byte version 3 machine
  fingerprints.
- Add a rekey that runs a new ML-KEM-1024 exchange inside the
  connection, by time as well as by count, or bound the life of a
  connection.
- Say in the specification what a stolen node key, session key and root
  secret each reveal.
- AES-256-GCM for records, and SHA-384 or SHA-512 for the transcript
  hash and the ids (with proposal 20).
- Take `ml-kem` 0.3.7 and the current `sha2` and `hkdf`.

## 20. Key wrapping in the-grid: AES-256 and a KDF from the profile

Review note (REV72), raised to a proposal by decision. A proposal for the
grid's application code, not for `crates/zid`.

**Problem.** The grid wraps keys with XChaCha20-Poly1305 and stretches
passwords with Argon2id. Found by search in the-grid at `2d93f7f` (the
files were not read through): XChaCha20-Poly1305 in `crates/grid-crypto`
(`wrap.rs`, `sector_key.rs`, `encrypt.rs`), `crates/z2z/src/crypto.rs`,
`crates/grid-sdk/src/sector.rs` and `crates/zode-bin/src/vault/`; Argon2id
in `crates/zode-bin/src/vault/format.rs:218`; no match for AES-GCM.

Neither is in the profile zid targets. From the CNSA 2.0 FAQ v2.2: AES,
"Use 256-bit keys for all classification levels", is the only symmetric
cipher listed; and for KDFs, "these higher-level primitives should be
composed of CNSA 2.0 hashes or block ciphers". Argon2id is built on
BLAKE2b. So a system can use ML-KEM-1024 and ML-DSA-87 from zid and still
be outside the profile at the step that protects the root secret at rest.
Neither algorithm is known to be weak; this is about the profile, not
about a break.

**Suggested change.**

- Envelopes and sector keys: an AES-256 authenticated mode. Which modes
  the profile names was not in the lines quoted for this review, so check
  that first. The switch is not mechanical: XChaCha20's 192-bit nonce
  allows random nonces freely, AES-GCM's 96-bit nonce does not. Use a
  fresh key per envelope (derived with HKDF-SHA-512 from the KEM secret,
  proposal 14) or a counter nonce.
- The vault's password KDF: this is a real trade-off for the user to
  decide. A KDF built from the profile's hashes (PBKDF2-HMAC-SHA-512)
  fits the profile but is not memory-hard, so it resists GPU guessing
  less well than Argon2id at the same cost to the user. Record the choice
  and the reason either way.
- Version the stored formats so both can be read during the migration.

**Breaks.** Nothing in zid. The grid's stored envelopes and vault files
need a format version and a migration.

**Status: kept as a record for the-grid.** Nothing to change in zid; the
key derivation zid offers for this, `SharedSecret::derive_key`
(HKDF-SHA-512, proposal 14), is inside the profile. The password KDF
choice is the user's.

**Update, zid 0.7.0.** zid now offers the envelope this proposal asks
for: `MachinePublicKey::seal` / `MachineKeyPair::open`, HPKE (RFC 9180)
with ML-KEM-1024, HKDF-SHA384 and AES-256-GCM, a fresh key and nonce per
envelope from the HPKE key schedule. It came from reviewing
cypher-asi/zauth#1, which hand-rolled the same pattern with
XChaCha20-Poly1305. The grid's envelopes can move to it when they get
their format version.
