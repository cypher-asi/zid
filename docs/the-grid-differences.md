# ZID and the-grid

ZID 0.4.0 was the ZID of the-grid: the post-quantum-only fork in
the-grid's `crates/zid`, copied unchanged. **From 0.5.0 ZID diverges from
the-grid** (the user's decision): the security review's proposals are
implemented and released here, so `src/` and `tests/it/` are ZID's own
code, and a change made in the-grid is **ported by hand**, never copied.
This document records the grid commit last checked, what differs, what
stays in the-grid, how to port the grid's changes, and what the grid's
copy still lacks.

## History

- 2026-02-26: ZID was extracted from the-grid (grid commit `21a3f9c`) as a
  hybrid crate (Ed25519 + ML-DSA-65, X25519 + ML-KEM-768, zero-id
  derivation). The grid used it as a git dependency pinned to `346a9f4`.
- 2026-12-06: in PQ hardening phase 3 (grid `e908e78`, `42336fa`,
  `98a0dee`) the grid vendored ZID back as `crates/zid`, a PQ-only fork that
  also called itself 0.3.0. This repo then released its own hybrid 0.3.0
  with only the algorithm-independent hardening, checked against grid
  `2c7150f`.
- 2026-12-06: the user decided ZID should follow the grid's fork. 0.4.0
  replaced the hybrid crate with it: `src/` and `tests/it/` byte-identical
  to grid `ce78353`, whose last `crates/zid` change was `42336fa`.
  Zero-id compatibility was dropped on purpose (see `CHANGELOG.md`).
- After 0.4.0: this repo added its own tests on top of the grid's:
  `tests/readme.rs` (README examples), `tests/known_answers.rs` with
  `tests/vectors/` (known-answer vectors recorded from grid `ce78353`) and
  `tests/properties/` (property tests). The post-quantum security review
  of 0.4.0 wrote its findings up as proposals for the grid.
- 0.5.0: the user decided that ZID diverges from the-grid for now and is
  integrated back later. The proposals for ZID's code were implemented
  here (packages PKG-1 to PKG-5 in
  [`proposals-implementation-plan.md`](proposals-implementation-plan.md)),
  and the copy-based re-sync was replaced by the port procedure below.
  The-grid's changes since `42336fa` were ported up to grid `3bee265`
  (see the port log).

## Last grid commit checked

| | |
| --- | --- |
| the-grid commit | `3bee265cff17b5dab5ec5274a340a08efda6a5d8` (master, 2026-12-06), checked for 0.5.0 |
| Last change to `crates/zid` | `1f5477e` (manifest only; not taken, see the port log) |
| Ported up to | `3bee265`: every grid change to `crates/zid` up to this commit is in the port log |
| Unmerged ZID work | None to port. All grid PRs (1 to 21) are merged. The grid's remote also keeps Aura checkpoint refs (`refs/aura/wip/*/aura/pq-phase-3-identity-crypto-4b9c4426`) of an old phase-3 draft branch that changes `crates/zid`; it was never merged and is superseded by `e908e78` and `42336fa` |
| The 0.4.0 base | `ce78353` (`crates/zid` identical at `42336fa`, `2c7150f` and `ce78353`) |

## What differs from the grid's crate

The table compares ZID 0.8.0 with the grid's copy. Since 0.6.0 ZID no
longer issues, parses or matches `did:zid:` strings: a key's
`fingerprint()` is a typed `Fingerprint`, persisted as bytes. The grid's
copy still uses DIDs, so integrating the two means moving the grid's
callers to `Fingerprint`. A stored DID is migrated with ZID 0.5.0, and
since 0.8.0 ZID reads nothing that 0.4.0 wrote except shares (see
[Upgrading to 0.8.0](../README.md#upgrading-to-080)): the grid's stored
version 2 fingerprints, version 1 machine public keys and empty-context
signatures have to be converted with ZID 0.7, or read by code that stays
in the-grid.

| Part | Here (ZID 0.8.0) | the-grid (`3bee265`) |
| --- | --- | --- |
| `src/` | ZID's own code: the grid's 0.4.0 code with proposals 3, 4, 7, 8 and 10 to 17. New files `src/keys/certificate.rs`, `src/ops/context.rs`, `src/ops/hpke.rs`, `src/transcript.rs`, `src/sharing/gf256.rs`, `src/sharing/hex.rs`, `src/wire.rs`; every other file changed except `src/types.rs`. v3 fingerprints only (0.5.0 also wrote them as DIDs; 0.6.0 removed the DID strings; 0.8.0 removed the v2 reader), `MachinePublicKey` version 2 only, machine certificates with serial and validity that are checked against the verifier's expectations, signing contexts with no empty-context verifier, HPKE envelopes and signed envelopes, `derive_key`, enforced capabilities, ZID's own constant-time Shamir engine with OS-random coefficients and identity-checked recovery | The 0.4.0 code: v2 DIDs (SHA3-256), `MachinePublicKey` version 1, empty signing context, `shamir-vault` 1.3 with a caller RNG, no identity check on recovery |
| `tests/it/` | The grid's tests, changed for the new API, plus `tests/it/certificates.rs` | The 0.4.0 tests |
| `tests/readme.rs`, `tests/known_answers.rs`, `tests/vectors/`, `tests/properties/` | This repo only: README examples, known-answer vectors (0.4.0 values unchanged, v3 values added) and property tests | Not present |
| `Cargo.toml` | `version = "0.8.0"`, `rust-version = "1.88"`, `resolver = "3"`, an empty `[workspace]` table, `ml-dsa` and `ml-kem` pinned exactly, no `shamir-vault`, `rand_core`, `hex` or direct `sha3`, `hkdf` 0.13, `sha2` 0.11.3 with `zeroize`, `aes-gcm` 0.11, one floor-only dependency (`num-traits`), dev floors for rand 0.9.5 and getrandom 0.3.4, proptest and `serde_test` | `version = "0.3.0"`, `rust-version.workspace = true` (1.93), a member of the grid workspace, loose minimum versions, `shamir-vault`, `rand_core` 0.6, `hkdf` 0.12, `sha2` 0.10, `sha3` 0.10 |
| `README.md` | Full README with layouts, examples (compiled and run by `tests/readme.rs`) and a Security section | Short crate README, example not compiled |
| `deny.toml`, `Cargo.lock` | This crate's own policy (including the ban on classical public-key crates) and lock file | The grid workspace's |
| `CHANGELOG.md`, `docs/`, `.gitignore`, `.cursor/` | This repo only, including the security review record | Not present |

Why the versions differ: this repo released a hybrid 0.3.0, so the grid's
crate became 0.4.0 here, the review's breaking changes are 0.5.0, and
0.6.0 removed the DID strings. If the grid takes the proposals, its crate
should become 0.5.0 as well (proposal 2).

## Left in the-grid

These use ZID but are grid application code, so they are not part of this
crate:

| Code in the-grid | What it is |
| --- | --- |
| `crates/grid-programs/zid` | ZID descriptors and messages (`ZidDescriptor`, `ZidMessage`) |
| `crates/grid-crypto` key envelopes | ML-KEM-1024 + HKDF-SHA-512 + XChaCha20-Poly1305 sector key envelopes, signed with ML-DSA-87 |
| `crates/zode-bin/src/vault/` | Vault v2: Argon2id-encrypted root key, Shamir shares only on export, keygen on large-stack threads |
| `crates/grid-programs/interlink` channel keys, `zode-bin` `interlink_auth` | Channel key distribution and authentication built on `Fingerprint` and machine keys |
| Sector writer signatures and channel modes (`grid-sdk`, `zode`) | Append authentication with ML-DSA-87 |
| `docs/spec/v0.3.0/z2z.md`, `crates/z2z` | z2z wire protocol and transport. At grid `a4d09be4` it has no `did:zid` strings; its node ids are 32-byte version 2 fingerprints and its signatures use the empty context, both of which ZID 0.8.0 removed. Read against proposal 19 in the review record |
| `deny.toml`, workspace wiring | Grid build configuration |

All of them are written against the 0.4.0 API. Moving them to the
current ZID is part of integrating ZID back into the-grid: typed v3
fingerprints in place of DID strings, signing contexts, the expected
identity on recovery and `derive_key` change their calls and some of
their stored formats (see the table in
[`upstream-proposals.md`](upstream-proposals.md#what-each-proposal-breaks)).

## How to port the-grid's changes

The re-sync of 0.4.0 copied the grid's `src/` and `tests/it/` over this
repo's. **Do not do that any more:** it would erase every proposal
implemented here. Instead, each grid commit that touches `crates/zid` is
read, and either ported by hand onto ZID's code or recorded as not taken,
with the reason, in the port log below.

```sh
# the-grid, read-only
git clone https://github.com/cypher-asi/the-grid.git /tmp/the-grid
cd /tmp/the-grid
last=3bee265                                   # "Ported up to" above
git log --oneline "$last"..master -- crates/zid
git ls-remote origin                           # branches and PRs with ZID work
git fetch origin '+refs/pull/*/head:refs/remotes/pr/*'
for r in $(git for-each-ref --format='%(refname)' refs/remotes/pr); do
    git merge-base --is-ancestor "$r" master ||
        git diff --stat "$(git merge-base "$r" master)" "$r" -- crates/zid
done                                           # unmerged PRs touching zid

# one patch per grid commit, with paths relative to crates/zid
git format-patch --relative=crates/zid -o /tmp/zid-port "$last"..master -- crates/zid

# in this repo, on a fresh branch, one patch at a time
git apply --3way /tmp/zid-port/0001-*.patch    # expect conflicts; resolve by hand
```

Rules:

- **Read every grid commit before taking it**, and classify it: source
  (`src/`), tests (`tests/it/`), manifest (`Cargo.toml`) or the grid's
  crate README. A patch that does not apply is ported by hand: find the
  same place in ZID's code and make the change that the grid meant, in
  ZID's API (typed fingerprints, signing contexts, the expected identity).
- **Never copy the grid's `Cargo.toml`.** Take over only what the grid
  changed (a new dependency, feature or pin), at the version in
  `Cargo.lock`, and keep this repo's floors, comments, `rust-version`,
  `resolver` and `[workspace]`. After any manifest change, run the
  minimal-versions check in
  [`security-review-post-quantum.md`](security-review-post-quantum.md#commands).
- **Never overwrite this repo's files:** `tests/readme.rs`,
  `tests/known_answers.rs`, `tests/vectors/`, `tests/properties/`,
  `README.md`, `CHANGELOG.md`, `docs/`, `deny.toml`, `Cargo.lock`. The
  grid's crate README is not ported; a fact it adds goes into this README
  in this README's words.
- **A grid change that undoes a proposal is not taken** (for example,
  code that accepts x = 0 shares or signs with an empty context). Record
  it in the port log and raise it in the-grid.
- **Prose here says ZID, the grid's copy says zid.** Since the rename
  after 0.9.0, the rustdoc and comments of `src/` and `tests/it/` write
  the product name as "ZID" (no `Display` or error message in `src/`
  names it). A grid patch that adds or moves rustdoc or comments brings
  the lowercase prose back: write ZID in what is ported. Keep lowercase
  `zid` where it is code or data: the crate name, `zid::` paths, file
  paths such as `crates/zid`, and every label that is hashed, signed or
  encoded (`zid:v3:` signing contexts, the `zid:v2:` derivation labels,
  `zid:fingerprint:v3`, `zid:shamir-share:v1`, the HPKE labels,
  `zid:testkit:shamir-coefficients:v1` and the test contexts). Changing
  one of those changes keys, fingerprints or signatures, and
  `known_answers` fails.
- A new grid test file outside `crates/zid/tests/it` goes under
  `tests/it/`, wired into `tests/it/main.rs` by hand.
- When done, update "Last grid commit checked" and the port log here, and
  add a line to `CHANGELOG.md`.

Checks, this repo's tests first:

```sh
cargo test --all-features --test known_answers --test readme --test properties
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo clippy --all-targets --no-default-features --features testkit --locked -- -D warnings
RUSTFLAGS="-D warnings" cargo test --all-features --locked
RUSTFLAGS="-D warnings" cargo test --no-default-features --features testkit --locked
cargo audit
cargo deny --all-features check
```

> **Warning: a `known_answers` failure after a port is not a test to
> fix.** It means the ported change produces different keys, seeds,
> fingerprint bytes, encodings or KEM outputs for the same inputs, or no
> longer accepts stored signatures or shares. Existing identities could stop
> matching their trusted fingerprints. Do **not** regenerate `tests/vectors/` or edit the expected
> constants in `tests/known_answers.rs`. Stop the port, find the grid commit
> that changed the output, and raise it in the-grid. Take it here only as a
> deliberate new derivation version that keeps the old one, with its own
> new vectors next to the existing ones.

A `readme` failure means the public API changed under a README example.
Update the example in `README.md` and its copy in `tests/readme.rs`
together.

### Port log

Every grid change to `crates/zid` after `42336fa`, the commit 0.4.0
matched, with what happened to it here.

| Grid commit | What it changes in `crates/zid` | Here | Reason |
| --- | --- | --- | --- |
| `1f5477e` (2026-12-06, "PQ Phase 5 (p5-shape-a)") | `Cargo.toml`: `rust-version = "1.87"` becomes `rust-version.workspace = true` (the grid workspace says 1.93) | Not taken | ZID is a standalone crate, not a member of the grid workspace, and its MSRV is 1.87 (the MSRV that `ml-dsa` 0.1 needs). Raising it is the user's decision; at 1.88 the sha2 hold in `Cargo.toml` can go too |
| Checkpoint refs of `aura/pq-phase-3-identity-crypto-4b9c4426` (unmerged, up to `cdf8f54`) | An earlier phase-3 draft of the PQ-only crate, based before `e908e78` | Not taken | Never merged into the grid; superseded by `e908e78` and `42336fa`, which 0.4.0 already matched |

Ported up to grid `3bee265`. No source or test change was pending, so the
port changed nothing in `src/` or `tests/` for 0.5.0.

## What the grid's copy still lacks

These were found during the 0.4.0 sync and in the post-quantum security
review. Each is written up as a concrete change for the-grid's
`crates/zid` in [`upstream-proposals.md`](upstream-proposals.md), which
gives every proposal's status. **All are fixed in ZID 0.5.0 and open in
the grid** as of `3bee265`, except where a line says otherwise.

- **No known-answer vectors in the grid** (proposal 1): the grid's tests
  compare the code only with itself, so a changed label or hash passes.
- **Version clash** (proposal 2): the grid's crate is 0.3.0, the number of
  this repo's different hybrid 0.3.0.
- **`CryptoError` is not `#[non_exhaustive]`** (proposal 3).
- **`MachinePublicKey::signing_key()`** returns a verifying key (proposal
  4). Removed in ZID 0.5.0, with no replacement.
- **The grid's README example is not compiled** (proposal 5).
- **Two `rand_core` versions and rand 0.8** (proposal 6) through
  `shamir-vault`.
- **`shamir-vault` handles the root key unsafely** (proposal 7):
  variable-time field arithmetic, nothing zeroized, and a share with x = 0
  that lets one tampered share choose the recovered key.
- **Shamir coefficients come from a caller RNG** (proposal 8).
- **The manifest's minimum versions** allow releases with RustSec
  advisories and do not build (proposal 9).
- **Seven crates compiled twice** (proposal 10), because ZID's hashing is
  on the older RustCrypto generation.
- **A machine DID covers only the ML-DSA key, with SHA3-256
  fingerprints** (proposal 11): the KEM key, capabilities and epoch can be
  swapped, and nothing ties a machine to its identity.
- **Recovery from shares never checks the identity** (proposal 12).
- **No signing contexts** (13), **an unbound shared secret** (14),
  **unenforced capabilities** (15), smaller hardening including a
  quadratic-time `from_did` on long input (16), and calls to hidden and
  hazmat APIs (17; in ZID 0.5.0 isolated and documented, the RustCrypto
  requests not filed).
- Records, not ZID changes: an evaluation of **SLH-DSA** for the identity
  key (18; ML-DSA-87 only stays the decision), **forward secrecy** as
  requirements on the grid's messaging protocol (19), and the grid's
  **XChaCha20-Poly1305 and Argon2id key wrapping** (20).

## Decisions

- ZID followed the grid's PQ-only fork in 0.4.0. The hybrid crate and
  zero-id compatibility ended with 0.3.0. Users who need hybrid keys stay
  on 0.3.
- **From 0.5.0 ZID diverges from the-grid** (the user's decision), and is
  integrated back later. The review's findings are fixed here first, in
  `src/` and the tests, instead of waiting for the-grid; they stay
  proposals for the grid's copy. This replaces two 0.4.0 decisions: that
  `src/` and `tests/it/` are copied unchanged so a sync is a plain
  `diff -r`, and that problems in the grid's code are fixed in the-grid
  first, not patched here.
- **The grid's changes are ported by hand, commit by commit, with a log**
  (above). A port never copies files over ZID's, and never changes a
  known-answer value.
- The known-answer vectors were recorded from grid `ce78353` and are never
  regenerated; a mismatch is handled as a compatibility break (see the
  warning above).
- The version is this repo's (0.4.0, then 0.5.0), not the grid's 0.3.0.
- The empty `[workspace]` table is kept so the crate builds when checked out
  inside another Cargo workspace, and `rust-version` stays this crate's own
  (1.88 since 0.8.0), not the grid workspace's.
