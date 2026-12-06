# zid and the-grid

From 0.4.0 this crate **tracks the-grid's ZID**: the post-quantum-only fork
in the-grid's `crates/zid`. This document records which grid commit it
matches, what is this repo's own, what stays in the-grid, how to re-sync,
and problems found in the-grid that should be fixed there first.

**After 0.4.0 zid diverges from the-grid** (the user's decision): the
security review's proposals are implemented here for 0.5.0: so far
proposals 3, 7, 11 and 13 to 17 (see `CHANGELOG.md`). The matched commit below
describes 0.4.0; `src/` and `tests/it/` are no longer byte-identical to the
grid's, and a change taken from the grid is merged by hand and must pass
`tests/known_answers.rs` unchanged.

## History

- 2026-02-26: zid was extracted from the-grid (grid commit `21a3f9c`) as a
  hybrid crate (Ed25519 + ML-DSA-65, X25519 + ML-KEM-768, zero-id
  derivation). The grid used it as a git dependency pinned to `346a9f4`.
- 2026-12-06: in PQ hardening phase 3 (grid `e908e78`, `42336fa`,
  `98a0dee`) the grid vendored zid back as `crates/zid`, a PQ-only fork that
  also called itself 0.3.0. This repo then released its own hybrid 0.3.0
  with only the algorithm-independent hardening, checked against grid
  `2c7150f`.
- 2026-12-06: the user decided zid should follow the grid's fork. 0.4.0
  replaces the hybrid crate with it. Zero-id compatibility is dropped on
  purpose (see `CHANGELOG.md`).
- After 0.4.0: this repo added its own tests on top of the grid's:
  `tests/readme.rs` (README examples) and `tests/known_answers.rs` with
  `tests/vectors/` (known-answer vectors recorded from grid `ce78353`).

## Matched commit

| | |
| --- | --- |
| the-grid commit | `ce78353d4f9cfbd8571f411b6209154c270d4091` (master, 2026-12-06) |
| Last change to `crates/zid` | `42336fa` (`crates/zid` is identical at `2c7150f` and `ce78353`) |
| Unmerged ZID work | None: the grid remote has only `master`, all PRs (1 to 12) are merged, and the old draft branch `aura/pq-phase-3-identity-crypto-4b9c4426` is gone |

`src/` and `tests/it/` here are byte-identical to `crates/zid/src` and
`crates/zid/tests/it` at that commit. The grid's `crates/zid/tests` holds
only `it/`; everything else under `tests/` here belongs to this repo.

## What differs from the grid's crate

| File | Here | the-grid |
| --- | --- | --- |
| `Cargo.toml` | Grid manifest with `version = "0.4.0"`, an empty `[workspace]` table, and this repo's dependency floors: every requirement at the `Cargo.lock` version, no `shamir-vault` (proposal 7), two floor-only dependencies (`num-traits`, `zeroize_derive`), `hkdf` 0.13, `sha2` 0.11 and `sha3` 0.12 (proposal 10), `resolver = "3"` and a rand 0.9 floor for tests and corrected comments on the `ml-dsa` and `ml-kem` pins | `version = "0.3.0"`, a member of the grid workspace, loose minimum versions |
| `src/sharing/shamir.rs`, `src/sharing/gf256.rs`, `src/sharing/mod.rs` | zid's own constant-time GF(256) Shamir engine (proposal 7, by the user's decision to diverge): x = 0 and wrong lengths refused at decode, new 38-byte checksummed shares numbered by x, 0.4.0 shares still read. Public API unchanged | `shamir-vault` 1.3, any share length from 2 bytes, x = 0 accepted |
| `deny.toml` | This crate's own policy, including the ban on classical public-key crates | The grid workspace's `deny.toml` |
| `Cargo.lock` | This crate's own lock file | The grid workspace's lock file |
| `README.md` | Full README with layouts, examples (compiled and run by `tests/readme.rs`) and this tracking note | Short crate README, example not compiled |
| `tests/readme.rs` | This repo only: compiles and runs every README `rust` example and fails if one no longer matches its copy | Not present |
| `tests/known_answers.rs` | This repo only: pins seeds, encodings, fingerprints, DIDs, KEM decapsulation, stored signatures and Shamir recombination to recorded bytes | Not present (no known-answer tests) |
| `tests/vectors/` | This repo only: the large expected values for `tests/known_answers.rs` and how they were made | Not present |
| `CHANGELOG.md`, `docs/`, `.gitignore`, `.cursor/` | This repo only, including the security review record `docs/security-review-post-quantum.md` | Not present |

Why the version differs: this repo already released a hybrid 0.3.0, which
is a different API with different keys. Publishing the grid's crate as
0.3.0 again would give one version two meanings, so it is 0.4.0 here. If
the grid's crate moves past 0.4.0, match its version on the next sync.

## Left in the-grid

These use zid but are grid application code, so they are not part of this
crate:

| Code in the-grid | What it is |
| --- | --- |
| `crates/grid-programs/zid` | ZID descriptors and messages (`ZidDescriptor`, `ZidMessage`) |
| `crates/grid-crypto` key envelopes | ML-KEM-1024 + HKDF-SHA-512 + XChaCha20-Poly1305 sector key envelopes, signed with ML-DSA-87 |
| `crates/zode-bin/src/vault/` | Vault v2: Argon2id-encrypted root key, Shamir shares only on export, keygen on large-stack threads |
| `crates/grid-programs/interlink` channel keys, `zode-bin` `interlink_auth` | Channel key distribution and authentication built on `Fingerprint` and machine keys |
| Sector writer signatures and channel modes (`grid-sdk`, `zode`) | Append authentication with ML-DSA-87 |
| `docs/spec/v0.3.0/z2z.md` | z2z wire protocol spec; uses `did:zid` fingerprints |
| `deny.toml`, workspace wiring | Grid build configuration |

## How to re-sync

> **Do not run this re-sync now:** it would erase the proposal work in [`proposals-implementation-plan.md`](proposals-implementation-plan.md); PKG-5 replaces it with porting the-grid's changes since `42336fa`.

Only `src/` and `tests/it/` are replaced. Never delete or overwrite
`tests/readme.rs`, `tests/known_answers.rs` or `tests/vectors/`: they are
this repo's, and the known-answer tests are what tells you whether the
grid's change is compatible.

```sh
# the-grid, read-only
git clone https://github.com/cypher-asi/the-grid.git /tmp/the-grid
cd /tmp/the-grid && git log --oneline -- crates/zid   # anything after 42336fa?
git -C /tmp/the-grid archive master crates/zid | tar -x -C /tmp
ls /tmp/crates/zid/tests      # expect only `it`; anything else is new grid test code

# in this repo: replace the grid-owned parts only
rm -rf src tests/it
cp -r /tmp/crates/zid/src src
cp -r /tmp/crates/zid/tests/it tests/it
diff -r /tmp/crates/zid/src src            # expect no output
diff -r /tmp/crates/zid/tests/it tests/it  # expect no output
diff /tmp/crates/zid/Cargo.toml Cargo.toml # expect version, [workspace] and this
                                           # repo's dependency floors (keep them)

# checks: this repo's tests first, then everything
cargo test --all-features --test known_answers --test readme
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo audit
cargo deny --all-features check
```

Do not copy the grid's `Cargo.toml` over this one. Take over only what the
grid changed (a new dependency, feature or pin), and keep this repo's
version floors, floor-only dependencies and comments until the grid's
manifest carries them (proposal 9). After any manifest change, run the
minimal-versions check in
[`security-review-post-quantum.md`](security-review-post-quantum.md#commands).

If the grid adds test files outside `crates/zid/tests/it`, copy them under
`tests/it/` and wire them into `tests/it/main.rs` by hand, and record that
here.

> **Warning: a `known_answers` failure after a re-sync is not a test to
> fix.** It means the grid's code now produces different keys, seeds,
> fingerprints, DIDs, encodings or KEM outputs for the same inputs, or no
> longer accepts stored signatures or shares. Every user's keys and DIDs
> would change. Do **not** regenerate `tests/vectors/` or edit the expected
> constants in `tests/known_answers.rs`. Stop the sync, find the grid commit
> that changed the output, and raise it in the-grid. Ship it here only as a
> deliberate new derivation version that keeps the old one, with its own
> new vectors next to the existing ones.

A `readme` failure means the public API changed under a README example.
Update the example in `README.md` and its copy in `tests/readme.rs`
together.

Then update the matched commit here, the README and `CHANGELOG.md`, and
check the grid's unmerged branches (`git ls-remote`) for newer ZID work.

## Findings in the-grid

These were found during the 0.4.0 sync. They are not fixed here, so that
`src/` and `tests/it/` stay identical to the grid's. Each one is written up
as a concrete change for the-grid's `crates/zid` in
[`upstream-proposals.md`](upstream-proposals.md). Fix them in the-grid and
sync again.

- **No known-answer vectors in the grid.** This repo now pins outputs in
  `tests/known_answers.rs`, but the grid's own tests still compare the code
  only with itself, so a changed label or hash passes there.
- **Version clash.** The grid's crate is 0.3.0, the same number as this
  repo's different hybrid 0.3.0.
- **`CryptoError` is not `#[non_exhaustive]`.** Every new error variant is a
  breaking change.
- **`MachinePublicKey::signing_key()`** returns a verifying key. Removed
  here in 0.5.0, with no replacement.
- **The grid's README example is not compiled.** This repo's README
  examples are now compiled and run by `tests/readme.rs`; the grid's are not.
- **Two `rand_core` versions.** Shamir pulls in rand 0.8 / rand_core 0.6
  through `shamir-vault` next to the rand_core 0.10 of ml-dsa and ml-kem,
  and that rand 0.8 needs to be at least 0.8.6 (RUSTSEC-2026-0097). Fixed
  here: rand 0.8 left with proposal 7, and rand_core 0.6 with proposal 8.

The post-quantum security review
([`security-review-post-quantum.md`](security-review-post-quantum.md))
added these, as proposals 7 to 10:

- **`shamir-vault` handles the root key unsafely**: variable-time field
  arithmetic, nothing zeroized, and a share with x = 0 that lets one
  tampered share choose the recovered key. Fixed here in `src/sharing/`
  (proposal 7); the grid still has it.
- **Shamir coefficients come from a caller RNG**, and `shamir_split` does
  not require a cryptographic one. Fixed here in 0.5.0 (proposal 8): they
  come from `getrandom`.
- **The manifest's minimum versions** allow releases with RustSec
  advisories and do not build. Fixed in this repo's `Cargo.toml`; the
  grid's still has them.
- **Seven crates compiled twice**, because zid's hashing is on the older
  RustCrypto generation. Fixed here in 0.5.0 (proposal 10).

Its code and design part added proposals 11 to 20 (see the table at the
top of [`upstream-proposals.md`](upstream-proposals.md) for what each
breaks):

- **A machine DID covers only the ML-DSA key**; the KEM key, capabilities
  and epoch can be swapped, and nothing ties a machine to its identity.
  With **SHA3-256 fingerprints**, which CNSA 2.0 does not approve as a
  general-purpose hash, this becomes one DID and wire-format version bump
  designed so that algorithms can be replaced (proposal 11). Fixed here in
  0.5.0: v3 DIDs (SHA-384, with role ids, covering both machine keys),
  `MachinePublicKey` version 2 and an identity-signed `MachineCertificate`;
  the grid still has v2 DIDs.
- **Recovery from shares never checks the identity** (proposal 12). Fixed
  here in 0.5.0: every recovery that uses the key takes the expected
  identity.
- **No signing contexts** (proposal 13), **an unbound shared secret**
  (14), **unenforced capabilities** (15), smaller hardening including a
  quadratic-time `from_did` on long input (16), and calls to hidden and
  hazmat APIs (17).
- An evaluation of **SLH-DSA** for the identity key (18), **forward
  secrecy** as requirements on the grid's messaging protocol (19), and the
  grid's **XChaCha20-Poly1305 and Argon2id key wrapping**, which is outside
  zid (20).

## Decisions

- zid follows the grid's PQ-only fork. The hybrid crate and zero-id
  compatibility end with 0.3.0. Users who need hybrid keys stay on 0.3.
- `src/` and `tests/it/` are copied unchanged, including the crate-level
  docs, so a later sync is a plain `diff -r`. This repo's additions live
  only in the README, CHANGELOG, `docs/`, `Cargo.lock`, `deny.toml`,
  `Cargo.toml` (version, `[workspace]` and the dependency floors) and its
  own tests (`tests/readme.rs`, `tests/known_answers.rs`,
  `tests/vectors/`).
- The known-answer vectors were recorded from grid `ce78353` and are never
  regenerated; a mismatch is handled as a compatibility break (see the
  warning above).
- The version is 0.4.0, not the grid's 0.3.0 (see above).
- The empty `[workspace]` table is kept so the crate builds when checked out
  inside another Cargo workspace.
- Problems in the grid's code are recorded above and fixed in the-grid
  first, not patched here.
