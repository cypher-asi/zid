# zid and the-grid

From 0.4.0 this crate **tracks the-grid's ZID**: the post-quantum-only fork
in the-grid's `crates/zid`. This document records which grid commit it
matches, what is this repo's own, what stays in the-grid, how to re-sync,
and problems found in the-grid that should be fixed there first.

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

## Matched commit

| | |
| --- | --- |
| the-grid commit | `ce78353d4f9cfbd8571f411b6209154c270d4091` (master, 2026-12-06) |
| Last change to `crates/zid` | `42336fa` (`crates/zid` is identical at `2c7150f` and `ce78353`) |
| Unmerged ZID work | None: the grid remote has only `master`, all PRs (1 to 12) are merged, and the old draft branch `aura/pq-phase-3-identity-crypto-4b9c4426` is gone |

`src/` and `tests/` here are byte-identical to `crates/zid/src` and
`crates/zid/tests` at that commit.

## What differs from the grid's crate

| File | Here | the-grid |
| --- | --- | --- |
| `Cargo.toml` | Grid manifest with `version = "0.4.0"` and an empty `[workspace]` table | `version = "0.3.0"`, a member of the grid workspace |
| `Cargo.lock` | This crate's own lock file | The grid workspace's lock file |
| `README.md` | Full README with layouts, examples (checked to compile) and this tracking note | Short crate README |
| `CHANGELOG.md`, `docs/`, `.gitignore`, `.cursor/` | This repo only | Not present |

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

```sh
# the-grid, read-only
git clone https://github.com/cypher-asi/the-grid.git /tmp/the-grid
cd /tmp/the-grid && git log --oneline -- crates/zid   # anything after 42336fa?

# copy the crate's sources over this repo's
rm -rf src tests
git -C /tmp/the-grid archive master crates/zid | tar -x -C /tmp
cp -r /tmp/crates/zid/src /tmp/crates/zid/tests .
diff /tmp/crates/zid/Cargo.toml Cargo.toml   # expect only version and [workspace]

cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Then update the matched commit here, the README and `CHANGELOG.md`, and
check the grid's unmerged branches (`git ls-remote`) for newer ZID work.

## Findings in the-grid

These were found during the 0.4.0 sync. They are not fixed here, so that
`src/` and `tests/` stay identical to the grid's. Fix them in the-grid's
`crates/zid` and sync again.

- **No known-answer vectors.** No test pins derived keys, fingerprints,
  DIDs or encodings to fixed bytes. A change to a derivation label, the
  HKDF hash or a seed length would pass every test while silently changing
  every user's keys. Add vectors for a fixed NeuralKey (identity vk
  fingerprint, machine public key hash, DID).
- **Version clash.** The grid's crate is 0.3.0, the same number as this
  repo's different hybrid 0.3.0. Bump it to 0.4.0.
- **`CryptoError` is not `#[non_exhaustive]`.** Every new error variant is a
  breaking change for downstream `match`es.
- **`MachinePublicKey::signing_key()`** returns an `IdentityVerifyingKey`.
  The name suggests a secret key. `verifying_key()` would be clearer.
- **The crate README example is not compiled.** The crate has no doctests.
  This repo's README examples were checked once by hand. Including the
  README as crate docs (`#![doc = include_str!("../README.md")]`) would test
  them.
- **Two `rand_core` versions.** ml-dsa and ml-kem use rand_core 0.10, and the
  Shamir API takes a rand 0.8 (rand_core 0.6) RNG because `shamir-vault`
  needs it. Minor, but callers need both `rand` and `getrandom` stacks.

## Decisions

- zid follows the grid's PQ-only fork. The hybrid crate and zero-id
  compatibility end with 0.3.0. Users who need hybrid keys stay on 0.3.
- `src/` and `tests/` are copied unchanged, including the crate-level docs,
  so a later sync is a plain `diff -r`. This repo's additions live only in
  the README, CHANGELOG, `docs/`, `Cargo.lock` and the two `Cargo.toml`
  lines.
- The version is 0.4.0, not the grid's 0.3.0 (see above).
- The empty `[workspace]` table is kept so the crate builds when checked out
  inside another Cargo workspace.
- Problems in the grid's code are recorded above and fixed in the-grid
  first, not patched here.
