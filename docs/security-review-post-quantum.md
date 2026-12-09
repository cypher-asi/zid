# Post-quantum security review of zid 0.4.0

One record for the whole review. It has two parts, by two reviewers:

| Part | Subject | Reviewer | State |
| --- | --- | --- | --- |
| 1 | The dependency tree | REV71 | Written below; final statuses as released in 0.5.0 |
| 2 | zid's own code and design | REV72 | Written below; final statuses as released in 0.5.0 |

Reviewed: zid 0.4.0 at commit `b6d1803` (`src/` and `tests/it/` equal to
the-grid `ce78353`), December 2026. Neither part changed `src/` or
`tests/it/`. The findings were acted on by RUS600;
"re-checked here" below means re-run for this record on the same commit and
on the tree after the changes.

The fixes were released in zid 0.5.0. Every finding below carries its
final status for that release; what stays open, and the decisions taken
when 0.5.0 was cut, are under [Released in zid
0.5.0](#released-in-zid-050).

Findings keep the reviewers' ids (H high, M medium, L low, N note). Part 2
has its own ids; where both parts use the same id, say "dependency M1" or
"code M1".

## Decisions

1. `src/` and `tests/it/` stay a byte-for-byte copy of the-grid's
   `crates/zid`. A finding in that code becomes a numbered proposal in
   [`upstream-proposals.md`](upstream-proposals.md), not a local patch.
   **Superseded:** the user decided that zid diverges from the-grid for
   now, so the proposals were implemented in this repo and released in
   zid 0.5.0; see
   [Fixed in zid 0.5.0](#fixed-in-zid-050-proposals-3-11-and-13-to-17)
   and [Released in zid 0.5.0](#released-in-zid-050). Changes made in
   the-grid are now ported by hand (`the-grid-differences.md`).
   Proposal 7 (zid's own Shamir engine, without its API changes) is
   described under [After proposal 7](#after-proposal-7), and the shares
   API and dependency package (proposals 8, 10, 12 and the API part of 7)
   under [Fixed in zid 0.5.0: proposals 7 (API), 8, 10 and
   12](#fixed-in-zid-050-proposals-7-api-8-10-and-12).
2. zid's dependency tree is post-quantum only. `deny.toml` bans classical
   public-key crates by name; removing an entry needs a security review
   recorded here.
3. `Cargo.toml` names, for every direct dependency, the version in
   `Cargo.lock`, and sets floors for the transitive crates that would
   otherwise resolve to a flagged or non-building version. Both
   minimal-versions resolutions must stay free of RustSec advisories and
   pass the tests.
4. `ml-dsa` and `ml-kem` being unaudited and pre-1.0 is an accepted, stated
   risk (H3). It limits what zid may claim: see
   [the wording](#h3-ml-dsa-and-ml-kem-are-unaudited-and-pre-10).
5. Part 1 states nothing about CNSA 2.0 as verified: its reviewer could
   not read the NSA documents. Part 2 checked the statements that matter
   against the documents listed under [Sources](#sources), as read by ENG37.
   Part 1's text is left as written, with corrections pointed to from
   Part 2.

Decisions 6 to 21 come from Part 2 and are [listed there](#part-2-decisions).

# Part 1: Dependencies

## Verdict

**No classical public-key cryptography anywhere in the tree**, in any
feature or target: no elliptic curves, RSA, DSA or finite-field
Diffie-Hellman. The public-key algorithms are ML-DSA-87 (`ml-dsa` 0.1.2)
and ML-KEM-1024 (`ml-kem` 0.3.4), which the reviewer found correct against
the final FIPS 204 and FIPS 203 test vectors. `cargo audit` and
`cargo deny` are clean.

The weak part was Shamir sharing of the root key: the `shamir-vault` crate
(H1) and the caller-supplied randomness (H2). H1 is **fixed in 0.5.0** by
zid's own engine (proposal 7, see [After proposal 7](#after-proposal-7)).
H2 is **fixed in 0.5.0** (proposal 8: the coefficients come from the OS
RNG). The rest was fixed in 0.5.0, is recorded as an accepted risk, or waits
on the user (L5).

## Findings

| Id | Finding | Status |
| --- | --- | --- |
| H1 | `shamir-vault` handles the root key in variable time and zeroizes nothing | Fixed in 0.5.0 (proposal 7): zid's own engine |
| H2 | Shamir coefficients come from a caller RNG with no `CryptoRng` bound on `shamir_split` | Fixed in 0.5.0 (proposal 8): coefficients from `getrandom`, no RNG parameter |
| H3 | `ml-dsa` and `ml-kem` are unaudited and pre-1.0; fixes ship without RustSec advisories | Accepted risk, with a watch list |
| M1 | Fingerprints and DIDs use SHA3-256 | Same as code M1: fixed in 0.5.0 (proposal 11): v3 DIDs use SHA-384; SHA3-256 remains only to compute and read v2 DIDs during migration |
| M2 | `deny.toml` banned no classical crate | Fixed in 0.5.0: 52 crates banned by name |
| M3 | Minimum versions in `Cargo.toml` allowed flagged releases | Fixed in 0.5.0; for the grid's manifest, proposal 9 |
| L1 | The `ml-dsa` pin comment understated the safe floor | Fixed in 0.5.0; for the grid, proposal 9 |
| L2 | `ml-kem` `hazmat` is on and zid calls `encapsulate_deterministic` | Same as code L7. Mitigated in 0.5.0 (proposal 17): isolated, documented and tested; the call stays until `ml-kem` offers a fallible alternative (request written, not filed) |
| L3 | Nine crates were compiled twice | Fixed in 0.5.0: `thiserror` here (`shamir-vault` 1.3.1), `getrandom` 0.2 (proposal 7), the rest proposals 8 and 10. The shipped build has one version of every crate |
| L4 | The `getrandom` backend is chosen by build flags | Nothing to fix; documented in the README |
| L5 | Nothing enforces `deny.toml` until CI runs | Open after 0.5.0, waiting on the user (a GitHub permission for the CI workflow) |
| N1 | `shamir-vault` ships no licence file | Fixed in 0.5.0: the crate is gone (proposal 7) |
| N2 | `shamir-vault` shuffles x-coordinates with a biased modulo | Fixed in 0.5.0: the crate is gone (proposal 7) |
| N3 | `shamir-vault` has `panic!` paths for zero inputs | Fixed in 0.5.0: the crate is gone (proposal 7) |

### H1: `shamir-vault` and the root key

`shamir-vault` multiplies and divides in GF(256) through log and exp tables
indexed by secret bytes, with early returns on zero, and keeps coefficients
and the rebuilt secret in buffers it never zeroizes. The tables are correct
(REV71: all 65,536 products). A timing or cache attack is **suspected, not
demonstrated**: nobody measured one. The crate has one owner, 2,389
downloads and no reverse dependencies, and no audit.

The code review added that `combine` accepts a share with x = 0. That was
executed for this record against zid 0.4.0: one forged share makes
`shamir_combine` return 32 bytes of the forger's choice, and
`verify_shares` reports the DID of that key. Wrong share lengths are
rejected, though late.

Status: **fixed in 0.5.0** by
[proposal 7](upstream-proposals.md#7-replace-shamir-vault): zid's own
constant-time, zeroizing GF(256) code replaced the crate, rejects x = 0
and refuses any share that is not 34 or 38 bytes when it is decoded. See
[After proposal 7](#after-proposal-7). Rejecting x = 0 does not
authenticate shares; since 0.5.0 every function that uses a key recovered
from shares compares it with the expected identity first (code H2,
proposal 12).

### H2: Shamir randomness comes from the caller

`shamir_split` takes `&mut dyn RngCore` (`rand_core` 0.6) with no
`CryptoRng` bound. `generate_identity` does require `RngCore + CryptoRng`
and passes its RNG to the split. With predictable coefficients one share
reveals the root key, and nothing detects it. The root key itself comes
from the OS RNG and is not affected.

Status:
[proposal 8](upstream-proposals.md#8-draw-the-shamir-coefficients-from-the-os-rng)
asks the-grid to draw the coefficients from `getrandom` and drop the
parameter. **Fixed in 0.5.0:** `shamir_split` and `generate_identity`
have no RNG parameter and fill the coefficients with `getrandom`; the
tests' reproducible split is `testkit::shamir_split_from_seed`. See
[Fixed in zid 0.5.0: proposals 7 (API), 8, 10 and 12](#fixed-in-zid-050-proposals-7-api-8-10-and-12).

### H3: `ml-dsa` and `ml-kem` are unaudited and pre-1.0

Both crates are RustCrypto's, at their newest versions, and passed the 110
NIST ACVP vectors the reviewer ran. Neither has had an independent audit,
and both are before 1.0. Security fixes have shipped in ordinary releases
with no RustSec advisory:

- `ml-dsa` 0.1.2: "Fixed constant time issues" (changelog, Security);
- `ml-kem` 0.3.3: "Eliminate secret-dependent CBD table lookups"; 0.3.4:
  hardened reduction, equality and zeroization;
- two GitHub advisories for `ml-dsa` from its release-candidate period that
  are not in RustSec (REV71's statement; not re-checked here).

So a green `cargo audit` does not show the next such fix.

Status: **accepted risk.** No pin changes; both are the newest.

What to watch, at least before each release and whenever a pin moves:

- new releases of `ml-dsa` and `ml-kem` on crates.io, and their
  `CHANGELOG.md` "Security" and "Fixed" sections;
- GitHub security advisories of `RustCrypto/signatures` and
  `RustCrypto/KEMs`, and of `module-lattice`, `ctutils` and `cmov`, which
  carry the arithmetic and the constant-time primitives;
- RustSec as well, but not alone.

A pin moves only together with `Cargo.lock`, and only if
`tests/known_answers.rs` passes unchanged.

Wording zid may use (decision 9): zid **"uses the CNSA 2.0 algorithms for
signatures and key establishment"** (ML-DSA-87, ML-KEM-1024), always with
both caveats next to it: the version 2 DIDs zid still reads for migration
are SHA3-256, which CNSA 2.0 does not approve as a general-purpose hash
(v3 DIDs use SHA-384), and the implementations are not validated. Never "CNSA 2.0 compliant", "meets" or "is validated for"
CNSA 2.0, and no FIPS validation claim. Part 2 checked this against the
documents (see [M4](#m4-algorithms-are-not-compliance)). Before 0.5.0 the
first caveat was that every fingerprint was SHA3-256; with the v2 DIDs it
goes in 0.6.0.

### M1: SHA3-256 fingerprints

Fingerprints and DIDs use SHA3-256 (`src/fingerprint.rs:26`); the reviewer
recalls CNSA 2.0 as asking for SHA-384 or SHA-512. This is a design
question about zid's own code. Status: confirmed against CNSA 2.0 FAQ
v2.2 in Part 2 as [code M1](#m1-sha3-256-fingerprints-and-dids); proposal
11. **Fixed in 0.5.0:** new (v3) fingerprints use SHA-384 from `sha2`,
which zid already used. SHA3-256 remains only to compute and read v2 DIDs
during migration, until 0.6.0.

### M2: No classical crate was banned

Nothing stopped a classical crate from entering through a new dependency or
a feature. Status: **fixed in 0.5.0.** `deny.toml` now denies 52 crates by
name: elliptic curves and what is built on them, RSA, DSA and their
big-integer crates, libraries and TLS stacks that bundle them, classical
hybrids, and the round-3 Kyber and Dilithium drafts. Beyond the reviewer's
list it has `curve25519-dalek-ng`, `ed25519-zebra`, `p224`, `bp256`,
`bp384`, `sm2`, `boring-sys`, `mbedtls`, `rustls-webpki` and
`pqc_dilithium`.

A list of names is a tripwire, not a proof. A crate under a new name, or
classical code vendored inside another crate, passes it; a new dependency
still has to be read.

### M3: Minimum versions allowed flagged releases

`Cargo.toml` named loose minimums, and `Cargo.lock` protects only this
repo's own builds: a project that depends on zid resolves against the
manifest. Reproduced at `b6d1803`:

| Resolution | Before | After |
| --- | --- | --- |
| `-Z minimal-versions`, audited | 97 packages; `rand` 0.8.5 (RUSTSEC-2026-0097), `keccak` 0.1.0 (RUSTSEC-2026-0012), `anyhow` 1.0.72 (RUSTSEC-2026-0190, in the lock file only, through `getrandom` 0.4.0's WASI dependencies) | 67 packages, no advisory |
| `-Z minimal-versions`, built | Does not build: `ml-dsa` 0.1.2 fails with `num-traits` 0.2.0 | Tests pass on stable and 1.87.0 with `-D warnings` |
| `-Z direct-minimal-versions` | Does not resolve: `zeroize = "1"` selects 1.0.0, which has no `derive` feature | Resolves, no advisory, tests pass on stable and 1.87.0 |

Also confirmed: `serde = "1"` allowed 1.0.172 to 1.0.183, whose
`serde_derive` package contains a precompiled `x86_64-unknown-linux-gnu`
executable (present in the published 1.0.172 and 1.0.183, absent from
1.0.171 and 1.0.184).

Status: **fixed in 0.5.0.**

- Every direct dependency names the version in `Cargo.lock`.
- Four floor-only dependencies, which zid's code does not use and which
  were already in the build: `rand` 0.8.6 (optional, with `shamir`),
  `keccak` 0.1.6, `num-traits` 0.2.19 (build failure, not an advisory) and
  `zeroize_derive` 1.4.3 (a lint warning that fails `-D warnings` builds).
  No feature set gains a crate or a crate feature from them.
- Since proposal 7: the `rand` floor is gone with `shamir-vault`, which
  pulled rand 0.8 in. A dev-dependency floor on `rand` 0.9.5 was added,
  because proptest asks for `rand = "0.9"` and a minimal resolution chose
  rand 0.9.0 (RUSTSEC-2026-0097, tests only).
- Since proposal 10: the `keccak` floor is gone too (sha3 0.12 uses
  keccak 0.2). zid 0.5.0 has two floor-only dependencies, `num-traits`
  and `zeroize_derive`.

Nothing remains that this repo cannot prevent, as of the advisory database
of 5 December 2026. Two limits:

- The bar is "no RustSec advisory, builds, tests pass". A minimal
  resolution still selects older transitive versions (for example `ctutils`
  0.4.7, `hybrid-array` 0.4.8, `keccak` 0.2.0, `cpufeatures` 0.2.5) that
  nobody reviewed and that H3 says may lack fixes without advisories.
  Consumers should take zid's `Cargo.lock` versions or newer.
- The grid's manifest is unchanged until it takes
  [proposal 9](upstream-proposals.md#9-carry-the-dependency-floors-in-the-grids-manifest).
  When porting a grid change, keep this repo's `[dependencies]`.

### L1: The `ml-dsa` pin comment

The comment named only RUSTSEC-2025-0144, as if any version from
0.1.0-rc.3 were safe. Status: **fixed in 0.5.0.** The comments on both pins now
name 0.1.2 and 0.3.3/0.3.4 and their unadvertised fixes, and say to read
the changelogs and GitHub advisories before moving a pin.

### L2: `ml-kem` `hazmat` and deterministic encapsulation

zid enables `ml-kem`'s `hazmat` feature and calls
`encapsulate_deterministic` with its own `getrandom` bytes
(`src/ops/encapsulation.rs:131-140`). Status: the same as
[code L7](#l7-hidden-and-hazmat-api-calls); proposal 17, mitigated in 0.5.0
as far as zid can go.

### L3: Duplicate crates

Nine crates were compiled in two versions: `cpufeatures`, `crypto-common`,
`digest`, `getrandom`, `keccak`, `rand_core`, `sha3`, `thiserror`,
`thiserror-impl`. Status:

- `thiserror` and `thiserror-impl`: fixed first by moving to
  `shamir-vault` 1.3.1, and gone with the crate since proposal 7. The two published packages were compared: 1.3.1
  changes `thiserror` from 1 to 2, drops the `use core as std;` line that
  `thiserror` 1 needed, and adds a CI workflow file; the algorithm code is
  identical. All tests, including the stored-share known-answer test, pass
  unchanged. H1 applies to 1.3.1 exactly as to 1.3.0.
- `getrandom` 0.2: out of the shipped build since proposal 7 removed
  `shamir-vault` and rand 0.8, and out of the tests since proposal 8
  removed the rand 0.8 dev-dependency.
- The other six: proposal 8 (`rand_core` 0.6 was the Shamir API's RNG
  type) and
  [proposal 10](upstream-proposals.md#10-move-to-hkdf-013-and-sha2-011)
  (the rest). **Fixed in 0.5.0:** `cargo tree -d` shows no duplicate in
  the shipped build. In the tests, proptest's rand 0.9 still adds
  `rand_core` 0.9 and `getrandom` 0.3 (with `r-efi` 5); those stay
  warnings in `cargo deny`.

### L4: The `getrandom` backend is chosen at build time

For integrators. All of zid's entropy (root key, hedged signing,
encapsulation) comes from `getrandom` 0.4. Its backend is selected by the
final binary's build configuration (`--cfg getrandom_backend="..."`), not
by zid. A build can select `custom` or `extern_impl` and supply its own
entropy source, and zid cannot tell. The `unsupported` backend makes every
call fail, so it breaks zid rather than weakening it (all REV71's reading
of `getrandom` 0.4.3). Whoever builds the final binary owns this: do not
set a `getrandom_backend` unless the platform needs one, and treat a custom
source as part of the key-generation code.

Status: nothing to fix here. Documented in the README's Security section
(decision 10).

### L5: Nothing enforces the policy yet

`deny.toml`, `cargo audit` and the minimal-versions checks run only when
someone runs them. The CI workflow exists on another branch and waits for a
GitHub permission only the user can grant. Status: **open, waiting on the
user.** The commands CI should run are [below](#commands).

**Since 0.7.1:** `.github/workflows/ci.yml` runs the commands below on
every push and pull request to `main` and `master`, and
`.github/workflows/advisories.yml` runs the advisory checks daily. The
workflows are in the repository; whether they run depends on the host
(Actions enabled, and the branch they are merged to), which is still the
user's to set.

### N1 to N3: more on `shamir-vault`

No licence file in the package (N1), a slightly biased shuffle of the
public x-coordinates (N2), and `panic!` on zero inputs in `div` and
`eval_polynomial`, with no path from zid found and none proven absent (N3).
None is a vulnerability alone. Status: **fixed in 0.5.0**, the crate is gone
(proposal 7).

## What was checked, and how

### Reported by REV71 as sound

At `b6d1803`, with `cargo audit` 0.23.0 (1,617 advisories, database of
5 December 2026) and `cargo deny` 0.22.3:

- `Cargo.lock` had 70 packages, 62 reachable across all targets and
  features; every name was checked by hand against a list of classical
  crypto crates. The 8 never compiled: `der`, `pkcs8`, `spki`, `const-oid`,
  `base64ct`, `block-buffer` 0.12, `tinyvec`, `tinyvec_macros`.
- `cargo audit` and `cargo deny` clean. Nothing yanked or unmaintained.
- Every source is crates.io with a checksum; lock format 4; no git
  dependencies.
- Entropy for key generation, signing and encapsulation is `getrandom`
  0.4.3; `getrandom` 0.2.17 is reachable only through dev-dependencies.
- 110 NIST ACVP vectors passed for ML-KEM-1024 and ML-DSA-87.
- The Shamir field tables are correct for all 65,536 products.

### Reported by REV71 as partly checked

- Of 11 build scripts (`libc`, `proc-macro2`, `quote`, `serde`,
  `serde_core`, `thiserror` twice, `zerocopy`, `generic-array`,
  `num-traits`, `getrandom`), only `getrandom`'s was read.
- The proc macros (`serde_derive`, `zeroize_derive`, `thiserror-impl`
  twice) were not read.

### Re-checked here

Before the changes, at `b6d1803`:

- `cargo audit` 0.23.0 (same database) and `cargo deny` 0.22.3: clean.
- Both minimal-versions resolutions, as in the M3 table.
- `shamir-vault` 1.3.0 `src/lib.rs` read for H1 and N2, N3; the x = 0
  forgery and wrong share lengths executed against zid (results under H1).
- crates.io on 2026-12-06 for `shamir-vault`: one owner, 2,389 downloads,
  no reverse dependencies, no licence file in the package.
- The signatures of `shamir_split` and `generate_identity`.
- The `ml-dsa` 0.1.2 and `ml-kem` 0.3.3/0.3.4 changelog entries, read in the
  published packages.
- The `serde_derive` precompiled binary, in the published packages.

After the changes:

- `Cargo.lock` has 68 packages, 60 reachable across all targets and
  features, the same 8 never compiled; no package name in it is on the ban
  list. The only version change is `shamir-vault` 1.3.0 to 1.3.1.
- `getrandom` 0.2.17 is still reachable only through dev-dependencies.
- The ban list works: in a scratch copy with `ed25519-dalek` added,
  `cargo deny check bans` fails on `ed25519-dalek`, `ed25519` and
  `curve25519-dalek`.
- `cargo tree` for default, no-default and all features, compared before
  and after: no crate and no crate feature added by the floor-only
  dependencies.
- `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features
  --locked -- -D warnings`, and `cargo test --all-features --locked` with
  `RUSTFLAGS=-D warnings` on stable (1.100.1) and on 1.87.0: pass.
- `cargo audit` and `cargo deny --all-features check`: clean.
- Both minimal-versions resolutions: no advisory, `cargo deny` clean, tests
  pass on stable and 1.87.0.

### Not verified by anyone

- **NSA guidance.** The reviewer could not open nsa.gov or
  media.defense.gov (HTTP 403). Everything this record says about CNSA 2.0
  is from the reviewer's memory, including which algorithms and hash sizes
  it names.
- The body of NIST IR 8547, and the errata of FIPS 203 and FIPS 204.
- **Constant-time behaviour of any compiled code.** The claims for
  `ml-dsa`, `ml-kem`, `ctutils` and `cmov` are those crates' own. No
  binary was inspected and no timing was measured, for them, for
  `shamir-vault`, or for zid's own GF(256) code that replaced it.
  **Since inspected, for zid's own code only:** see [Compiled code
  inspected for zid 0.7.1](#compiled-code-inspected-for-zid-071). Still
  no timing measured, and nothing inspected inside `ml-dsa` or `ml-kem`.
- The ACVP signature-generation vectors for ML-DSA. Only key generation and
  signature verification were run.
- Ten of the eleven build scripts and all four proc macros (above).
- The two release-candidate GitHub advisories for `ml-dsa` (H3).
- That `hkdf` 0.13 and `sha2` 0.11 produce the same outputs in zid
  (proposal 10). **Since checked:** zid 0.5.0 builds on them, and every
  known-answer value (HKDF seeds, fingerprints, checksums, `derive_key`)
  passes unchanged.

## Commands

Run from the repository root. The first block is what
`.github/workflows/ci.yml` runs on every change (L5); keep the two in
sync.

```sh
set -e
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
for features in --all-features --no-default-features \
    "--no-default-features --features serde" \
    "--no-default-features --features shamir"; do
    cargo clippy --all-targets $features --locked -- -D warnings
    for toolchain in stable 1.88.0; do
        RUSTFLAGS="-D warnings" cargo +$toolchain test $features --locked
    done
done
for features in "" --no-default-features \
    "--no-default-features --features serde" \
    "--no-default-features --features shamir"; do
    for toolchain in stable 1.88.0; do
        RUSTFLAGS="-D warnings" cargo +$toolchain build $features --locked
    done
done
for toolchain in stable 1.88.0; do
    # The wipe checks, with optimization on.
    cargo +$toolchain test --release --all-features --locked --test share_allocations
done
cargo audit --deny warnings
cargo deny --all-features check
```

The test runs always have the `testkit` feature: zid's dev-dependency on
itself asks for it, and (since 0.7.1) for nothing else. Before 0.7.1 that
dev-dependency also switched the default features on, so
`cargo test --no-default-features --features testkit` ran the same tests
as `--all-features`, and no run covered the library without `serde` or
without `shamir`. The `build` loop is the library as a dependent builds
it, without `testkit`.

The minimal-versions check needs a nightly toolchain only to resolve, and
must not touch the committed `Cargo.lock`, so it runs in a copy:

```sh
set -e
for mode in minimal-versions direct-minimal-versions; do
    copy="$(mktemp -d)"
    git archive HEAD | tar -x -C "$copy"
    (
        cd "$copy"
        rm Cargo.lock
        cargo +nightly generate-lockfile -Z "$mode"
        cargo audit --deny warnings
        cargo deny --all-features check
        # The dependency ledger describes the committed Cargo.lock.
        RUSTFLAGS="-D warnings" cargo +stable test --all-features --locked -- --skip dependency_ledger
        RUSTFLAGS="-D warnings" cargo +1.88.0 test --all-features --locked -- --skip dependency_ledger
    )
    rm -rf "$copy"
done
```

If it fails after a dependency release, a new advisory or a new compiler:
raise the floor in `Cargo.toml` (a direct floor, or a floor-only dependency
with a comment saying which crate pulls it in and why), never add an
advisory ignore to make it pass.

Since the checks described under "Checks added after 0.8.0", `ci.yml`
also runs these on every change. They need `cargo-fuzz` 0.13.2 and the
nightly toolchain that `ci.yml` names, with its `miri` and `rust-src`
components:

```sh
set -e
nightly=nightly-2026-02-22
cargo audit --deny warnings --file fuzz/Cargo.lock
cargo deny --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
ZID_FUZZ_TOOLCHAIN=$nightly fuzz/run.sh 30
git diff --exit-code -- fuzz/Cargo.lock
# Miri on the fast unit tests: the command, with its list of name
# filters, is the last step of the `miri` job in ci.yml.
```

And `.github/workflows/assurance.yml` runs the long forms daily:

```sh
set -e
nightly=nightly-2026-02-22
seed=$(date +%s)   # the workflow uses its run id
PROPTEST_CASES=1024 PROPTEST_RNG_SEED=$seed \
    cargo test --release --all-features --locked --test properties
ZID_TIMING_SEED=$seed cargo test --release --all-features --locked \
    --test timing -- --ignored --test-threads 1 --nocapture
ZID_FUZZ_TOOLCHAIN=$nightly fuzz/run.sh 900
# Miri on the slow unit tests: three groups of test names, in the
# `miri` job of assurance.yml.
cargo +$nightly miri test --all-features --locked --lib -- --exact $tests
```

## After proposal 7

The user decided that zid diverges from the-grid for now, so
[proposal 7](upstream-proposals.md#7-replace-shamir-vault) landed here
(RUS607, package PKG-1), without its API changes. `shamir-vault` is
replaced by `src/sharing/gf256.rs` and `src/sharing/shamir.rs`.

What changed, against proposal 7's list:

1. Constant-time field arithmetic: multiplication by shift-and-xor with
   masks over 0x11b, inversion as `a^254` by a fixed chain. No table, no
   branch on a secret. Done.
2. Coefficients and the rebuilt secret in `Zeroizing` buffers; shares
   zeroized on drop. Done.
3. No `panic!`, indexing or slicing that can fail on outside data. Done.
4. Strict decoding: exactly 34 bytes (zid 0.4.0: index, 32 bytes, x) or
   38 bytes (below); index not 0; x not 0. `combine` refuses fewer than
   two shares, more than 255, x = 0 and duplicate x. Done.
5. Same field and the same 34-byte layout: the stored-share known-answer
   test passes unchanged; the field is also pinned by a test against
   `shamir-vault`'s exponent table. Done.
6. Tests: x = 0 and wrong lengths refused, multiplication checked against a
   reference for all 65,536 products. Done.
7. One number per share: `split` uses x = 1, 2, 3… and the index is x.
   0.4.0 shares keep their index, which recovery ignores. Done.
8. Checksummed encoding: `split` now writes version 1 shares,
   `0x01 ‖ x ‖ 32 bytes ‖ checksum`, where the checksum is the first 4
   bytes of SHA-512 over `"zid:shamir-share:v1" ‖ 0x01 ‖ x ‖ y`. Accidents
   only; tampering is proposal 12. Done. zid 0.4.0 cannot read these
   shares.
9. Fewer copies: `combine` reads shares in place. Done for the engine;
   `ShamirShare` kept `Clone` and `to_hex` still returned `String`, API
   changes for the breaking release. **Since done** (no `Clone`,
   `Zeroizing<String>`), with proposals 8 and 12.

Not changed at the time: the RNG parameter of `shamir_split` and
`generate_identity` (proposal 8), and the expected identity (proposal 12).
Both are done now; see [Fixed in zid 0.5.0: proposals 7 (API), 8, 10 and
12](#fixed-in-zid-050-proposals-7-api-8-10-and-12).

Dependencies: `shamir-vault` and the floor-only `rand` are gone from
`Cargo.toml`. rand 0.8 and `getrandom` 0.2 are no longer in any shipped
build (any feature); rand 0.8 stayed a dev-dependency because the tests
passed its RNGs to `shamir_split` (removed with proposal 8). `Cargo.lock` went from 80 to 79
packages. `BSD-2-Clause` left the `deny.toml` allow list: the only crate
using it (`zerocopy`, as one option of three) was reached through the
shipped rand 0.8.

Re-checked after the change (stable 1.100.1 and 1.87.0, nightly
1.102.0 for resolving):

- `cargo fmt --all -- --check`, `cargo clippy --all-targets
  --all-features --locked -- -D warnings`, and `cargo test --all-features
  --locked` with `RUSTFLAGS=-D warnings` on stable and 1.87.0: pass,
  known-answer tests unchanged.
- `cargo test --test properties -- --ignored share_with_x_zero_is_refused
  corrupted_share_never_recovers_other_secret`: pass, also with
  `PROPTEST_CASES=5000`.
- `cargo audit` 0.23.0 and `cargo deny` 0.22.3 `--all-features check`:
  clean.
- Both minimal-versions resolutions ([Commands](#commands)): no advisory,
  `cargo deny` clean, tests pass on stable and 1.87.0. Before the rand 0.9
  floor, `-Z minimal-versions` gave rand 0.9.0 (RUSTSEC-2026-0097, a
  warning, through proptest).

# Part 2: Code and design

Reviewer: REV72, by reading `src/` and `tests/it/` at `b6d1803`, where all
101 tests passed. REV72 changed nothing. RUS600 then ran every High and
Medium finding and most Low ones against zid 0.4.0 in a scratch test that
was not committed (decision 21); "executed" below means that run, with the
inputs given. Where the run differs from REV72's statement, the section
says so.

## Part 2 decisions

6. **zid stays post-quantum only.** No classical or hybrid mode is
   proposed. The CNSA 2.0 profile is not hybrid, and NSA "will not require
   NSS developers to use hybrid certified products for security purposes"
   (FAQ v2.2). A hedge against advances on lattices would be a second
   post-quantum foundation, never a classical one.
7. **The CNSA 2.0 profile stays the target.** The tension with other advice
   is recorded under [Algorithm foundations and
   replaceability](#algorithm-foundations-and-replaceability); zid follows
   the profile, and its hedge is replaceability.
8. **Algorithm replaceability is a requirement.** The one DID and
   wire-format bump (proposal 11) must let the signature scheme, the KEM
   and the fingerprint hash each be replaced later without another break of
   the same kind.
9. **CNSA 2.0 wording** everywhere in this repo: zid "uses the CNSA 2.0
   algorithms for signatures and key establishment" (ML-DSA-87,
   ML-KEM-1024), with both caveats next to it (SHA3-256 fingerprints;
   implementations not validated). Never "CNSA 2.0 compliant" or "meets
   CNSA 2.0". README, CHANGELOG and `docs/` were searched; the only
   stronger-sounding text was this record's own H3 wording, now aligned.
   Since 0.5.0 the first caveat is narrower: v3 DIDs use SHA-384, and
   SHA3-256 is left only in the v2 DIDs read for migration.
10. **The README carries a Security section** with what a caller must do
    today, one or two lines per point. It was written when every finding
    below was open in the shipped crate. In 0.5.0 it lists what is left
    to the caller after the fixes, eight duties: check machine
    certificates, pass the expected identity when recovering from shares,
    give each message its own signing purpose, use `derive_key`, trust
    capabilities only from a certificate, accept v2 DIDs only for
    migration, no forward secrecy, and the `getrandom` backend.
11. **H1 and M1 are one break (proposal 11).** The machine fingerprint
    covers both public keys with their algorithm ids, and an
    identity-signed machine-key certificate carries capabilities, epoch,
    identity id and machine id. Reason: capabilities and epoch are policy
    that changes over a key's life; inside the fingerprint, changing them
    would change the DID, and anyone holding the DID would have to be told
    again. The certificate authenticates them and also ties the machine to
    its identity, which nothing does today.
12. **Migration uses separate keys and credentials per algorithm**, not
    one composite DID or credential, in line with FAQ v2.2 ("should not use
    novel mechanisms to support multiple algorithms within a single
    certificate"). No strong reason for a composite was found.
13. **Shamir findings are merged** into proposals 7 and 8 rather than
    written twice: code H2 (format part), L5 (`shamir-vault` and copies) and
    L8 into 7; code M3 into 8. The identity check of code H2 is proposal 12.
14. **L4, L5 and L6 share proposal 16.** Reason: each is a small hardening
    of zid's own code, none breaks DIDs or wire formats, and they can land
    together in one change without a design discussion.
15. **M4 gets no proposal.** Reason: validation (NIAP, FIPS) is a property
    of a tested product, not something a change to the grid's crate can
    deliver. It is documented, and its seeds part is an open question.
16. **SLH-DSA is evaluated, not proposed for adoption** (proposal 18). The
    proposal opens with the fact that SLH-DSA is outside CNSA 2.0.
17. **The KEM has one foundation**, and no standardized alternative exists
    today. Recorded as a fact with its source, not as a proposal.
18. **Forward secrecy is the-grid's to solve above zid** (proposal 19,
    written as requirements on the grid's messaging protocol). zid's
    machine KEM keys are long-term keys.
19. **The grid's key wrapping** (XChaCha20-Poly1305, Argon2id) becomes
    proposal 20 for the-grid: AES-256 is the profile's only symmetric
    cipher.
20. **Pure ML-DSA, and SHA-2 for the next fingerprint.** Verified: zid
    signs with pure ML-DSA, not HashML-DSA, and uses SHA-3 in its own code
    only in the fingerprint. The signing-context proposal (13) uses pure
    ML-DSA's context parameter, not a pre-hash, and the v3 fingerprint
    (11) names SHA-384 or SHA-512 only.
21. **No test pins weak behaviour.** The reproductions are described in the
    proposals and here; none is committed, because a test that asserts a
    forgery works would have to be deleted by the fix.

## Part 2 verdict

**Signatures and key establishment are post-quantum, and only
post-quantum:** ML-DSA-87 and ML-KEM-1024, no classical public-key
primitive in `src/`, `tests/`, the features or `Cargo.lock`, and no hybrid
mode. Key derivation (HKDF-SHA-512 from a 256-bit OS-random root),
signing (hedged, pure ML-DSA) and decoding are careful.

**What zid's identifiers authenticate is too little.** A machine DID covers
only the ML-DSA key (H1), recovery from shares never checks which identity
it produced (H2), and a signature says nothing about role or purpose (M2).
All three were executed and held in zid 0.4.0, and were proposed to
the-grid. All three are fixed in zid 0.5.0; see the findings table.

## Part 2 findings

| Id | Severity | Finding | Status |
| --- | --- | --- | --- |
| H1 | High | A machine DID authenticates only the ML-DSA key | Fixed in 0.5.0 (proposal 11): the machine DID covers both public keys; a `MachineCertificate` authenticates capabilities, epoch and identity. README duty: check the certificate |
| H2 | High | Shares have no integrity; recovery never checks the identity | Fixed in 0.5.0: share format (proposal 7: x = 0 and wrong lengths refused, checksummed shares) and identity check (proposal 12: every recovery that uses the key takes the expected `Fingerprint`). README duty: pass an expected identity you already trust |
| M1 | Medium | Fingerprints and DIDs use SHA3-256 | Fixed in 0.5.0 (proposal 11): v3 DIDs use SHA-384; SHA3-256 remains only to read v2 DIDs during migration. Stated with the CNSA 2.0 wording |
| M2 | Medium | No signing context; roles share one key type | Fixed in 0.5.0: signatures (proposal 13) and DIDs (proposal 11, role id in the v3 fingerprint) |
| M3 | Medium | `shamir_split` accepts a non-cryptographic RNG | Fixed in 0.5.0 (proposal 8, same as dependency H2): no RNG parameter, coefficients from `getrandom` |
| M4 | Medium | Algorithm choice is not CNSA 2.0 compliance | Documented (decisions 9 and 15). Seeds: open question |
| L1 | Low | No forward secrecy | Not zid's to fix: proposal 19, for the grid's protocol. Documented in the README. The grid's z2z was read against it later: see "The grid's z2z transport, read against proposal 19" |
| L2 | Low | The shared secret is unbound; wrong-key decapsulation succeeds | Fixed in 0.5.0 (proposal 14): `derive_key`; implicit rejection documented |
| L3 | Low | Capabilities are advisory; `from_seeds` is public | Fixed in 0.5.0 (proposal 15) |
| L4 | Low | Entropy check leaks statistics and is not a health test | Fixed in 0.5.0 (proposal 16) |
| L5 | Low | Zeroization gaps | Fixed in 0.5.0: zid's own copies (proposal 16); `shamir-vault` and share copies (proposal 7); `ShamirShare` not `Clone`, `to_hex` returns `Zeroizing<String>` (the API part of proposal 7). Runtime memory not inspected |
| L6 | Low | `from_did` decodes input of any length | Fixed in 0.5.0 (proposal 16; bound 67 characters with v3 DIDs) |
| L7 | Low | Hidden and hazmat API calls | Mitigated in 0.5.0 (proposal 17): isolated, documented and tested. The two RustCrypto requests are written, not filed (needs a GitHub account) |
| L8 | Low | The share index byte is not the x-coordinate and is never checked | Fixed in 0.5.0 for new shares (proposal 7); 0.4.0 shares documented |
| N1 | Note | Epoch is big-endian in the KDF, little-endian on the wire | Settled in 0.5.0 (proposal 11): new formats are big-endian; the little-endian v1 encoding is only read |
| N2 | Note | The grid wraps keys with XChaCha20-Poly1305 and Argon2id | A matter for the-grid: proposal 20 |
| N3 | Note | No property tests | Fixed in 0.5.0: `tests/properties/`. Every open-finding test passes; none is ignored |

Part 2 findings were in code this repo copied (decision 1), so none was
fixed here at first. By the user's decision zid now diverges from the-grid:
proposals 3, 11 and 13 to 17 landed for 0.5.0 (see [Fixed in zid
0.5.0](#fixed-in-zid-050-proposals-3-11-and-13-to-17)), proposal 7 fixed
code L8 and the share-format part of code H2 and L5 (see [After proposal
7](#after-proposal-7)), and proposals 8 and 12 with the API part of 7
fixed the rest of code H2, M3 and L5 (see [Fixed in zid 0.5.0: proposals
7 (API), 8, 10 and 12](#fixed-in-zid-050-proposals-7-api-8-10-and-12)). The statuses in the table are
final for 0.5.0.

### H1: A machine DID authenticates only the ML-DSA key

`MachinePublicKey::fingerprint` (`src/keys/machine.rs:117-120`) fingerprints
the ML-DSA key alone; the 4173-byte encoding (`:152-161`) also carries the
ML-KEM key, capabilities and epoch, which no hash or signature covers.
Nothing certifies a machine key under its identity key. The grid's own
tests assert the DID's scope (`tests/it/dids.rs:44`) and that capabilities
do not change key material (`tests/it/derivation.rs:52`).

**Executed** (machine key with `SIGN`, epoch 7): in its encoding, replace
the ML-KEM key with another machine's, set capabilities to `FULL_DEVICE`
and epoch to 99. The result decodes, `did()` is unchanged, a secret
encapsulated to it is recovered by the attacker's key pair, the victim's
`decapsulate` returns `Ok` with a different secret, and a signature by the
victim still verifies under the forged key. Confirmed as stated.

Status: proposal 11; README duty 1. **Fixed in 0.5.0:** the v3 machine
fingerprint covers both public keys with their algorithm ids, so the
executed swap of the ML-KEM key changes the DID
(`machine_did_covers_kem_key` is no longer ignored). `MachinePublicKey`
version 2 holds only the two keys; capabilities, epoch and the identity
the machine belongs to are authenticated by a `MachineCertificate` that
the identity key signs. The README duty is now: verify the certificate.

### H2: Shares have no integrity, and recovery never checks the identity

`ShamirShare::from_bytes` (`src/sharing/shamir.rs:36-46`) checks only a
non-zero first byte; `combine` (`:99-125`) and `shamir-vault` accept any
consistent set; `sign_with_shares` and `derive_machine_keypair_from_shares`
(`src/sharing/shares_api.rs:83-117`) take no expected DID.

**Executed**, on a 2-of-3 and a 3-of-5 identity:

- a share with x = 0 and 32 chosen bytes, plus one honest share: the
  "recovered" root key is the chosen bytes, and `verify_shares` returns
  that key's DID;
- one bit flipped in one of three shares of a 3-of-5: no error;
  `verify_shares` returns a different DID, `sign_with_shares` signs with
  the wrong key (the signature does not verify under the real key), and
  `derive_machine_keypair_from_shares` succeeds;
- two shares of a 3-of-5: no error, a different DID.

**Corrections to REV72's statement:**

- "Share length is not enforced": not at decode, but a wrong length is
  refused later. Executed: two 20-byte shares fail with "expected 32 bytes,
  got 18"; mixed lengths fail with "all shares must have the same length".
  Proposal 7 still requires exactly 34 bytes at decode.
- "Fewer than threshold shares return a wrong key": true for two or more
  shares below the threshold (run with 2 of a 3-of-5). A single share is
  refused by `shamir-vault` ("shares must be between 2 and 255").

Status: the format part is **fixed in 0.5.0** (proposal 7): `from_bytes`
accepts exactly 34 or 38 bytes, refuses x = 0, and new shares carry a
checksum that refuses accidental damage. The identity check is **fixed in
0.5.0** (proposal 12): `verify_shares`, `sign_with_shares`,
`derive_machine_keypair_from_shares` and the new
`issue_machine_certificate_with_shares` take the expected identity's
`Fingerprint` and fail with `FingerprintMismatch` before the recovered key
is used. Each executed case above (bit flip, two shares of a 3-of-5, x = 0)
is now refused; `recovery_never_yields_other_identity` checks it. Only
`identity_from_shares` returns an unchecked identity, by name. README
duty 2 is now: pass an expected identity you already trust.

### M1: SHA3-256 fingerprints and DIDs

`Fingerprint::compute` (`src/fingerprint.rs:25-31`) is
`SHA3-256("zid:fingerprint:v2" ‖ alg_id ‖ vk)`. CNSA 2.0 FAQ v2.2: "No,
neither SHA-3 nor SHAKE are approved for use in CNSA 2.0 as a
general-purpose hash algorithm", "Use SHA-384 or SHA-512 for all
classification levels", with the only carve-out "SHA3-384 or SHA3-512
allowed for internal hardware functionality only (e.g., boot-up integrity
checks)" and "there are no current plans to allow SHA-3/SHAKE on a wider
scale". REV72 measured against FAQ v2.1; v2.2 confirms the finding.
REV72's security-category argument (SHA3-256 collision resistance as the
weakest link, from NIST IR 8547 Table 8) is REV72's reading and was not
re-checked here.

Status: proposal 11 (v3 fingerprint, SHA-384 or SHA-512 only, 48 bytes);
the CNSA 2.0 wording states the caveat. **Fixed in 0.5.0:** v3
fingerprints are `0x03 ‖ SHA-384(input)`, 49 bytes. SHA3-256 remains only
to compute (`fingerprint_v2()`) and read v2 DIDs during migration, until
0.6.0; the CNSA 2.0 caveat now says so.

### M2: No signing context, and roles share one key type

`sign_ml_dsa87` and `verify_ml_dsa87` (`src/ops/signing.rs:133-163`) always
pass an empty context, and the API offers none. Identity and machine keys
share one verifying-key type and fingerprint function
(`src/keys/machine.rs:128`). **Executed:** a machine key's signature
verifies through `MachinePublicKey::signing_key()` as an
`IdentityVerifyingKey`, both give the same DID, and the encoding
round-trips as an identity key. Confirmed.

Status: proposal 13 (contexts through pure ML-DSA's context parameter);
README duty 3. **Signatures fixed in 0.5.0:** every signature is made and
checked under a `SigningContext` `zid:v3:<role>:<purpose>`, and a key
accepts only contexts of its own role, so the executed replay now fails
(`machine_signature_does_not_verify_as_identity` in
`tests/it/signatures.rs`). `MachinePublicKey::signing_key()` is removed.
The DID half (one DID for both views of the same key) is **fixed in
0.5.0 by proposal 11**: the v3 fingerprint carries a role id (1 identity,
2 machine), so a machine DID never equals the identity DID of the same
ML-DSA key, and `machine_did_differs_from_identity_did_of_same_key` is no
longer ignored.

### M3: `shamir_split` accepts any RNG

Same finding as dependency H2. **Executed:** with an RNG that returns only
zeros, `shamir_split` succeeds and every share's 32 data bytes equal the
secret. `generate_identity` does require `RngCore + CryptoRng`
(`src/sharing/shares_api.rs:51`). Status: proposal 8; README duty 4.
**Fixed in 0.5.0:** no RNG parameter; the coefficients come from
`getrandom`. The README duty is gone.

### M4: Algorithms are not compliance

FAQ v2.2: "NSS is only considered compliant and quantum resistant when
using CNSA 2.0 algorithms in an NSA-approved manner, such as when validated
against an appropriate NIAP Protection Profile", and "NIAP and FIPS
validation are required in most circumstances". `ml-dsa` and `ml-kem` are
not validated, and zid is not.

**Open question, not a finding of fact:** zid generates ML-DSA and ML-KEM
keys from HKDF-SHA-512 seeds derived from one root, not from a fresh
approved random bit generator output per key. Whether that is within FIPS
203/204 key generation was not settled: REV72 believes it may be outside,
but is not certain and worked from memory of the FIPS text, and the NSA
documents read for this review were searched and say nothing about seeds
(the word does not appear in FAQ v2.2). On randomness, FAQ v2.2 says "all
commercial RNGs used in NSS must generally at least satisfy NIST SP 800-90
A, B, and C"; zid relies on the operating system's generator through
`getrandom` and cannot itself claim that.

Status: documented (decisions 9 and 15); no proposal.

### L1: No forward secrecy

Every machine KEM key for every epoch derives from the 32-byte root
(`src/ops/derivation.rs:47-63`), so a later compromise of the root or of a
threshold of shares decrypts every recorded ciphertext; epoch rotation
does not help. Confirmed by reading. zid is a key library, not a session
protocol. Status: proposal 19 (requirements on the grid's protocol); README
duty 7. Final for 0.5.0: not fixable inside zid, whose purpose is
recovery from the root secret; it stays a record for the-grid.

### L2: The shared secret is unbound

`SharedSecret::as_bytes` (`src/ops/encapsulation.rs:52`) is the raw KEM
output, bound to no recipient, bundle or purpose; the sender is anonymous.
**Executed:** `decapsulate` with the wrong key pair returns `Ok` with a
different secret (implicit rejection, as documented at `:147-148`).
Status: proposal 14; README duty 5. **Fixed in 0.5.0:**
`SharedSecret::derive_key` (HKDF-SHA-512 bound to a purpose, the
recipient's tagged public keys, the bundle and the output length),
`expose_raw` for the raw value and `as_bytes` deprecated; the docs of
`decapsulate` explain implicit rejection.

### L3: Capabilities are advisory

`MachineKeyPair::sign` and `decapsulate` (`src/keys/machine.rs:56`,
`src/ops/encapsulation.rs:149`) do not check `SIGN` or `ENCRYPT`.
**Executed:** a key pair with only `FETCH` signs and decapsulates, and the
public `MachineKeyPair::from_seeds` builds a key pair with `FULL_DEVICE`
and epoch `u64::MAX` from arbitrary seeds. Status: proposal 15; README
duty 6. **Fixed in 0.5.0:** `sign` needs `SIGN` and `decapsulate` needs
`ENCRYPT` (`CryptoError::CapabilityDenied`); `from_seeds` needs the
`testkit` feature. The docs say this guards the holder and proves nothing
to a verifier.

### L4: The entropy check

`NeuralKey::validate_entropy` (`src/keys/neural.rs:56-87`) returns early on
secret data and puts statistics of the rejected candidate in its error.
**Executed:** messages such as "Shannon entropy 2.00 bits/byte (minimum
3.5)" and "suspicious sequential pattern (run length 32)". It is a sanity
check, not an SP 800-90B health test, and a key recovered from shares is
never checked (`with_neural_key`, `src/sharing/shares_api.rs`, uses
`NeuralKey::from_bytes`). The candidate is discarded after a failure, so
the leak concerns a rejected value. Status: proposal 16. **Fixed in
0.5.0:** every check runs on every candidate and the error is a fixed
message with no number (`InsufficientEntropy` now holds a
`&'static str`); the docs call it a sanity check, not an SP 800-90B health
test. Keys recovered from shares are still not checked, on purpose (see
the 0.5.0 decisions).

### L5: Zeroization gaps

Confirmed by reading: `NeuralKey::from_bytes([u8; 32])` and the `testkit`
functions take secrets by value; `shared_secret`
(`src/ops/encapsulation.rs:123-128`) builds the secret in a stack array
before moving it; `combine` copies share data twice
(`src/sharing/shamir.rs:105-113`); `ShamirShare` is `Clone` and `to_hex`
returns a plain `String`; `shamir-vault` wipes nothing. Runtime memory was
not inspected. Status: proposal 16 (zid's own copies; **fixed in 0.5.0**:
`NeuralKey::from_bytes` and the `testkit` functions take `&[u8; 32]`, and
`shared_secret` fills the `SharedSecret` in place) and 7 (shares and
`shamir-vault`; **fixed in 0.5.0**: `combine` reads shares in place,
`ShamirShare` is not `Clone`, and `to_hex` returns `Zeroizing<String>`).

### L6: `from_did` decodes input of any length

`Fingerprint::from_did` (`src/fingerprint.rs:52-67`) base58-decodes the
whole suffix before checking that it is 32 bytes. **Executed** (release
build, one run each, 4-core AMD EPYC VM), suffix of repeated `z`: 10,000
characters 20 ms, 100,000 characters 2.0 s, 1,000,000 characters 200 s.
Decoding time grows with the square of the input, so one long string ties
up a thread for minutes. **Worse than reported:** REV72 listed it as an
input cap; it is a denial of service on any service that parses DIDs from
outside. A suffix of `1` characters decodes fast (100,000 in 0.2 ms), so
the cost depends on the content. The DID measured was 51 characters (43 after
`did:zid:`); a 32-byte value is at most 44 base58 characters, so a valid
DID is at most 52. Status:
proposal 16 (reject a suffix over 44 characters before decoding).
**Fixed in 0.5.0:** `from_did` refuses a longer suffix before decoding;
a 1,000,000-character suffix is now rejected at once
(`from_did_rejects_long_suffix_without_decoding` in `tests/it/dids.rs`).
With the 49-byte v3 fingerprints of proposal 11 the bound is 67
characters, the longest base58 encoding of 49 bytes, still checked before
decoding.

### L7: Hidden and hazmat API calls

Confirmed by reading `ml-dsa` 0.1.2 and `ml-kem` 0.3.4: `SigningKey::
expanded_key()` is `#[doc(hidden)]` (`ml-dsa` `src/signing.rs:123-125`),
called at `src/ops/signing.rs:139`; `encapsulate_deterministic` is hidden
unless `hazmat` is on (`ml-kem` `src/encapsulation_key.rs:43-45`) and is
called with zid's own `getrandom` bytes (`src/ops/encapsulation.rs:131-140`).
Both are correct today with exact pins and can change without notice in a
patch release. `tests/known_answers.rs` also uses
`encapsulate_deterministic`, on purpose, to pin a ciphertext. Status:
proposal 17 (dependency L2 is the same finding).

**Mitigated in 0.5.0:** each call sits in one small function with a comment on why it
is used and what must hold (`hedged_sign` in `src/ops/signing.rs`;
`encapsulate_with_os_randomness` in `src/ops/encapsulation.rs`), the pins
stay exact, and `ctx_is_passed_as_fips204_context` checks the hidden
signing path against `ml-dsa`'s public `verify_with_context`. The calls
themselves stay until the crates offer public replacements. The two
requests below are ready to file; filing needs a GitHub account, so they
were not filed for the release and are left to the user.

**Request 1, to `RustCrypto/signatures` (`ml-dsa`).** Title: "ml-dsa:
public hedged signing with a context string on `SigningKey`".

> In `ml-dsa` 0.1.2, `SigningKey` implements `Signer` (deterministic, empty
> context) but no randomized signer. Hedged signing, and any signing with a
> non-empty context, is only on `ExpandedSigningKey::sign_randomized(M,
> ctx, rng)` and `sign_deterministic(M, ctx)`, reached through
> `SigningKey::expanded_key()`, which is `#[doc(hidden)]`
> (`src/signing.rs:123-125`). FIPS 204 recommends the hedged variant and
> defines the context string for domain separation, so applications that
> follow it depend on a hidden method that may change in a patch release.
> Could `SigningKey` get public `sign_randomized(&self, msg, ctx, rng)`
> and `sign_deterministic(&self, msg, ctx)` that forward to the expanded
> key (or could `expanded_key()` be documented as stable)? A
> `RandomizedSigner` impl for `SigningKey` with an empty context would
> help too, but the context parameter is the part we need.

**Request 2, to `RustCrypto/KEMs` (`ml-kem`, or the `kem` trait crate).**
Title: "Fallible randomized encapsulation".

> `Encapsulate::encapsulate_with_rng` (`kem` 0.3.0, implemented by
> `ml-kem` 0.3.4 at `src/encapsulation_key.rs:78`) takes `R: CryptoRng`,
> which cannot fail, and `encapsulate()` wraps `SysRng` in `UnwrapErr`, so
> a failing OS generator panics. Callers that must return an error instead
> draw `m` themselves and call `encapsulate_deterministic`, which needs
> the `hazmat` feature (`src/encapsulation_key.rs:43-45`) and is exactly
> the footgun its warning describes. Could there be a
> `try_encapsulate_with_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R)
> -> Result<(Ciphertext, SharedKey), R::Error>` (and a `try_encapsulate()`
> over `SysRng` with the `getrandom` feature)? Then applications can turn
> `hazmat` off.

When either lands, move the pin together with `Cargo.lock`, switch the
call, and keep `tests/known_answers.rs` passing unchanged (it calls
`encapsulate_deterministic` on purpose and may keep `hazmat` as a
dev-only need).

### L8: The share index is not the x-coordinate

A share is `index ‖ 32 data bytes ‖ x`. **Executed** on a 3-of-5:
`(index, x)` were (1, 149), (2, 21), (3, 83), (4, 116), (5, 227); changing
a share's index to 200, and giving two shares the same index, both still
recovered the right identity. The index is never read. Status: **fixed
in 0.5.0** for new shares (proposal 7): `split` numbers shares 1, 2, 3… and
the number is x. A zid 0.4.0 share still decodes with its old index,
which recovery still ignores; the docs of `ShamirShare` say so.

### N1: Epoch byte order

The epoch is big-endian in the HKDF info (`src/ops/derivation.rs:47`) and
little-endian in the `MachinePublicKey` encoding (`src/keys/machine.rs:159`).
Harmless: each is used consistently. The README states both. Any v3 format
(proposal 11) should pick one.

**Settled in 0.5.0:** new formats are big-endian. The epoch in the
`MachineCertificate` is a u64 big-endian, like the HKDF info, and
`MachinePublicKey` version 2 carries no epoch. The little-endian version 1
encoding is only read, by `MachinePublicKeyV1`.

### N2: The grid's key wrapping

Outside zid; see [A matter for the-grid](#a-matter-for-the-grid-key-wrapping).

### N3: No property tests

There were no property tests for decoders or Shamir. Added after this
review in `tests/properties/` (proptest, fixed seed): derivation
separation, round trips and strict decoding for every public encoded type,
and threshold recovery from any subset of shares. The invariants that
0.4.0 breaks are tests marked `#[ignore]` in
`tests/properties/open_findings.rs`, each naming its finding and
proposal: code H1 (proposal 11), code H2 (proposals 7 and 12) and code M2
(proposals 11 and 13; since 0.5.0 only the DID half, proposal 11). They
all failed against 0.4.0, which is what
`cargo test --test properties -- --ignored` showed; remove an `#[ignore]`
when its fix ships. Since proposal 11 landed,
`machine_did_covers_kem_key` and
`machine_did_differs_from_identity_did_of_same_key` are no longer ignored
and pass. Since proposals 7, 8 and 12 landed in full,
`share_with_x_zero_is_refused`,
`corrupted_share_never_recovers_other_secret` and
`recovery_never_yields_other_identity` are no longer ignored either, so
no test in `tests/properties/` is ignored. They assert the fixed
behaviour, so decision 21 holds.

## Is identity authentication post-quantum end to end in zid?

**What is.** Every signature zid makes or checks is ML-DSA-87: identity
keys, machine keys, and signing from shares. There is no classical
signature anywhere in zid or its dependency tree, no hybrid mode and no
fallback. Signing is hedged with 32 OS-random bytes per signature and is
pure ML-DSA (verified, decision 20). Verification is strict on algorithm
tag and length. A DID is a hash of an ML-DSA-87 verifying key, so a party
that holds the right DID and checks a signature against it is relying on
post-quantum cryptography only. Since 0.5.0 a DID is a SHA-384 hash of the
key's role and all its public keys, and a `MachineCertificate`, an
ML-DSA-87 signature by the identity key, ties a machine key to its
identity.

**What is not yet.**

- **Machine keys are not certified under the identity key (H1).** Nothing
  cryptographic says that a machine key belongs to an identity, and a
  machine DID does not cover its KEM key, capabilities or epoch. That link
  is made today by whatever the application does, which may be classical
  (a TLS channel, for example). Proposal 11. **Fixed in 0.5.0:** the
  machine DID covers both keys, and the identity-signed certificate
  carries capabilities, epoch, identity id and machine id. The caller must
  still verify the certificate against an identity key it trusts.
- **No signing contexts (M2).** Fixed for signatures in 0.5.0 (proposal
  13): a signature is bound to its key's role and to a purpose. Fixed for
  DIDs in 0.5.0 (proposal 11): a DID says which role its key has.
- **Recovery from shares does not check the identity (H2).** Authentication
  starts from a root key that may not be the user's. Proposal 12. **Fixed
  in 0.5.0:** every function that uses a recovered key checks it against
  the expected identity first.

So, as of 0.5.0 (proposals 11, 12 and 13): post-quantum in every
primitive and end to end as a design, provided the caller does its part:
it verifies machine certificates against an identity key it trusts, and
passes an expected identity it already trusts when recovering from
shares. Accepting v2 DIDs, for migration, relies on SHA3-256 and on
fingerprints that name no role, until 0.6.0.

## Fixed in zid 0.5.0: proposals 3, 11 and 13 to 17

The user decided that zid diverges from the-grid for now, so these
proposals were implemented in this repo and released in zid 0.5.0. The
finding sections above
carry each status. Every known-answer value and vector from 0.4.0 is
unchanged; signing contexts change the signed bytes and proposal 11
changes DIDs and the machine key encoding, so new vectors were added
instead (`tests/vectors/*_signature_ctx.hex`, a `derive_key` value, v3
fingerprints and DIDs, `machine_public_key_v2.hex` and a stored
`machine_certificate.hex` that must verify). The 0.4.0 signatures still
verify through `verify_legacy`, and the 0.4.0 fingerprints, DIDs and
machine key encoding are read through `fingerprint_v2()` and
`MachinePublicKeyV1`. No key changed.

| Proposal | What 0.5.0 does |
| --- | --- |
| 3 | `CryptoError` is `#[non_exhaustive]`; new variants `InvalidSigningContext`, `InvalidKeyDerivation`, `CapabilityDenied` |
| 11 | v3 fingerprints and DIDs (SHA-384, role ids, both machine keys); `MachinePublicKey` version 2 without capabilities and epoch; `MachineCertificate`; `MachinePublicKeyV1` and `fingerprint_v2()` for migration; `SignatureAlgorithm` and `KemAlgorithm` non-exhaustive |
| 13 | `SigningContext` and `SigningRole`; `sign`/`verify` take a context; `verify_legacy`; `sign_with_shares` takes a context; `signing_key()` removed |
| 14 | `SharedSecret::derive_key`, `expose_raw`, `as_bytes` deprecated, `decapsulate` docs |
| 15 | `SIGN` and `ENCRYPT` enforced; `from_seeds` behind `testkit` |
| 16 | DID suffix capped before decoding (44 characters, 67 since v3); fixed entropy messages; secrets by reference; no stack copy of the shared secret |
| 17 | Hidden and hazmat calls isolated, commented and tested; RustCrypto requests written under code L7 |

Decisions taken while implementing them:

- **Context encoding.** `zid:v3:<role>:<purpose>`, passed as the FIPS 204
  context string of pure ML-DSA. Roles are fixed by zid (`identity`,
  `machine`; `SigningRole` is non-exhaustive); a purpose is non-empty and
  uses `a-z 0-9 - . _ :`; the whole context is at most 255 bytes.
- **Roles are checked by the key, not inferred.** An identity key signs and
  verifies only `identity` contexts and a machine key only `machine`
  contexts; a mismatch is `InvalidSigningContext`. So the same ML-DSA bytes
  taken as the other kind of key never carry a signature across.
- **No replacement for `signing_key()`.** The verifying key of a machine
  is reached through `MachinePublicKey` itself.
- **The KDF names the recipient by its two tagged public keys**
  (`sig_alg ‖ ML-DSA vk ‖ kem_alg ‖ ML-KEM ek`), not by its v2
  fingerprint, which covers only the ML-DSA key (code H1) and changes
  under proposal 11. Capabilities and epoch are left out: they are claims,
  not keys. All length fields are u32 big-endian.
- **Keys recovered from shares are not entropy-checked.** The check is
  about a broken generator at creation time; refusing a properly generated
  key at recovery would lock its owner out.
- **`ShamirShare::to_hex`** (L5) stays with proposal 7, which owns the
  share code. (Done with the shares API change, below.)

Decisions taken while implementing proposal 11:

- **Every field of a hash input is length-prefixed** (u32 big-endian),
  with role ids 1 for an identity and 2 for a machine. So no two inputs
  share bytes across a field boundary, and an identity DID and a machine
  DID never collide.
- **Wire formats follow one rule.** An algorithm or version byte comes
  before each key; any field whose length depends on an algorithm or
  version gets a u32 big-endian length prefix; fixed-width ids and
  integers get none, and integers are big-endian. So `MachinePublicKey`
  version 2 is 4171 bytes, not the unprefixed 4163 of proposal 11 item 4.
  This settles note N1: the certificate's epoch is big-endian like the
  HKDF info, and the little-endian version 1 encoding is only read.
- **v2 is read only through explicit names:** `fingerprint_v2()`,
  `MachinePublicKeyV1`, and `Fingerprint::from_did` with `version()`.
  `did()`, `matches_did()` and `MachinePublicKey::from_bytes` are v3 and
  version 2 only. v2 DIDs and version 1 encodings are readable until
  0.6.0.
- **The certificate.** Version 1, the layout under
  [`MachineCertificate`](../README.md#wire-formats) in the README, signed
  under `zid:v3:identity:machine-cert` over every byte before the
  signature, with only v3 fingerprints inside. `issue` and `verify` are
  their own functions: derivation does not return a certificate (the
  user's decision, recorded in the implementation plan). zid does not
  check that the certified key was derived with the stated epoch and
  capabilities; the identity vouches for what it signs.
- **What stays.** Key fields stay concrete ML-DSA-87 and ML-KEM-1024
  values behind the now non-exhaustive enums; the fields are private, so
  moving to an enum later breaks nothing. Derivation labels are unchanged,
  with no algorithm-named labels such as `zid:v3:identity:ml-dsa-87` yet:
  a second algorithm gets its own labels when it is added (proposal 11
  item 5). `derive_key` keeps naming the recipient by its tagged keys,
  because its value is pinned. `MachinePublicKeyV1`'s accessors are
  `claimed_capabilities` and `claimed_epoch`, to say they are
  unauthenticated.
- **Open, for the shares package (PKG-4):** no certificate can be issued
  from shares yet. (Done: `issue_machine_certificate_with_shares`, below.)

## Fixed in zid 0.5.0: proposals 7 (API), 8, 10 and 12

The shares API and dependency package (PKG-4 in
[`proposals-implementation-plan.md`](proposals-implementation-plan.md)),
landed on top of proposals 7 (engine) and 11. No key, share or
known-answer value changed: the stored 0.4.0 shares still recover the
pinned keys, and every vector passes as it is.

| Proposal | What 0.5.0 does |
| --- | --- |
| 7 (API) | `ShamirShare` is not `Clone`; `to_hex` returns `Zeroizing<String>` |
| 8 | `shamir_split(secret, total, threshold)` and `generate_identity(threshold, total, identity_id)` draw the coefficients from `getrandom`; `RandomnessUnavailable` on failure; `testkit::shamir_split_from_seed` for tests; `rand_core` 0.6 and rand 0.8 removed |
| 10 | `hkdf` 0.13.0, `sha2` 0.11.0, `sha3` 0.12.0; the `keccak` floor removed; `resolver = "3"` |
| 12 | `verify_shares`, `sign_with_shares` and `derive_machine_keypair_from_shares` take `expected: &Fingerprint` and fail with `FingerprintMismatch`; `identity_from_shares` (unchecked) and `issue_machine_certificate_with_shares` added |

Decisions taken while implementing them (choices the plan left open):

- **A v2 expected identity is accepted until 0.6.0.** A v3 `expected` is
  compared with the recovered key's `fingerprint()`, a v2 one with its
  `fingerprint_v2()`; both are constant-time `Fingerprint` comparisons, so
  a v2 and a v3 value never match each other, and a machine fingerprint
  never matches an identity. Reason: zid 0.4.0 shares still decode, and
  the DID stored next to them is v2. Refusing it would push migrating
  users to `identity_from_shares` and a hand-made comparison, the
  unchecked path proposal 12 removes. The v2 weaknesses (no role, code
  M2; SHA3-256, code M1) do not reach this check: zid derives the identity
  key itself and compares one 32-byte hash of it. Goes with the other v2
  APIs in 0.6.0.
- **`expected` comes right after `identity_id`** in every recovery
  function: the two together name the identity, and the per-call
  arguments (context and message, machine id, epoch, capabilities) follow.
- **The check comes before any use of the key.** One private function
  combines the shares, derives the identity key, compares fingerprints and
  only then hands the key (or the root key, for machine derivation) to the
  operation. A mismatch returns before anything is signed or derived.
- **`identity_from_shares`** is the plainly named unchecked function; its
  docs say to compare its DID with one already trusted.
- **Certificates from shares are a separate function**,
  `issue_machine_certificate_with_shares`, the same as
  `MachineCertificate::issue` after the identity check. Derivation from
  shares keeps its return type, as derivation does (the PKG-3 decision).
- **The deterministic split is HKDF-seeded.**
  `testkit::shamir_split_from_seed` takes a 32-byte seed and fills the
  coefficients with HKDF-SHA-512 of it (info
  `zid:testkit:shamir-coefficients:v1`), so it needs no RNG crate. The
  largest split (threshold 255) needs 8128 bytes, within HKDF-SHA-512's
  16320. The OS split and the seeded split share one evaluation function
  and differ only in how the coefficient buffer is filled.
- **A failing OS RNG during a split is `RandomnessUnavailable`**, as for
  `NeuralKey::generate`; bad parameters stay `ShamirSplitFailed`.
- **Shares are copied through their encoding.** With `Clone` gone, tests
  and callers copy a share with `from_bytes(&share.to_bytes())`, which
  keeps every copy in a zeroizing buffer and re-runs the strict decoder.
- **sha2 is held at 0.11.0.** 0.11.1 and later declare Rust 1.88, above
  the 1.87 MSRV. `resolver = "3"` in `Cargo.toml` makes `cargo update`
  pick versions that fit `rust-version`, so the hold does not depend on
  remembering it. The requirement `0.11.0` lets downstream builds on 1.88
  or later take 0.11.3, which fixed AArch64 round-constant loading under
  Stacked Borrows (0.11.1) and backend selection on big-endian AArch64
  and 32-bit RISC-V (0.11.3); none of those targets is tested here. The
  hold goes when the MSRV reaches 1.88.

Re-checked after the change:

- `cargo fmt --all -- --check`; `cargo clippy --all-targets
  --all-features --locked -- -D warnings` and the same with
  `--no-default-features --features testkit`; `cargo test --all-features
  --locked` and `cargo test --no-default-features --features testkit
  --locked`, on stable and on 1.87.0: pass, with no test ignored and every
  known-answer value unchanged.
- `cargo tree -d`: no duplicate crate in the shipped build; in the tests,
  only proptest's `rand_core` 0.9 and `getrandom` 0.3. No rand 0.8 and no
  `rand_core` 0.6 in `Cargo.lock`.
- `cargo audit` and `cargo deny --all-features check`: clean.
- Both minimal-versions resolutions ([Commands](#commands)): no advisory,
  `cargo deny` clean, tests pass.

## Released in zid 0.5.0

zid 0.5.0 is the release of the fixes above (package PKG-5 in
[`proposals-implementation-plan.md`](proposals-implementation-plan.md)).
It changes no code beyond PKG-1 to PKG-4: the version, the CHANGELOG, the
statuses in this record and in
[`upstream-proposals.md`](upstream-proposals.md), and the port of
the-grid's changes. Nothing was published to crates.io and no tag was
pushed; both are the user's.

### Final statuses

| Status in 0.5.0 | Findings |
| --- | --- |
| Fixed | Dependency H1, H2, M1, M2, M3, L1, L3, N1, N2, N3; code H1, H2, M1, M2, M3, L2, L3, L4, L5, L6, L8, N3 |
| Mitigated as far as zid can go | Dependency L2 and code L7 (one finding): the calls are isolated, documented and tested, and stay until RustCrypto offers public replacements |
| Settled | Code N1: new formats are big-endian |
| Accepted risk | Dependency H3: `ml-dsa` and `ml-kem` unaudited and pre-1.0, with the watch list |
| Documented, nothing to fix in zid | Dependency L4 (`getrandom` backend); code M4 (validation; the seeds question stays open) |
| For the-grid, not zid | Code L1 (forward secrecy, proposal 19); code N2 (key wrapping, proposal 20) |
| Open, waiting on the user | Dependency L5 (CI needs a GitHub permission); the two RustCrypto requests under code L7 (need a GitHub account) |

Every proposal has its final status in
[`upstream-proposals.md`](upstream-proposals.md#status-in-zid-050).

### Decisions taken when 0.5.0 was cut

Choices the implementation plan left open:

- **Release wording.** Every finding fixed since the review is "fixed in
  0.5.0" in this record (it said "fixed here" or "done in 0.5.0" before
  the release), and every implemented proposal is "done in zid 0.5.0" in
  `upstream-proposals.md`. The review's own
  history (decision 1, the sections written per package) stays as it
  was written, with pointers to what superseded it.
- **What is removed in 0.6.0.** Together, as one change: version 2
  identifiers (`fingerprint_v2()` on the three key types, v2
  `Fingerprint` values, `FingerprintVersion::V2`, `Fingerprint::V2_LEN`,
  32-byte `from_bytes` and v2 `from_did`), and with them the v2 expected
  identity of the shares API; `MachinePublicKeyV1`; and
  `SharedSecret::as_bytes`, deprecated since 0.5.0. Reason: the v2 forms
  are the SHA3-256, role-free identifiers of code M1 and M2, kept only so
  that stored identities can be migrated, and one release is the window
  for it.
- **What is kept after 0.6.0.** Reading zid 0.4.0 Shamir shares (34
  bytes). They hold the root secret, not an identifier; refusing them
  would lock their owners out of their keys, and the expected-identity
  check (v3) covers them as it covers new shares.
- **Not decided: `verify_legacy`.** It checks empty-context signatures
  that zid 0.4.0 made. Whether stored 0.4.0 signatures must stay
  verifiable after 0.6.0 depends on what the-grid and its users have
  stored, so it is left to the user and not scheduled.
- **No `#[deprecated]` on the migration APIs in 0.5.0.** They are the only
  migration path; a warning on every migrating call would push callers to
  `allow(deprecated)` and hide the one deprecation that matters
  (`as_bytes`). Their docs say "Migration only, removed in 0.6.0", and so
  do the CHANGELOG and the README.
- **The sha2 hold stays.** `Cargo.lock` keeps sha2 0.11.0 while the MSRV
  is 1.87. When the MSRV reaches 1.88, raise the requirement and the lock
  to the newest 0.11 and drop the comment in `Cargo.toml`. Raising the
  MSRV is the user's decision and is not part of 0.5.0.
- **the-grid's changes are ported, not copied.** Since `42336fa` the grid
  changed `crates/zid` once, in `1f5477e` (`rust-version` from the grid
  workspace, 1.93). Not taken: zid is a standalone crate with an MSRV of
  1.87. The old phase-3 draft branch, whose checkpoints are still on the
  grid's remote, is superseded by `e908e78` and `42336fa` and is not
  ported. The port log and the procedure are in
  [`the-grid-differences.md`](the-grid-differences.md).
- **Proposals 18 to 20 stay records.** 18 keeps option A (ML-DSA-87 only,
  inside the profile); v3 identifiers make a later signature scheme a new
  algorithm id rather than a new format. 19 and 20 are the-grid's; zid
  0.5.0 supplies what they need from it (certified machine keys, signing
  contexts, `derive_key`).

### Open after 0.5.0

- For the user: CI (dependency L5); filing the two RustCrypto requests
  (code L7); publishing 0.5.0 and tagging it; raising the MSRV, which
  lifts the sha2 hold; whether `verify_legacy` stays after 0.6.0;
  integrating zid back into the-grid.
- For 0.6.0: the removals above.
- Still open questions: code M4 (whether HKDF-derived seeds fit FIPS 203
  and 204 key generation); proposal 18's questions, if SLH-DSA is ever
  wanted.

### Checked when 0.5.0 was cut

On the release tree, with stable 1.100.1, 1.87.0, and nightly for
resolving only:

- `cargo fmt --all -- --check`.
- `cargo clippy --all-targets --all-features --locked -- -D warnings`
  and `cargo clippy --all-targets --no-default-features --features
  testkit --locked -- -D warnings`.
- `cargo test --all-features --locked` and `cargo test
  --no-default-features --features testkit --locked` with
  `RUSTFLAGS="-D warnings"` on stable, and the all-features run on
  1.87.0: pass, no test ignored, every known-answer value unchanged.
- `cargo audit` and `cargo deny --all-features check`: clean.
- Both minimal-versions resolutions ([Commands](#commands)): no
  advisory, `cargo deny` clean, tests pass on stable and 1.87.0.

## Algorithm foundations and replaceability

**Signatures.** ML-DSA-87 only. SLH-DSA (FIPS 205) rests on hash functions
alone and is final, but it "is not part of CNSA and is not approved for any
use in NSS", and NSA "does not anticipate adding FN-DSA" (FAQ v2.2).
Proposal 18 evaluates SLH-DSA for the identity key, with measured costs;
it is not a recommendation to adopt.

**KEM.** ML-KEM-1024 only, one mathematical foundation (module lattices),
the same as ML-DSA's. No standardized alternative exists today: NIST
lists HQC as "selected for standardization on March 11, 2025", with no
FIPS published (NIST CSRC, as read for this review). NIST's publication
search was not read, so a draft not shown on those pages cannot be ruled
out.

**The tension, stated plainly.** CIRG, on the recent public lattice
research, advises to "choose the highest security level each application
can support", encourages "hybrids that combine schemes based on different
mathematical foundations", and recommends "designing agile systems so that
individual schemes can be replaced quickly". NSA's profile approves no
second foundation for signatures or key establishment and keeps SLH-DSA
out of NSS. zid follows the profile (decision 7): it already uses the
highest levels (ML-DSA-87, ML-KEM-1024), and its hedge is replaceability
(decision 8), not a second scheme today.

**On the lattice research itself**, only commentaries were read, not the
papers. CIRG: the attack "requires vastly more computation than the best
previously known attacks... the scale of the new attack is galactic"; even
2^1000 quantum operations "would be far below its cost for the smallest
parameter sets (ML-KEM-512 and ML-DSA-44)"; ML-KEM and ML-DSA keep "n=256
fixed"; and "It is reasonable to expect that the attack will be improved".
Cloudflare: "purely theoretical, and does not impact the security of
deployed cryptosystems". Neither names ML-KEM-1024 or ML-DSA-87.

**On other recent advances.** The OpenAI and Anthropic joint statement
says "These findings do not affect NIST's post-quantum standards" and that
they are "unrelated to Anthropic's recent papers on lattice cryptography";
the methods are not published. The ONCD, NSA and CISA joint statement says
"recent SI advances do not present an immediate and widespread threat to
that cryptography." **No source names the classical algorithms affected.**
NSA's December 2026 advisory lists for inventory "DSA, elliptic curves
other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated
Diffie-Hellman groups, pairing-based cryptography" as not approved, which
is not the same as broken. For identity credentials the advisory asks to
"Replace or reissue certificates that rely on deprecated algorithms" and
"Do not leave non-PQC defaults in place". zid has none of those
algorithms.

**How replaceable zid 0.4.0 was.** Partly. Signatures, identity keys and
KEM bundles carry an algorithm byte, and their decoders reject unknown
ones. But the `MachinePublicKey` has one version byte and fixed offsets;
the fingerprint is a bare 32 bytes that names neither its hash nor its
version, and `from_did` accepts exactly 32 bytes; the `did:zid:` string
carries no version; the derivation labels do not name an algorithm; and
the algorithm enums and `CryptoError` are not `#[non_exhaustive]`, so a new
algorithm is a breaking release. Proposal 11 gives the table and the v3
design: each identifier names its algorithms, so a later signature scheme,
KEM or hash is a new id, not a new format, and old and new keys coexist as
separate keys with separate credentials (decision 12).

**Since 0.5.0 (proposal 11).** The fingerprint is 49 bytes and starts
with its version, so a later hash is a new version byte and `from_did`
reads both 32- and 49-byte values; its input names the role and each
key's algorithm. `MachinePublicKey` version 2 puts an algorithm byte and
a length before each key. `SignatureAlgorithm`, `KemAlgorithm` and
`CryptoError` are `#[non_exhaustive]`. Still the same: the `did:zid:`
string itself carries no version beyond the fingerprint's first byte, the
key types hold ML-DSA-87 and ML-KEM-1024 values directly (private fields,
so this can change without a break), and the derivation labels name no
algorithm until a second one is added.

## A matter for the-grid: key wrapping

Outside zid, the-grid wraps keys with XChaCha20-Poly1305 (sector key
envelopes in `crates/grid-crypto`, `crates/z2z`, and the vault in
`crates/zode-bin`) and derives the vault key with Argon2id
(`crates/zode-bin/src/vault/format.rs:218`); found by searching the grid at
`2d93f7f`. In CNSA 2.0, AES "Use 256-bit keys for all classification
levels" is the only symmetric cipher listed, and KDFs and DRBGs "should be
composed of CNSA 2.0 hashes or block ciphers" (FAQ v2.2); Argon2id is built
on BLAKE2b, and XChaCha20-Poly1305 is not listed. HKDF-SHA-512, which zid
uses, fits. Status: proposal 20, for the-grid; nothing to change in zid.

## Part 2: what was checked, and how

### Reported by REV72 as sound

By reading, at `b6d1803`: no classical public-key primitive in `src/`,
`tests/`, the features or `Cargo.lock`, and no hybrid mode; only `MlDsa87`
and `MlKem1024`, with wire sizes 2592 (verifying key), 4627 (signature),
1568 (encapsulation key) and 1568 (ciphertext); hedged signing with 32
OS-random bytes per signature and no deterministic fallback; OS randomness
for encapsulation and the FIPS 203 modulus check when an encapsulation key
is decoded; HKDF-SHA-512 from a 256-bit OS-random root with four info
strings of distinct lengths (31, 54, 35, 34 bytes); strict length-checked
decoders with no panic reachable from untrusted bytes; redacted `Debug`, no
serde on secret types, no logging; zeroize on drop for the root key,
seeds, secret keys, shares and shared secrets; constant-time fingerprint
comparison; `#![forbid(unsafe_code)]`.

### Re-checked here

- All the executed reproductions above (H1, H2, M2, M3, L2, L3, L4, L6,
  L8), in a scratch copy of zid 0.4.0 at `18f6b9d`, never committed.
- **`src/` and `tests/it/` are byte-identical to the-grid at `ce78353`**
  (`diff -r` against a fresh clone; REV72 had not checked this). The grid's
  master at `2d93f7f` has one later change to `crates/zid`: `Cargo.toml`
  takes `rust-version` from the grid workspace (`1f5477e`). No source
  change.
- **Pure ML-DSA, not HashML-DSA:** `sign_randomized` and
  `verify_with_context` in `ml-dsa` 0.1.2 build the message representative
  as `tr ‖ 0 ‖ len(ctx) ‖ ctx ‖ M` (`src/lib.rs`, `MuBuilder::new`); the
  `0` is FIPS 204's domain separator for pure ML-DSA. FAQ v2.2 says
  HashML-DSA is "Not at the present time" allowed.
- **SHA-3 and SHAKE in zid's own code appear only in `src/fingerprint.rs`**
  (search of `src/`). Their use inside `ml-dsa` and `ml-kem` is part of
  FIPS 203 and 204.
- The four HKDF info lengths, from the labels and 16-byte ids
  (15 + 16, 14 + 16 + 16 + 8, 19 + 16, 18 + 16).
- The `MachinePublicKey` encoding is 4173 bytes (executed).
- SLH-DSA costs for proposal 18: `slh-dsa` 0.2.0 (RustCrypto, unaudited by
  its own README, MSRV 1.87, published 3 December 2026), measured once
  each in a release build. The `fips205` 0.5.0 crate exists on crates.io
  and was not built or measured.

### Not checked by anyone

- Correctness and side channels of the dependencies beyond zid's call
  paths, and runtime memory behaviour (whether secrets really leave no
  copies).
- The grid's application code beyond the key-wrapping search.
- The FIPS 203 and 204 text: REV72 worked from memory, so the M4 seeds
  question stays open.
- **CNSSP 15** (March 2025) itself: known only through the NSA documents
  below.
- **CNSA 2.0 FAQ v2.1**, which REV72 used: not compared with v2.2. All
  statements here rest on v2.2.
- **FAQ v2.2** beyond the quoted sections and a keyword search: not read
  page by page.
- **Anthropic's lattice papers**: only the commentaries were read.
- The dates of the ONCD/NSA/CISA statement, the NSA advisory web page and
  the OpenAI statement: capture or access dates are given instead.
- NIST's publication search (see KEM above).
- REV72's reading of NIST IR 8547 Table 8 (M1).
- Timings beyond single runs on one machine.

## Compiled code inspected for zid 0.7.1

zid's constant-time code is written so that no secret decides a branch
or an address. That is a property of the source; the compiler may choose
other instructions. This section records which compiled code was read,
so the claim in `src/sharing/gf256.rs` and `src/sharing/hex.rs` can be
checked and repeated.

**One build was read:** `x86_64-unknown-linux-gnu`, rustc 1.90.0 (LLVM
20.1.8), release profile, default features, the committed `Cargo.lock`.
No other target, compiler or profile was read, and no timing was
measured. To repeat it:

```sh
CARGO_TARGET_DIR=/tmp/zid-target-asm RUSTFLAGS="--emit asm -C debuginfo=0" \
    cargo build --release --locked
# zid's code: /tmp/zid-target-asm/release/deps/zid-*.s
```

For each function below, every conditional jump and conditional move
was read and traced to the value that decides it.

| Function | Conditional jumps | Decided by |
| --- | --- | --- |
| `gf256::mul` | none | nothing; 129 instructions of straight-line code |
| share evaluation (the closure inside `shamir::split_with`) | 3 | the number of coefficients and the byte counter |
| `shamir::split` (the rest) | 36 | `threshold` and `total`, allocation results, the OS generator's return code, loop and wipe counters |
| `shamir::combine` | 13 | the number of shares, the x-coordinates (zero and duplicate checks), loop counters |
| `ShamirShare::from_hex` | 14 | the input length, loop counters, allocation results for the error text, and once, after the last digit, whether any character was not a hex digit |
| `ShamirShare::to_hex` | 19 | allocation results and capacities, loop counters |
| `NeuralKey::validate_entropy` | 9 | loop counters, and at the end the verdicts themselves (which check failed) |

What this shows, and what it does not:

- **`gf256::mul` in 0.7.0 was not like this.** The same build of 0.7.0
  compiled the masks taken from the second operand into conditional
  jumps on its bits; the first operand went through branch-free vector
  code. Every caller passes the secret as the first operand and a public
  value (an x-coordinate or a Lagrange basis) as the second, so no
  secret reached a branch, but only because of argument order. 0.7.1
  wraps both masks in `core::hint::black_box`, and the function compiles
  to no conditional jump at all. `black_box` is a hint to the optimizer,
  not a guarantee: the argument order remains the rule, and this table
  has to be redone when the compiler changes.
- **Share x-coordinates are public** by design: they are the share's
  number, stored in the clear. `combine` branches on them to refuse a
  zero or a repeated x.
- **The hex codec has no table and no digit-dependent jump.** Digits are
  mapped by arithmetic on 16-bit values (vector instructions for
  decoding in this build), and bytes are loaded by position only.
  The single data-dependent jump comes after the whole input was
  processed and tells only that the text was not valid hex, which the
  returned error says anyway.
- **`validate_entropy` branches on its verdict only.** Whether a
  candidate root key is rejected, and by which check, is the function's
  result. `NeuralKey::generate` discards a rejected candidate and draws
  another.
- **AES-256-GCM** (`aes` 0.9.1, `polyval` 0.7.3, through `aes-gcm`
  0.11.1): the build contains two AES implementations and picks one at
  run time with CPUID. With AES-NI, the rounds are `aesenc`
  instructions, inlined into zid's `seal` and `open`; without it, the
  fallback is the bitsliced ("fixsliced") code in `aes::soft`, which has
  no S-box table by construction. GHASH uses `pclmulqdq` when the CPU
  has it. The instructions were confirmed present; the fallback paths
  were not read instruction by instruction.
- **Not read:** anything inside `ml-dsa`, `ml-kem`, `module-lattice`,
  `sha2`, `sha3`, `hkdf`, `hmac`, `subtle` or `ctutils`; any AArch64,
  32-bit, WebAssembly or embedded build; debug builds; builds with
  `opt-level` "s" or "z", LTO or another `codegen-units` setting.

## Compiled code inspected for zid 0.8.0

The same build was read again at the 0.8.0 release commit
(`x86_64-unknown-linux-gnu`, rustc 1.90.0, LLVM 20.1.8, release profile,
default features, the committed `Cargo.lock`), with the same command.
Two things had changed the compiled code of these functions since 0.7.1:
`zeroize` 1.9.2 (a wipe is now a fill followed by an empty `asm!` block)
and `as_chunks` in place of `chunks_exact` in the hex codec and the share
code. For the five functions whose code changed (the share evaluation,
`split`, `combine`, `from_hex`, `to_hex`), every conditional jump was read
and traced again; none of them has a conditional move. `gf256::mul` and
`validate_entropy` have the same source and the same jump counts as in
0.7.1 and were counted, not traced again.

| Function | Conditional jumps | Decided by |
| --- | --- | --- |
| `gf256::mul` | none | nothing; 129 instructions of straight-line code, as in 0.7.1 (not traced again) |
| share evaluation (the closure inside `shamir::split_with`) | 3 | the length of the coefficient buffer, the byte counter, the end of the coefficient blocks |
| `shamir::split` (the rest) | 26 | `threshold` and `total`, allocation sizes and results, the state and return codes of the OS generator, the share counter, wipe lengths and counters |
| `shamir::combine` | 13 | the number of shares, the x-coordinates (zero and duplicate checks), loop counters |
| `ShamirShare::from_hex` | 10 | the input length, loop counters, allocation results for the error text, and once, after the last digit, whether any character was not a hex digit |
| `ShamirShare::to_hex` | 13 | allocation sizes, results and capacities, loop counters, wipe lengths |
| `NeuralKey::validate_entropy` | 9 | as recorded for 0.7.1: loop counters, and at the end the verdicts themselves (not traced again) |

The notes under the 0.7.1 table still hold, and so do its limits: one
target, one compiler, no timing measured, nothing read inside `ml-dsa`,
`ml-kem`, `module-lattice`, `sha2`, `sha3`, `hkdf`, `hmac`, `subtle` or
`ctutils`. In this build the share evaluation closure is emitted under a
standard-library name (`NeverShortCircuit::wrap_mut_2::{{closure}}`), not
under `shamir`; it is the one that calls `gf256::mul` and
`drop_in_place::<ShamirShare>`.

The code added in 0.8.0 (certificate checks, the envelope `info` and the
signed envelope) handles no secret in a way that could branch on it: the
certificate fields, fingerprints, contexts, message ids and signatures
are public, fingerprints are compared with `subtle`, and the HPKE secrets
go straight into HKDF and AES-256-GCM. That code was read in the source,
not in the disassembly.

## Review of zid 0.7.0, and where each finding went

A second review, of zid 0.7.0 (commit `2a65ba4`), was done in December
2026. Before anything was changed, the findings that a test can show
were reproduced in a scratch copy by a proof-of-concept test; none was
refuted. Three rows below did not come from the review, and say so. The fixes are in 0.7.1 (no API or encoding changed) and
0.8.0 (breaking).

| Finding | Shown by | Fixed in | Held by |
| --- | --- | --- | --- |
| A certificate with an older epoch, or with wider capabilities, for the same machine key passes `verify` | A proof-of-concept test | 0.8.0: certificate version 2 and `CertificateExpectations` | `certificate_is_checked_against_expectations` (`tests/properties/open_findings.rs`), `stored_machine_certificate_is_checked_against_expectations` and `stored_version_1_certificate_is_refused` (`tests/known_answers.rs`) |
| `seal` and `open` work with an empty `info`: the envelope is bound to the ML-KEM key only | A proof-of-concept test | 0.8.0: envelope version 2, `info` built from the recipient fingerprint and a non-empty context | `an_empty_context_is_refused`, `an_envelope_opens_only_for_the_machine_key_it_was_sealed_to` (`tests/it/hpke.rs`), `version_1_envelopes_do_not_open` and `version_2_seal_known_answer` (`src/ops/hpke.rs`) |
| `derive_key` and the HPKE exports give 16-byte keys | A proof-of-concept test | 0.8.0: `MIN_DERIVED_KEY_LEN` is 32 | `derive_key_validates_its_request` (`tests/it/encapsulation.rs`), `send_and_receive_export_agree` (`tests/it/hpke.rs`) |
| Any 32 bytes decode as a version 2 fingerprint and are accepted as the expected identity of a share recovery | A proof-of-concept test | 0.8.0: version 2 fingerprints removed | `version_2_fingerprints_do_not_decode` (`tests/properties/encoding.rs`, `tests/it/fingerprints.rs`), `stored_version_2_fingerprints_are_refused` (`tests/known_answers.rs`) |
| An empty-context signature of 0.4.0 verifies in any protocol through `verify_legacy` | By reading | 0.8.0: `verify_legacy` removed | `stored_legacy_identity_signature_is_refused`, `stored_legacy_machine_signature_is_refused` (`tests/known_answers.rs`) |
| An envelope does not say who sent it | By design (added at the user's request, not a finding) | 0.8.0: `seal_signed` and `open_signed` | `tests/it/signed_envelope.rs`, `signed_envelope_known_answer` (`src/ops/hpke.rs`) |
| `ShamirShare::from_hex` leaves 8, 16 and 32 bytes of a share in freed memory when the allocator moves on `realloc` | A proof-of-concept test | 0.7.1: zid's own hex codec | `tests/share_allocations.rs` |
| `gf256::mul` compiles to branches on the bits of its second operand (public at every call site) | The disassembly (found while verifying) | 0.7.1: both masks through `black_box` | The table above; to be redone when the compiler changes |
| `validate_entropy` indexes tables with key bytes and leaves them on the stack | By reading | 0.7.1 | Unit tests in `src/keys/neural.rs`, including the comparison with the 0.7.0 code on 60,000 keys |
| SHA-2 states and the HKDF pseudorandom key are not wiped | By reading | 0.7.1: `sha2` with `zeroize`; wiped in derivation and in the HPKE key schedule | `hash_states_are_wiped_on_drop` in `src/ops/derivation.rs` |
| A failing OS generator while signing is reported as `SigningFailed` | By reading | 0.7.1 | `rng_failure_is_randomness_unavailable` in `src/ops/signing.rs` |
| The reduced-feature test runs were the full-feature run under another name | `cargo test --no-default-features --features testkit` ran the same 272 tests (found while fixing) | 0.7.1 | CI runs each feature set; the counts differ (303, 224, 226, 301 in 0.8.0) |
| Nothing limits which crates enter the build | By reading `deny.toml` | 0.7.1: allowlist, ledger and the test that binds it to `Cargo.lock` | `tests/dependency_ledger.rs`, `cargo deny` |
| The allowlist of 0.7.1 and 0.8.0 named six words that are not crates of the tree (`build`, `lock-only`, `shipped`, `shipped (serde)`, `shipped (target)`, `tests`, taken from the ledger's Role column); four are valid crate names, and a crate by one of them would have passed `cargo deny` | Found while writing the policy for the fuzz package; no such crate was ever in the tree | After 0.8.0 (commit "deny.toml: the allowlist named six ledger roles as crates") | `allowlist_in_deny_toml_is_the_ledger` in `tests/dependency_ledger.rs`, which fails on the old list |

Still open after 0.8.0:

- **Nothing inside `ml-dsa` or `ml-kem` was read in compiled form**, and
  neither crate is audited. They are checked against the NIST ACVP and
  Wycheproof vectors only.
- **Five dependency releases are held** under the 14-day rule of
  `docs/dependency-ledger.md`.
- **zid keeps no state**: revocation of a single certificate, replay of a
  signed envelope and forward secrecy are the caller's, as the README
  says.
- **CI has not run on a host.** The commands were run by hand from a
  clean copy of the release commit.

When 0.8.0 was released this list began with "No timing was measured,
and no fuzzing or Miri run exists yet". All three were added afterwards;
the next section says what each covers and what it leaves out.

## Checks added after 0.8.0

Added on tests and CI only; the library's code is that of 0.8.0. Each
check has a short form that runs on every change (`ci.yml`) and a long
form that runs daily (`assurance.yml`). None of them found a fault in
zid's code. One fault was found on the way, in the dependency policy:
the allowlist row in the table above.

The numbers below are from one machine (x86_64, Intel Core Ultra 7 258V,
Linux), in December 2026. The workflows have not run on a host yet.

### Property tests

`tests/properties/` has 44 properties. The ones that derive keys ran 12
cases each and the ones that sign ran 8; they now run 48 and 32, and the
byte-level ones 256 (was 128), from a fixed seed. Daily, every property
runs 1024 cases in a release build from a seed that is new each day and
is printed by the job. Run here with four seeds: all pass.

### Timing of the Shamir code

`tests/timing.rs` asks one question of four operations (split, combine,
share hex decoding, share hex encoding): does the time depend on the
secret bytes? It times each operation on two classes of input in random
order, secret bytes all `0x00` or all `0xff` against random ones, and
compares the two sets of times with Welch's t-test, over all runs and
with the slowest 1 to 50 percent left out (the method of dudect). |t|
above 4.5 counts as a difference, and a test fails when three attempts
in a row show one. A control runs the same harness on a multiplication
that stops as soon as an operand is zero, and must be flagged.

Measured (rustc 1.90.0 with five seeds, rustc 1.88.0 with one; 400,000
runs per attempt):

| Operation | Largest \|t\| seen | Verdict |
| --- | --- | --- |
| split, combine, `from_hex`, `to_hex` | 2.47, in 60 comparisons | No difference; every comparison passed on its first attempt |
| control (stops early on zero) | between 5,600 and 11,800, in 18 attempts | Flagged every time |

The smallest difference an attempt could have shown was 0.4 to 2 ns, on
operations that take 0.6 to 3.6 microseconds.

What this does not show: it is a statistical test on one machine and one
build, between three classes of input. A dependence that these classes do
not trigger, one below the resolution above, or one that exists only on
another CPU or compiler would pass. It covers zid's own code only:
nothing in `ml-dsa`, `ml-kem`, AES-GCM or HKDF is timed. And the control
is flagged for all-`0x00` inputs only; for all-`0xff` the early-exit
multiplication takes as long as for random bytes, so the control says
nothing about that class.

### Fuzzing

`fuzz/` is a package of its own with seven cargo-fuzz (libFuzzer)
targets; `fuzz/README.md` lists what each asserts. They cover every
`from_bytes` decoder (what decodes must encode back to the same bytes),
`ShamirShare::from_hex`, `combine` and `split` against a second
implementation of the field and of the interpolation, `open` and
`open_signed` on any bytes, seal-then-open with a bit flip, another
context or other associated data, and certificate verification against
the documented order of checks.

Run on `nightly-2026-02-22` with AddressSanitizer, five minutes per
target from the seed corpus: no failure.

| Target | Executions in 5 minutes |
| --- | --- |
| `decoders` | 981,431 |
| `share_hex` | 89,042,917 |
| `shamir` | 54,152 |
| `hpke_open` | 644,904 |
| `hpke_open_signed` | 620,356 |
| `hpke_round_trip` | 17,907 |
| `certificate_verify` | 26,463 |

To see that the targets can fail, five of them were each given a bug in
a scratch copy of zid: a fingerprint decoder that ignores trailing
bytes, another reduction polynomial in GF(2^8), two certificate checks
in the other order, an envelope not bound to its context, a hex decoder
that accepts `G`. Each target failed on its bug within seconds.
`hpke_open` and `hpke_open_signed` were not tried this way.

What this does not show: five minutes is short, and the three slowest
targets (`shamir`, which checks every input against a second
implementation, and `hpke_round_trip` and `certificate_verify`, which
sign on every input) ran tens of thousands of inputs, not millions.
The `serde` implementations are not fuzzed (zid has no serialization
format among its dependencies), and neither are key derivation and
signing, whose inputs have no structure to mutate. The keys are fixed.

The package has its own `Cargo.lock`, so libFuzzer and the five crates
that build it are in no build of zid. `tests/dependency_ledger.rs` holds
it to zid's rules: every package both lock files have is at zid's
version, the six others are the rows of the table in `fuzz/README.md`,
and `fuzz/deny.toml` is `deny.toml` line for line, apart from its own
allowlist and one license exception (NCSA, for libFuzzer). Those six
crates were checked for advisories and release dates; their source was
not read. One of them, `shlex`, has a past advisory (RUSTSEC-2024-0006),
fixed before the locked version. `cc` is held one release back under the
14-day rule.

HPKE interoperability needed nothing new: the Wycheproof vectors for
ML-KEM-1024, HKDF-SHA384 and AES-256-GCM, in the tests since 0.7.1,
cover it. No second HPKE library was added to compare against; the ones
available bring elliptic curves with them.

### Miri

zid has no `unsafe` code, but `zeroize`, `hybrid-array` and the hash and
cipher crates under it do. Miri interprets the tests and stops at
undefined behaviour in any of that code. It is about ten thousand times
slower than a native run, so the 118 unit tests are divided:

| Where | Tests | What they exercise | Time here |
| --- | --- | --- | --- |
| Every change | 65 | Byte decoders, transcript and wire readers, share encoding, GF(2^8) and Shamir arithmetic, HKDF, the HPKE key schedule | Under a minute |
| Daily, three jobs | 13 | Key generation, signing and verifying, certificate and machine key decoding, sealing and opening (plain and signed), every product of GF(2^8), and Shamir with 255 shares | 48 to 921 s each, 75 minutes together |
| Not run under Miri | 40 | The 11 tests that read the ACVP and Wycheproof files, and 29 others, 27 of which derive keys | |

All 78 pass on `nightly-2026-02-22`.

What this does not show: under Miri the hash and cipher crates select
their portable code, so the AES-NI, SHA and AVX2 backends of a normal
x86_64 build are not what was interpreted, and `zeroize` leaves out its
`asm!` barrier. The integration tests and the property tests were not
run under Miri.

The message of the commit that added the Miri jobs calls the daily
Shamir test exhaustive. It is not: it splits into 255 shares with
threshold 2 and recovers from each of the 254 neighbouring pairs and
from all 255. The GF(2^8) test does cover every product.

### Checked from a clean copy

The commands of `ci.yml`, and the daily ones of `assurance.yml` in the
forms given below, were run by hand from a `git archive` of the last
commit of these checks ("Record the checks added after 0.8.0"), with
rustc 1.90.0 as stable, 1.88.0 as the MSRV, and clippy 1.100.1 as well:

- `cargo fmt`, rustdoc and clippy with warnings denied, for the four
  feature sets and for the fuzz package.
- The tests on 1.90.0 and 1.88.0: 309 with all features, 227 with none,
  229 with `serde`, 307 with `shamir`; the four builds without
  `testkit`; the wipe checks in a release build.
- `cargo audit` and `cargo deny` for both lock files.
- Both minimal-versions resolutions: audit, deny and 307 tests each on
  both compilers.
- The fuzz targets for 20 seconds each (lock file unchanged, no
  failure), the timing test (largest |t| 2.31; control flagged), the
  properties with 1024 cases from a new seed, and the 65 fast unit
  tests under Miri.

All passed. The three daily Miri groups were not run again from the
copy; their 13 tests were run one at a time before, and one group as
the workflow runs it.

## The grid's z2z transport, read against proposal 19

Proposal 19 (`docs/upstream-proposals.md`) leaves forward secrecy to the
protocol that uses zid and gives five requirements for it. When it was
written, that protocol's code had not been read. It was read for this
record in the-grid at commit `a4d09be4` (7 December 2026). Nothing in
the-grid was changed, built or run.

Read: the specification `docs/spec/v0.3.0/z2z.md`; in `crates/z2z`,
`Cargo.toml`, `src/crypto.rs`, `src/handshake/mod.rs` and `parts.rs`,
`src/identity.rs`, `src/record/mod.rs`, `src/conn.rs`,
`src/channel/mod.rs`, `envelope.rs` and `recv.rs`, `src/peers/record.rs`,
the first 120 lines of `src/relay/mod.rs` and `tests/zid_compat.rs`; and
`crates/grid-net/src/identity.rs`. Not read: the rest of the relay,
`src/node/`, `src/tcp/`, `src/reqres.rs`, `src/limits.rs`, `src/addr.rs`,
the rest of `src/peers/`, and the crate's tests.

**What z2z does.** A connection opens with four messages. The initiator
sends a new ML-KEM-1024 encapsulation key and the responder encapsulates
to it. Both derive handshake keys with HKDF-SHA-512 from the shared
secret, salted with a SHA3-256 hash of the messages so far. Each side
then sends, encrypted under its handshake key, its ML-DSA-87 verifying
key and a signature over a label and the transcript hash; the initiator
refuses a responder whose key does not hash to the node id it dialed.
The data keys come from the same shared secret and the hash of all four
messages. Records are ChaCha20-Poly1305 under a counter nonce. After
2^20 records or 1 GiB, a direction's key is replaced by
`HKDF-SHA-512(old key, "z2z:v1:rekey")`.

| Requirement of proposal 19 | Verdict | What the code does |
| --- | --- | --- |
| 1. Session keys from ephemeral ML-KEM-1024 keys, generated from the OS generator, never derived from the root secret, deleted after use | **Met** | The initiator's 64-byte key seed and the responder's 32 bytes of encapsulation randomness come from `getrandom` (`handshake/mod.rs`, `InitiatorRandom`, `ResponderRandom`). The seed, the shared secret and the handshake keys are in zeroizing storage, and `ml-kem` wipes the decapsulation key on drop. No long-term KEM key takes part, so neither a node's signing key nor a zid root secret opens a recorded connection |
| 2. The exchange is authenticated by zid machine keys: ML-DSA-87 with a signing context, by keys certified under the identity | **Partly** | Both sides sign the transcript with ML-DSA-87 and the dialer pins the node id. But the key is a node key of its own, made from a 32-byte seed (`grid-net`, `NodeKey`), not a zid machine key; no `MachineCertificate` is checked, so nothing ties a node to an identity; and the signatures use the empty FIPS 204 context, with the purpose as a prefix of the message (`z2z:v1:auth:r`, `z2z:v1:auth:i`, `z2z:v1:channel-msg`, `z2z/v1/peer-record`). z2z does not depend on zid; zid is a dev-dependency for one test |
| 3. A ratchet: a key compromised today opens neither earlier messages nor, after the next exchange, later ones | **Half** | The rekey step is one-way, so a direction key taken today does not give the keys before the last rekey. It is not a new key exchange: every later key of the connection follows from the one taken, until the connection is closed and a new handshake runs. Rekeying is by count only (records or bytes), not by time: a connection that carries nothing but its keepalives, one every 20 s, reaches 2^20 records after about 240 days |
| 4. The protocol says what a compromise reveals | **Not met** | The specification does not mention forward secrecy or what a stolen node key, session key or root secret gives; a search for "forward secrecy", "compromise" and "ratchet" finds nothing |
| 5. Inside the profile: ML-KEM-1024, ML-DSA-87, SHA-384 or SHA-512, AES-256 | **Not met** | ML-KEM-1024, ML-DSA-87 and HKDF-SHA-512 are in it. ChaCha20-Poly1305 protects every record and handshake message, and SHA3-256 is the transcript hash, the node id, the channel id and the message id. Neither is known to be weak; this is about the profile, as in proposal 20 |

What follows for zid and for the-grid's upgrade to zid 0.8.0:

- **A z2z node id is no longer a zid fingerprint.** It is
  `SHA3-256("zid:fingerprint:v2" ‖ 0x01 ‖ key)`, the 32-byte version 2
  fingerprint that zid 0.8.0 removed (finding M1 of Part 2).
  `crates/z2z/tests/zid_compat.rs` checks that equality with
  `fingerprint_v2`, and checks a z2z signature with `verify_legacy`;
  zid 0.8.0 has neither, so that test stops compiling on upgrade.
- **A zid 0.8.0 key cannot sign for z2z as it stands.** z2z's `Signer`
  returns an empty-context signature, and zid 0.8.0 neither makes nor
  accepts one. To meet requirement 2, z2z's signatures have to move to
  zid signing contexts, which changes the handshake and every signed
  message on the wire.
- **z2z pins older releases than zid does**: `ml-kem` `=0.3.4` (zid:
  0.3.7, which has the timing fixes for Cortex-M3 and RV32I recorded in
  the ledger), `sha2` 0.10, `sha3` 0.10, `hkdf` 0.12, and the `hex`
  crate. Its manifest says "same versions and features as standalone
  ZID", which was true of zid 0.5.0.
- No elliptic-curve or other classical public-key crate is among z2z's
  dependencies (read from its `Cargo.toml`). The grid's lock file (678
  entries, 617 package names) has none of the 52 names that zid's
  `deny.toml` bans, and no name that matches a search for curve, pairing
  and TLS libraries. That is a search by name, not a reading of the
  grid's dependencies.

Smaller observations, none of them a break:

- Handshake and record encryption pass no associated data. The record
  header is inside the plaintext and the handshake keys are bound to the
  transcript through the HKDF salt, so nothing is left unauthenticated;
  it is noted because it leaves no room for a mistake later.
- Each handshake key encrypts one message with nonce 0. Correct as long
  as that stays true.
- Channel messages are replay-checked by a cache of message ids and a
  freshness window on the sender's timestamp, both local to a node and
  bounded in size.

**Verdict.** z2z gives forward secrecy against a later theft of
long-term keys, which is the part of proposal 19 that zid cannot give.
It does not yet authenticate with zid machine keys, has no recovery
inside a connection after a session key is taken, states no compromise
model, and uses a cipher and a hash from outside the profile. These are
findings for the-grid; proposal 19 now records them.

## Left to the owner of the repository

Not done here, because each needs an account, a key, a setting on the
host or a decision to spend:

- **The releases are on `main`.** The hardening work was done on four
  local branches, each starting from the one before:
  `harden/phase-2-0.7.1` (ends in the 0.7.1 release commit),
  `harden/phase-3-0.8.0` (ends in the 0.8.0 release commit),
  `harden/phase-4-assurance` and `harden/phase-5-record`. They landed on
  `main` together, through the merge queue, as zid 0.9.0, which also
  removed the reader of 0.4.0 shares and the `SERVICE_ACCESS` alias.
  `origin/master`, the default branch, is behind `origin/main` and is its
  ancestor: fast-forward it to `main`, or make `main` the default and
  delete `master`.
- **No release has a tag**, signed or not; the repository has no tags
  at all and no signing key is configured. Tag the 0.9.0 merge on `main`
  (and, if wanted, the 0.7.1 and 0.8.0 release commits in its history)
  with a signed tag once a key is.
- **Branch protection**, required reviews and required signed commits
  are settings on the host.
- **No workflow run is recorded.** Their commands were run by hand; the
  first run on a hosted runner will show what differs there (the timing
  test on a shared machine above all).
- **The compiled-code record was not redone for 0.9.0.** Its only code
  change removes the 0.4.0 share decoder (and adds a `testkit`
  constructor); "Compiled code inspected for zid 0.8.0" still describes
  the other functions it covers. Read the release build of
  `src/sharing/shamir.rs` again before relying on that record for 0.9.0.
- **The two requests to RustCrypto** under finding L7 are written and
  not filed.
- **An outside audit.** `docs/audit-scope.md` says what to ask for.

## Sources

The NSA documents were read by ENG37 from Wayback Machine captures,
because nsa.gov and media.defense.gov returned HTTP 403. The other sources
were read by ENG37 at the addresses given, in December 2026. This record
quotes only lines ENG37 confirmed. RUS600 did not read them directly.

| Source | Version and date | Read from |
| --- | --- | --- |
| NSA, CNSA 2.0 and Quantum Computing FAQ (PP-26-3194) | Ver. 2.2, October 2026; replaces v2.1 as the reference | `web.archive.org/web/20261203224520/https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF` |
| NSA, Announcing the CNSA Suite 2.0 (PP-22-1338) | Ver. 1.0, September 2022 | `web.archive.org/web/20261203232304/https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF` |
| NSA, CSA "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956) | Ver. 1.0, December 2026 | `web.archive.org/web/20261204023737/https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF` |
| ONCD, NSA and CISA joint statement | Wayback capture `20261205200443` | nsa.gov article 4662453, via that capture |
| CIRG statement on lattice research | Read December 2026 | `cirg.org/statements/1/` |
| Cloudflare, "PQ is still safe" | Read December 2026 | `blog.cloudflare.com/pq-is-still-safe/` |
| OpenAI and Anthropic joint statement | Read December 2026 | `openai.com/index/joint-statement-recent-advances-cryptography/` |
| NIST CSRC: FIPS 205 (final, 13 August 2024); draft SP 800-230 (13 April 2026); HQC selection; FN-DSA status | Read December 2026 | `csrc.nist.gov` (the FIPS 206 addresses returned 404) |
| NIST IR 8547 | Final, October 2026 | Fetched by REV72 |
| FIPS 203, FIPS 204 | August 2024 | From REV72's memory; not read |

**What the profile says** (FAQ v2.2, and unchanged in the December 2026
advisory's appendix, which adds no algorithms and no dates): AES "Use
256-bit keys for all classification levels."; "ML-KEM-1024 for all
classification levels."; "ML-DSA-87 for all classification levels."; "Use
SHA-384 or SHA-512 for all classification levels."

**Timeline** (FAQ v2.2; these replace the 2022 advisory's dates that
REV71 and REV72 recalled): "by January 1, 2027, CNSA 2.0 algorithms will be
required in all new acquisitions for NSS"; "By December 31, 2030, all NSS
equipment and services that cannot support CNSA 2.0 must be phased out";
"By December 31, 2031, CNSA 2.0 algorithms are mandated for use".

**Hybrids** (NSA): optional, and in the advisory only for TLS ("If needing
a hybrid key exchange, configure according to IETF RFC 10024"); FAQ v2.2:
NSA "will not require NSS developers to use hybrid certified products for
security purposes".

Overall, as ENG37 summarized it: the December 2026 documents add urgency,
not requirements; the one new input for zid is algorithm replaceability.
