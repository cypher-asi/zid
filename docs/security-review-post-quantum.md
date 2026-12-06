# Post-quantum security review of zid 0.4.0

One record for the whole review. It has two parts, by two reviewers:

| Part | Subject | Reviewer | State |
| --- | --- | --- | --- |
| 1 | The dependency tree | REV71 | Written below; findings acted on |
| 2 | zid's own code and design | REV72 | **Not written yet** (see [Part 2](#part-2-code-and-design)) |

Reviewed: zid 0.4.0 at commit `b6d1803` (`src/` and `tests/it/` equal to
the-grid `ce78353`), December 2026. The findings were acted on by RUS600;
"re-checked here" below means re-run for this record on the same commit and
on the tree after the changes.

Findings keep the reviewers' ids (H high, M medium, L low, N note). Part 2
has its own ids; where both parts use the same id, say "dependency M1" or
"code M1".

## Decisions

1. `src/` and `tests/it/` stay a byte-for-byte copy of the-grid's
   `crates/zid`. A finding in that code becomes a numbered proposal in
   [`upstream-proposals.md`](upstream-proposals.md), not a local patch.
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
   not read the NSA documents, so those statements are from memory, as
   marked under [Not verified](#not-verified-by-anyone). Checking them
   against the documents is left to Part 2.

Part 2 adds its own decisions to this list.

# Part 1: Dependencies

## Verdict

**No classical public-key cryptography anywhere in the tree**, in any
feature or target: no elliptic curves, RSA, DSA or finite-field
Diffie-Hellman. The public-key algorithms are ML-DSA-87 (`ml-dsa` 0.1.2)
and ML-KEM-1024 (`ml-kem` 0.3.4), which the reviewer found correct against
the final FIPS 204 and FIPS 203 test vectors. `cargo audit` and
`cargo deny` are clean.

The weak part is Shamir sharing of the root key: the `shamir-vault` crate
(H1) and the caller-supplied randomness (H2). Both are in code this repo
copies, so both are proposals for the-grid and **still open in the shipped
crate**. The rest was fixed here or is recorded as an accepted risk.

## Findings

| Id | Finding | Status |
| --- | --- | --- |
| H1 | `shamir-vault` handles the root key in variable time and zeroizes nothing | Proposed upstream: proposal 7. Open |
| H2 | Shamir coefficients come from a caller RNG with no `CryptoRng` bound on `shamir_split` | Proposed upstream: proposal 8. Open |
| H3 | `ml-dsa` and `ml-kem` are unaudited and pre-1.0; fixes ship without RustSec advisories | Accepted risk, with a watch list |
| M1 | Fingerprints and DIDs use SHA3-256 | Referred to Part 2 |
| M2 | `deny.toml` banned no classical crate | Fixed here |
| M3 | Minimum versions in `Cargo.toml` allowed flagged releases | Fixed here; for the grid's manifest, proposal 9 |
| L1 | The `ml-dsa` pin comment understated the safe floor | Fixed here; proposal 9 |
| L2 | `ml-kem` `hazmat` is on and zid calls `encapsulate_deterministic` | Referred to Part 2 |
| L3 | Nine crates were compiled twice | Two removed here (`shamir-vault` 1.3.1); the rest proposals 7, 8 and 10 |
| L4 | The `getrandom` backend is chosen by build flags | Nothing to fix; note for integrators |
| L5 | Nothing enforces `deny.toml` until CI runs | Open, waiting on the user |
| N1 | `shamir-vault` ships no licence file | Evidence in proposal 7 |
| N2 | `shamir-vault` shuffles x-coordinates with a biased modulo | Evidence in proposal 7 |
| N3 | `shamir-vault` has `panic!` paths for zero inputs | Evidence in proposal 7 |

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

Status: [proposal 7](upstream-proposals.md#7-replace-shamir-vault) asks
the-grid to replace the crate with constant-time, zeroizing code that
rejects x = 0 and enforces the 34-byte share. Until then: treat shares as
secrets whose integrity matters, and compare the DID that `verify_shares`
returns with one you already trust.

### H2: Shamir randomness comes from the caller

`shamir_split` takes `&mut dyn RngCore` (`rand_core` 0.6) with no
`CryptoRng` bound. `generate_identity` does require `RngCore + CryptoRng`
and passes its RNG to the split. With predictable coefficients one share
reveals the root key, and nothing detects it. The root key itself comes
from the OS RNG and is not affected.

Status:
[proposal 8](upstream-proposals.md#8-draw-the-shamir-coefficients-from-the-os-rng)
asks the-grid to draw the coefficients from `getrandom` and drop the
parameter. Until then: pass only an OS-seeded cryptographic RNG, such as
`rand::rngs::OsRng` or `rand::thread_rng()` from rand 0.8.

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

Wording zid may use: **"uses CNSA 2.0 algorithms (ML-DSA-87, ML-KEM-1024)"**.
Not "meets", "complies with" or "is validated for" CNSA 2.0, and no FIPS
validation claim: the implementations are unaudited and unvalidated, zid's
fingerprint hash is below the profile (M1), and the reviewer could not read
the profile itself.

### M1: SHA3-256 fingerprints

Fingerprints and DIDs use SHA3-256 (`src/fingerprint.rs:26`); the reviewer
recalls CNSA 2.0 as asking for SHA-384 or SHA-512. This is a design
question about zid's own code. Status: referred to Part 2.

### M2: No classical crate was banned

Nothing stopped a classical crate from entering through a new dependency or
a feature. Status: **fixed here.** `deny.toml` now denies 52 crates by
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

Status: **fixed here.**

- Every direct dependency names the version in `Cargo.lock`.
- Four floor-only dependencies, which zid's code does not use and which
  were already in the build: `rand` 0.8.6 (optional, with `shamir`),
  `keccak` 0.1.6, `num-traits` 0.2.19 (build failure, not an advisory) and
  `zeroize_derive` 1.4.3 (a lint warning that fails `-D warnings` builds).
  No feature set gains a crate or a crate feature from them.

Nothing remains that this repo cannot prevent, as of the advisory database
of 5 December 2026. Two limits:

- The bar is "no RustSec advisory, builds, tests pass". A minimal
  resolution still selects older transitive versions (for example `ctutils`
  0.4.7, `hybrid-array` 0.4.8, `keccak` 0.2.0, `cpufeatures` 0.2.5) that
  nobody reviewed and that H3 says may lack fixes without advisories.
  Consumers should take zid's `Cargo.lock` versions or newer.
- The grid's manifest is unchanged until it takes
  [proposal 9](upstream-proposals.md#9-carry-the-dependency-floors-in-the-grids-manifest).
  On a re-sync, keep this repo's `[dependencies]`.

### L1: The `ml-dsa` pin comment

The comment named only RUSTSEC-2025-0144, as if any version from
0.1.0-rc.3 were safe. Status: **fixed here.** The comments on both pins now
name 0.1.2 and 0.3.3/0.3.4 and their unadvertised fixes, and say to read
the changelogs and GitHub advisories before moving a pin.

### L2: `ml-kem` `hazmat` and deterministic encapsulation

zid enables `ml-kem`'s `hazmat` feature and calls
`encapsulate_deterministic` with its own `getrandom` bytes
(`src/ops/encapsulation.rs:131-140`). Status: referred to Part 2.

### L3: Duplicate crates

Nine crates were compiled in two versions: `cpufeatures`, `crypto-common`,
`digest`, `getrandom`, `keccak`, `rand_core`, `sha3`, `thiserror`,
`thiserror-impl`. Status:

- `thiserror` and `thiserror-impl`: **fixed here** by moving to
  `shamir-vault` 1.3.1. The two published packages were compared: 1.3.1
  changes `thiserror` from 1 to 2, drops the `use core as std;` line that
  `thiserror` 1 needed, and adds a CI workflow file; the algorithm code is
  identical. All tests, including the stored-share known-answer test, pass
  unchanged. H1 applies to 1.3.1 exactly as to 1.3.0.
- The other seven need the-grid: proposals 7 and 8 (`getrandom`,
  `rand_core`) and
  [proposal 10](upstream-proposals.md#10-move-to-hkdf-013-and-sha2-011)
  (the rest). They stay warnings in `cargo deny`.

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

Status: nothing to fix here. Whether the README should say so is left to
Part 2's follow-up.

### L5: Nothing enforces the policy yet

`deny.toml`, `cargo audit` and the minimal-versions checks run only when
someone runs them. The CI workflow exists on another branch and waits for a
GitHub permission only the user can grant. Status: **open, waiting on the
user.** The commands CI should run are [below](#commands).

### N1 to N3: more on `shamir-vault`

No licence file in the package (N1), a slightly biased shuffle of the
public x-coordinates (N2), and `panic!` on zero inputs in `div` and
`eval_polynomial`, with no path from zid found and none proven absent (N3).
None is a vulnerability alone. Status: evidence in proposal 7.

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
  binary was inspected and no timing was measured, for them or for
  `shamir-vault`.
- The ACVP signature-generation vectors for ML-DSA. Only key generation and
  signature verification were run.
- Ten of the eleven build scripts and all four proc macros (above).
- The two release-candidate GitHub advisories for `ml-dsa` (H3).
- That `hkdf` 0.13 and `sha2` 0.11 produce the same outputs in zid
  (proposal 10). They are published; nobody built zid on them.

## Commands

Run from the repository root. The first block is what CI should run on
every change once it exists; none of it runs automatically today (L5).

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
RUSTFLAGS="-D warnings" cargo +stable test --all-features --locked
RUSTFLAGS="-D warnings" cargo +1.87.0 test --all-features --locked
cargo audit
cargo deny --all-features check
```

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
        cargo audit
        cargo deny --all-features check
        RUSTFLAGS="-D warnings" cargo +stable test --all-features --locked
        RUSTFLAGS="-D warnings" cargo +1.87.0 test --all-features --locked
    )
    rm -rf "$copy"
done
```

If it fails after a dependency release, a new advisory or a new compiler:
raise the floor in `Cargo.toml` (a direct floor, or a floor-only dependency
with a comment saying which crate pulls it in and why), never add an
advisory ignore to make it pass.

# Part 2: Code and design

> **Not written yet.** REV72's review of zid's own code and design is
> added here by a later task. Nothing in Part 1 covers it, and nothing
> above should be read as a statement about zid's own code beyond the
> findings it names.

Waiting here from Part 1:

- dependency M1: SHA3-256 fingerprints and DIDs;
- dependency L2: `ml-kem` `hazmat` and `encapsulate_deterministic`;
- L4: whether the README should carry the `getrandom` backend note;
- the share-integrity finding behind proposal 7 (x = 0), which Part 2
  should list under its own id.

Part 2 follows the same layout: verdict, findings table with status, one
section per finding, what was checked and how, what was not verified. Its
proposals continue from 11 in `upstream-proposals.md`, and its decisions
are appended to [Decisions](#decisions).
