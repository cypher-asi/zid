# Implementing the proposals in this repo

How the 20 proposals in [`upstream-proposals.md`](upstream-proposals.md),
which come from the review in
[`security-review-post-quantum.md`](security-review-post-quantum.md), were
implemented here: which proposals went into which package, the order the
packages landed in, when a package counted as done, and what is still
open.

**All five packages are done, and zid 0.5.0 is their release.** What
stays open after it is listed under [Risks and what needs a
person](#risks-and-what-needs-a-person) and in the review's [Released in
zid 0.5.0](security-review-post-quantum.md#released-in-zid-050).

## Why this repo now patches its own code

The user has decided that zid diverges from the-grid for now and is
integrated back later. Until then the proposals are implemented here, in
`src/` and the tests, instead of waiting for the-grid. This replaced two
statements in the docs: "none of this is patched in this repo" in
`upstream-proposals.md`, and "fixed in the-grid first, not patched here"
in the Decisions of [`the-grid-differences.md`](the-grid-differences.md).
PKG-5 updated both documents, and replaced the copy-based re-sync, which
would erase this work, with porting the-grid's changes by hand.

## All 20 proposals

Five proposals were done in this repo before the packages and belong to
none. Every proposal's final status is in
[`upstream-proposals.md`](upstream-proposals.md#status-in-zid-050).

| No. | Proposal | Where |
| --- | --- | --- |
| [1](upstream-proposals.md#1-add-known-answer-vectors) | Known-answer vectors | Done here: `tests/known_answers.rs`, `tests/vectors/` |
| [2](upstream-proposals.md#2-bump-the-crate-version-to-040) | Version 0.4.0 | Done here |
| [3](upstream-proposals.md#3-mark-cryptoerror-as-non_exhaustive) | `#[non_exhaustive]` on `CryptoError` | PKG-2 |
| [4](upstream-proposals.md#4-rename-machinepublickeysigning_key) | `signing_key()` | PKG-3, removed rather than renamed (see Decisions) |
| [5](upstream-proposals.md#5-compile-the-readme-example) | Compile the README example | Done here: `tests/readme.rs` |
| [6](upstream-proposals.md#6-one-rng-stack-for-shamir-and-rand-at-least-086) | One RNG stack, rand 0.8.6 | The floor was done here. The second RNG stack went with 7 (PKG-1) and 8 (PKG-4) |
| [7](upstream-proposals.md#7-replace-shamir-vault) | Replace `shamir-vault` | Engine in PKG-1; the API part (no `Clone`, `to_hex` returning `Zeroizing<String>`) in PKG-4 |
| [8](upstream-proposals.md#8-draw-the-shamir-coefficients-from-the-os-rng) | Shamir coefficients from the OS RNG | PKG-4 |
| [9](upstream-proposals.md#9-carry-the-dependency-floors-in-the-grids-manifest) | Dependency floors | Done here: the floors in `Cargo.toml` |
| [10](upstream-proposals.md#10-move-to-hkdf-013-and-sha2-011) | `hkdf` 0.13, `sha2` 0.11 | PKG-4, unless MSRV forbids it (see Risks) |
| [11](upstream-proposals.md#11-version-3-identifiers-one-break-built-for-replacing-algorithms) | Version 3 identifiers | PKG-3 |
| [12](upstream-proposals.md#12-require-the-expected-identity-when-recovering-from-shares) | Expected identity for shares | PKG-4 |
| [13](upstream-proposals.md#13-signing-contexts-for-role-and-purpose) | Signing contexts | PKG-2 |
| [14](upstream-proposals.md#14-a-kdf-helper-bound-to-recipient-and-purpose) | KDF helper for the shared secret | PKG-2 |
| [15](upstream-proposals.md#15-enforce-capabilities) | Enforce capabilities | PKG-2 |
| [16](upstream-proposals.md#16-smaller-hardening-did-input-length-entropy-errors-secret-copies) | Smaller hardening | PKG-2 |
| [17](upstream-proposals.md#17-guard-the-hidden-and-hazmat-calls) | Hidden and hazmat calls | PKG-2 (comments and pins); the two RustCrypto requests need a person |
| [18](upstream-proposals.md#18-evaluate-slh-dsa-for-the-identity-key) | Evaluate SLH-DSA | PKG-5: kept as a record, option A (ML-DSA-87 only) stands |
| [19](upstream-proposals.md#19-forward-secrecy-belongs-to-the-grids-messaging-protocol) | Forward secrecy in the grid's protocol | PKG-5: kept as a record for the-grid, nothing to change in zid |
| [20](upstream-proposals.md#20-key-wrapping-in-the-grid-aes-256-and-a-kdf-from-the-profile) | Key wrapping in the-grid | PKG-5: kept as a record for the-grid, nothing to change in zid |

## Order

```mermaid
graph LR
    PKG1[PKG-1 Shamir engine] --> PKG4[PKG-4 Shares API and dependencies]
    PKG2[PKG-2 Signing contexts and hardening] --> PKG3[PKG-3 Version 3 identifiers]
    PKG3 --> PKG4
    PKG4 --> PKG5[PKG-5 Docs and 0.5.0 release]
```

PKG-1 and PKG-2 can start at once. PKG-1 changes only `src/sharing/shamir.rs`,
a new `src/sharing/gf256.rs` and the manifests, so it runs next to the others.

## The packages

### PKG-1: Shamir engine

Proposal 7 without its API changes. Waits for nothing.

- Own GF(256) arithmetic in a new `src/sharing/gf256.rs`, used by
  `src/sharing/shamir.rs`: constant time (shift-and-xor multiplication with
  masks, inversion by exponentiation, no table indexed by a secret), the
  same reduction polynomial as `shamir-vault`, zeroization on every path,
  and no `panic!`, indexing or slicing on outside data.
- Removes `shamir-vault` and the floor-only `rand` 0.8.6 from
  `[dependencies]`; with `shamir-vault` gone nothing in a normal build pulls
  in rand 0.8. `rand_core` 0.6 stays, because `shamir_split` keeps its
  `&mut dyn RngCore` parameter until proposal 8 (PKG-4). The dev-dependency
  `rand` also stays: `tests/properties/shamir.rs` splits with a seeded
  `StdRng`.
- Old shares must not change. `stored_shares_recombine_to_the_root_key` in
  `tests/known_answers.rs` checks each stored share's index byte and hex,
  so a share decoded from the old 34-byte format (`index ‖ 32 bytes ‖ x`)
  re-encodes to the same bytes and reports its stored index. Only shares
  made by `split` get x = 1, 2, 3 (shown as their index) and the new
  checksummed encoding.
- `ShamirShare::from_bytes` refuses a wrong length, index 0 and x = 0.
- Tests: the multiplication checked against a simple reference for all
  65,536 products, and the forged x = 0 share and wrong lengths refused.
  `share_with_x_zero_is_refused` and
  `corrupted_share_never_recovers_other_secret` in
  `tests/properties/open_findings.rs` pass when run with `--ignored`.
  PKG-1 leaves their `#[ignore]` in place, so it stays out of the test
  files that PKG-2 to PKG-4 edit; PKG-4 removes it.

**Status: done** (RUS607, merged as q13). Recorded in the review
under [After proposal 7](security-review-post-quantum.md#after-proposal-7).

### PKG-2: Signing contexts and hardening

Proposals 3, 13, 14, 15, 16 and 17. Waits for nothing.

- 3: `#[non_exhaustive]` on `CryptoError`.
- 13: `sign` and `verify` take a `&SigningContext`, encoded as
  `zid:v3:<role>:<purpose>` through pure ML-DSA's context parameter. A
  separately named function verifies the empty-context signatures of 0.4.0,
  for migration only; the stored-signature known-answer tests call it.
- 14: `SharedSecret::derive_key`, with `as_bytes` deprecated in favour of
  `expose_raw`.
- 15: `sign` fails without `SIGN` and `decapsulate` without `ENCRYPT`
  (`CryptoError::CapabilityDenied`); `MachineKeyPair::from_seeds` moves
  behind `testkit`.
- 16: `from_did` rejects a suffix over 44 characters before decoding (PKG-3
  raises the bound to 67 for v3 fingerprints), fixed entropy error
  messages, and `NeuralKey::from_bytes` and the `testkit` functions take
  the secret by reference or in `Zeroizing`.
- 17: a comment at the `expanded_key()` and `encapsulate_deterministic`
  calls saying why and what must hold; the exact pins stay.

**Status: done** (RUS608, merged as q12). Recorded in the review
under [Fixed in zid 0.5.0](security-review-post-quantum.md#fixed-in-zid-050-proposals-3-11-and-13-to-17).

### PKG-3: Version 3 identifiers

Proposals 11 and 4. Waits for PKG-2: both change the signing and key types
and the same tests.

- v3 fingerprint and DID, `MachinePublicKey` version 2 and the
  identity-signed machine-key certificate, issued by its own function.
- `MachinePublicKey::signing_key()` is removed.
- Old identifiers stay readable. The known-answer tests pin v2
  fingerprints and DIDs and the version 1 `MachinePublicKey` encoding
  (`machine_public_key_bytes`, `machine_fingerprint_and_did`,
  `stored_shares_give_the_pinned_keys`). So the v2 fingerprint and DID stay
  computable and accepted, and version 1 encodings stay decodable, for
  reading until 0.6.0. New v3 values get new vectors next to the old ones.
- Removes the `#[ignore]` of `machine_did_covers_kem_key` and
  `machine_did_differs_from_identity_did_of_same_key`, and adds a
  certificate test: a changed capability or epoch fails verification.

**Status: done** (RUS610, merged as q14). Recorded in the review
under [Fixed in zid 0.5.0](security-review-post-quantum.md#fixed-in-zid-050-proposals-3-11-and-13-to-17).

### PKG-4: Shares API and dependencies

Proposals 8, 12, the API part of 7, and 10. Waits for PKG-1 and PKG-3.

- 8: `shamir_split` and `generate_identity` draw from `getrandom` and lose
  their RNG parameter; `rand_core` 0.6 leaves the dependencies. A
  deterministic split goes behind `testkit`, because the property tests
  seed their splits.
- 12: `verify_shares`, `sign_with_shares` and
  `derive_machine_keypair_from_shares` take the expected identity as a
  `&Fingerprint`; `identity_from_shares` returns the recovered identity for
  callers with nothing to compare against yet.
- 7, API part: `ShamirShare` loses `Clone`, and `to_hex` returns
  `Zeroizing<String>`.
- 10: `hkdf` 0.13, `sha2` 0.11 and `sha3` 0.12, then the `keccak`
  floor-only dependency goes. Outputs must not change.
- Removes the `#[ignore]` of the two share tests from PKG-1 and switches on
  `recovery_never_yields_other_identity`, passing it the expected identity.

**Status: done** (RUS616). All four proposals landed; the choices are
recorded in the review under
[Fixed in zid 0.5.0: proposals 7 (API), 8, 10 and 12](security-review-post-quantum.md#fixed-in-zid-050-proposals-7-api-8-10-and-12).
In short: a v2 expected identity is accepted until 0.6.0;
`issue_machine_certificate_with_shares` closes proposal 11's open item;
the testkit split is HKDF-seeded (`testkit::shamir_split_from_seed`);
sha2 0.11.0 built on 1.87 and audits clean, so proposal 10 is not
deferred. Instead of a `~0.11.0` requirement, which would also stop
downstream builds on Rust 1.88 or later from taking sha2 0.11.3, the
requirement is `0.11.0`, `Cargo.lock` holds 0.11.0, and
`resolver = "3"` keeps `cargo update` within the MSRV. No test is ignored
any more, and no rand 0.8 or `rand_core` 0.6 is left in the tree.

For PKG-5: the version number; moving "fixed in 0.5.0" statuses to the
release wording; the README duties that remain (certificates, expected
identity, purposes, `derive_key`, capabilities, v2 DIDs, forward secrecy,
the `getrandom` backend); the v2 expected-identity path of the shares API
goes in 0.6.0 with `fingerprint_v2` and `MachinePublicKeyV1`; the sha2
hold is lifted when the MSRV reaches 1.88.

### PKG-5: Docs and the 0.5.0 release

Waits for PKG-4.

- Proposals 18, 19 and 20 stay as records: they ask nothing of zid's code.
- Review statuses in `security-review-post-quantum.md` and
  `upstream-proposals.md` move from "open" or "proposed upstream" to fixed
  here, and the README Security section loses the duties that no longer
  apply.
- Version 0.5.0 and its `CHANGELOG.md` entry.
- The re-sync section of `the-grid-differences.md` is rewritten: instead of
  copying the grid's `src/`, port the-grid's changes to `crates/zid` since
  `42336fa` onto this repo's code.

**Status: done** (RUS618). Version 0.5.0, and the CHANGELOG's Unreleased
section became the 0.5.0 entry, with the 0.6.0 deprecations. Every
finding and proposal has its final status in release wording ("fixed in
0.5.0"), with a status table for all 20 proposals in
`upstream-proposals.md`; proposals 18 to 20 are records. The README
Security section keeps eight duties (certificates, the expected identity,
signing purposes, `derive_key`, capabilities, v2 DIDs, forward secrecy,
the `getrandom` backend), checked against the review. The choices left
open are recorded in the review under [Released in zid
0.5.0](security-review-post-quantum.md#released-in-zid-050): v2
identifiers, `MachinePublicKeyV1`, the v2 expected identity and
`SharedSecret::as_bytes` go in 0.6.0; 0.4.0 shares stay readable;
`verify_legacy` is left to the user; no `#[deprecated]` on the migration
APIs; the sha2 hold stays until the MSRV is 1.88. The port of the-grid:
since `42336fa` the grid changed `crates/zid` once, in `1f5477e`
(`rust-version` from the grid workspace), which is not taken; the port
log and procedure are in `the-grid-differences.md`. Nothing was
published and no tag was pushed.

## Why PKG-2 to PKG-4 run one after another

`README.md` with `tests/readme.rs`, `tests/known_answers.rs`, `tests/it/`
and `tests/properties/`, together with `src/sharing/shares_api.rs`, call
nearly the whole public API: `sign`, `verify`, `did`,
`NeuralKey::from_bytes`, `from_seeds`, `signing_key()` and the shares
functions. Every breaking proposal edits them. Run in parallel, the
packages would conflict in the same lines; one after another, each
rebases once.

## Done for every package

- `cargo fmt --all -- --check`.
- `cargo clippy --all-targets --all-features -- -D warnings`.
- `cargo test --all-features` passes, on stable and on 1.87.
- The known-answer tests pass with no expected value edited and no vector
  regenerated. Call sites in the tests may change (a new parameter, a
  renamed function, the migration verify of proposal 13, the read-only
  path for version 1 encodings); the constants and `tests/vectors/` may
  not. A new format gets new vectors next to the old ones.
- A package that changes `Cargo.toml` or `Cargo.lock` also passes
  `cargo audit`, `cargo deny --all-features check` and both
  minimal-versions checks in
  [Commands](security-review-post-quantum.md#commands). That is PKG-1 and
  PKG-4, and PKG-5 for the version.

## Decisions

- **No new dependency.** The GF(256) code is this repo's own, and SHA-384
  comes from `sha2`, which zid already uses.
- **The v3 fingerprint is 49 bytes**: a version byte, then SHA-384 over
  length-prefixed fields with role ids, so identity and machine DIDs of
  the same key differ.
- **New formats are big-endian and length-prefixed.** This settles review
  note N1: the epoch in the certificate is big-endian, like the HKDF info.
  The little-endian version 1 encoding is only read.
- **v2 DIDs are still accepted for reading until 0.6.0.** Only v3 is
  issued.
- **The machine certificate is issued by its own function**, not returned
  with the key pair as proposal 11 suggested. Derivation keeps its return
  type, and a certificate can be issued for any machine public key from
  the identity key, whenever its holder chooses.
- **`signing_key()` is removed with no replacement**, not renamed to
  `verifying_key()` as proposal 4 asked. Handing a machine key out as an
  `IdentityVerifyingKey` is the role confusion of review finding M2.
  Machine keys verify through `MachinePublicKey::verify` and expose their
  bytes through `ml_dsa_bytes()`.
- **Signing contexts are `zid:v3:<role>:<purpose>`.**
- **Recovery from shares takes the expected identity as a
  `&Fingerprint`.**
- **All API breaks ship together as 0.5.0**, so callers change once.
- **`sha2` 0.11 is held at 0.11.0** if that release builds on 1.87 and
  `cargo audit` is clean (see Risks); otherwise proposal 10 is deferred.
  It does; held through `Cargo.lock` and `resolver = "3"` (PKG-4 status).
  The hold is lifted when the MSRV reaches 1.88.
- **Removed in 0.6.0** (PKG-5): v2 identifiers with `fingerprint_v2()`
  and the v2 expected identity of the shares API, `MachinePublicKeyV1`,
  and `SharedSecret::as_bytes`. 0.4.0 shares stay readable.

## Risks and what needs a person

- **MSRV 1.87 and proposal 10.** Resolved: on crates.io, `hkdf` 0.13.0,
  `hmac` 0.13.0, `sha3` 0.12.0 and `digest` 0.11 declare rust-version
  1.85, but `sha2` 0.11.1 and 0.11.3 declare 1.88. zid builds and audits
  cleanly on `sha2` 0.11.0, so proposal 10 landed with sha2 held there.
  Raising the MSRV to 1.88, which lifts the hold, is the user's decision.
- **The two RustCrypto requests of proposal 17** (randomized signing with
  a context on `SigningKey`, and a fallible encapsulation) need a GitHub
  account.
- **CI** ([review L5](security-review-post-quantum.md#l5-nothing-enforces-the-policy-yet))
  waits for a GitHub permission only the user can grant. Until then the
  done checks run by hand.
- **Publishing.** zid 0.5.0 is not published to crates.io and not tagged;
  both are the user's.
- **`verify_legacy` after 0.6.0**, and integrating zid back into the-grid,
  are the user's to decide.
