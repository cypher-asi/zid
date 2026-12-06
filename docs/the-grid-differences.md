# zid and the-grid

zid was extracted from the-grid on 2026-02-26 (grid commit `21a3f9c`). The
grid then used this repo, first by sibling path and later as a git dependency
pinned to `346a9f4` (grid `f158bc8`). In PQ hardening phase 3 (grid commits
`e908e78`, `42336fa` and `98a0dee`, 2026-12-06) the grid vendored zid back in as
`crates/zid`: a **post-quantum-only fork** that also calls itself zid 0.3.0.
The grid's plan (`docs/security/pq-hardening-plan.md`, "Phase 3 decisions")
records that upstream zid is left untouched on purpose, because other users
depend on the hybrid crate.

The only grid branch with unlanded zid changes,
`aura/pq-phase-3-identity-crypto-4b9c4426`, is an earlier draft of the same
fork, and master replaced it.

This document was written for zid 0.3.0 against the-grid master `2c7150f`.

## Differences

| Area | the-grid `crates/zid` 0.3.0 | this crate 0.3.0 |
| --- | --- | --- |
| Signatures | ML-DSA-87 only | Ed25519 + ML-DSA-65, both must verify |
| Key agreement | ML-KEM-1024 only, anonymous (`encapsulate()` takes no sender) | X25519 static DH + ML-KEM-768, HKDF-combined, sender-authenticated |
| Derivation | HKDF-SHA-512, `zid:v2:*` labels, 64-byte ML-KEM seed | HKDF-SHA256, zero-id `cypher:*:v1` labels (unchanged since 0.2) |
| Signature wire format | `alg_id ‖ sig` (4628 B) | `ed25519 ‖ ml_dsa` (3373 B) |
| Public key encodings | identity `alg_id ‖ vk`; machine `version ‖ dsa ‖ kem ‖ caps ‖ epoch` | identity `version ‖ ed25519 ‖ dsa`; machine `version ‖ ed25519 ‖ x25519 ‖ dsa ‖ kem ‖ caps ‖ epoch` |
| DIDs | `did:zid:` base58 SHA3-256 fingerprint (`Fingerprint`) | `did:key` Ed25519, plus `verify_did_ed25519` |
| Features | `serde`, `shamir`, `testkit` | `serde`, `did`, `shamir`, `commitment`, `uuid`, `server`, `testkit` |
| Extras | none | BLAKE3 NeuralKey commitment, `uuid` conversions, `MachineKeyPair::ed25519_signing_key` |
| Shared hardening | ml-dsa `=0.1.2`, ml-kem `=0.3.4`, hedged signing, OS-RNG `NeuralKey::generate()`, zeroization, strict decoders, serde ids | same, ported in 0.3.0 |
| MSRV | 1.87 | 1.87 |

## Ported from the-grid

- ml-dsa `=0.1.2` (RUSTSEC-2025-0144 fix) and ml-kem `=0.3.4`, with
  `getrandom` 0.4 for OS randomness.
- Hedged ML-DSA signing with an empty context; `sign` returns `Result`.
- `NeuralKey::generate()` from the OS RNG with entropy validation and retry;
  `to_bytes` returns `Zeroizing`.
- Zeroization of the seeds, HKDF output, KEM secrets, Shamir shares and
  recovered secret that zid holds (not `shamir-vault`'s internal buffers);
  borrowed seeds in `from_seeds`.
- Strict decoding: exact lengths, canonical keys, unknown capability bits
  rejected, Shamir index 0 and empty data rejected.
- Versioned `to_bytes`/`from_bytes` for verifying and machine public keys
  (same approach as the grid, with hybrid layouts).
- New error variants, serde for `IdentityId`/`MachineId`, `Hash` on
  capabilities, table-driven `to_string_vec`, `Debug` on identity bundles,
  the `testkit` warning.
- Test layout: one integration test binary under `tests/it/`.

## Left in the-grid (grid-specific)

| Change | Why it stays there |
| --- | --- |
| Removing Ed25519 and X25519; ML-DSA-87 and ML-KEM-1024 | The grid's PQ-only policy. This crate is hybrid by design. |
| HKDF-SHA-512 and `zid:v2:*` labels | Changes every derived key and breaks zero-id compatibility. The grid chose a clean break; this crate must not. |
| Tagged `Signature` / `EncapBundle` and anonymous KEM | Different wire format; would break existing users. |
| `did:zid` and `Fingerprint` (SHA3-256); dropping `did:key`, `verify_did_ed25519` and `ed25519_signing_key` | Tied to the PQ-only identity model and grid ZID records. |
| Dropping the `did`, `commitment`, `uuid` and `server` features | Used by zero-auth and other dependents. |
| `grid-programs/zid`, `grid-crypto` key envelopes, `zode-bin` vault, workspace wiring | Grid application code that wraps zid. |

## Decisions

- zid stays hybrid and zero-id compatible; the grid's fork is a separate
  crate. Renaming the fork (for example `zid-pq`) would avoid two different
  crates both being "zid 0.3.0".
- Where the generic hardening changed the API, this crate took the grid's
  option and released it as 0.3.0 (see `CHANGELOG.md`).
- ml-kem moved to `=0.3.4` together with ml-dsa so the crate has one
  RustCrypto stack and the grid's tested pins.
- RUSTSEC-2026-0620 (curve25519-dalek, AVX-512 backend only) is documented,
  not fixed: the fix needs curve25519-dalek 5.1 and a major ed25519-dalek
  upgrade.
- The empty `server` feature is kept so that dependents enabling it still build.
