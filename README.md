# zid

Post-quantum-only identity keys: one 256-bit root secret derives ML-DSA-87
signing keys and ML-KEM-1024 encapsulation keys with HKDF-SHA-512.

Since 0.4.0 this crate tracks the ZID of
[the-grid](https://github.com/cypher-asi/the-grid) (`crates/zid`). Its `src/`
and `tests/it/` are copies of the grid's at grid commit `ce78353`, except
`src/sharing/`, which has zid's own Shamir engine. See
[Tracking the-grid](#tracking-the-grid).

0.4.0 is not compatible with 0.3 or earlier. Ed25519 and X25519 are gone, and
the same NeuralKey derives different keys. See `CHANGELOG.md`.

## Concepts

- **NeuralKey**: a 256-bit root secret drawn from OS randomness and
  entropy-checked. All keys are derived from it. Zeroized on drop.
- **IdentityId / MachineId**: 128-bit identifiers that scope derivation.
- **IdentitySigningKey / IdentityVerifyingKey**: an ML-DSA-87 (FIPS 204) key
  pair, one per `IdentityId`.
- **MachineKeyPair / MachinePublicKey**: an ML-DSA-87 signing key and an
  ML-KEM-1024 (FIPS 203) decapsulation key, one per (identity, machine,
  epoch), with capability flags.
- **Epoch**: a rotation counter. A new epoch derives a fresh machine key set
  from the same NeuralKey.
- **MachineKeyCapabilities**: bit flags (`SIGN`, `ENCRYPT`, `STORE`,
  `FETCH`, ...) that say what a machine key may do.
- **Signature**: an ML-DSA-87 signature, hedged (randomized with OS
  randomness) with an empty context, tagged with its algorithm.
- **EncapBundle / SharedSecret**: ML-KEM-1024 encapsulation to a machine
  public key. It is anonymous: the bundle does not identify or authenticate
  the sender.
- **Fingerprint / DID**: `SHA3-256("zid:fingerprint:v2" || alg_id || vk)` of
  an ML-DSA-87 verifying key, written as `did:zid:` + base58. Fingerprints
  compare in constant time.
- **ShamirShare**: a t-of-n share of the NeuralKey (`shamir` feature).

## Key derivation

HKDF-SHA-512, no salt, with these info strings (`||` is concatenation,
`epoch_be` is the epoch as u64 big-endian):

```text
NeuralKey (32 B)
├── "zid:v2:identity" || identity_id                          → 32 B seed → IdentitySigningKey (ML-DSA-87)
└── "zid:v2:machine" || identity_id || machine_id || epoch_be → 32 B machine seed
    ├── "zid:v2:machine:sign" || machine_id                   → 32 B seed → ML-DSA-87 signing key
    └── "zid:v2:machine:kem" || machine_id                    → 64 B seed (d || z) → ML-KEM-1024 key
```

## Wire formats

Every decoder is strict: an unknown tag or version, a wrong length, a
non-canonical key or DID, or an unknown capability bit is an error.

| Type | Layout | Bytes |
|------|--------|-------|
| `Signature` | `alg_id (1) ‖ ML-DSA-87 signature (4627)` | 4628 |
| `EncapBundle` | `alg_id (1) ‖ ML-KEM-1024 ciphertext (1568)` | 1569 |
| `IdentityVerifyingKey` | `alg_id (1) ‖ ML-DSA-87 vk (2592)` | 2593 |
| `MachinePublicKey` | `version (1) ‖ ML-DSA-87 vk (2592) ‖ ML-KEM-1024 ek (1568) ‖ caps (u32 LE) ‖ epoch (u64 LE)` | 4173 |
| `ShamirShare` | `0x01 ‖ x (1, non-zero) ‖ y (32) ‖ checksum (4)` (or hex), written by `shamir_split` | 38 |
| `ShamirShare` from 0.4.0 | `index (1, non-zero) ‖ y (32) ‖ x (1, non-zero)` (or hex), still read | 34 |

`alg_id` is 1 for ML-DSA-87 (`SignatureAlgorithm`) and 1 for ML-KEM-1024
(`KemAlgorithm`). A share's checksum is the first 4 bytes of
SHA-512(`"zid:shamir-share:v1" ‖ 0x01 ‖ x ‖ y`); it catches typing and
storage errors, not tampering. Shares of any other length, or with x = 0,
are refused. A new share's index is its x-coordinate; a 0.4.0 share's
index is a label that recovery ignores. `MACHINE_PUBLIC_KEY_VERSION` is 1. With the `serde`
feature a `Signature` serializes as its tagged bytes and is decoded strictly.

## Features

| Feature   | Default | Description                                              |
|-----------|---------|----------------------------------------------------------|
| `serde`   | yes     | Serde support for `Signature`, ids and capabilities      |
| `shamir`  | yes     | Shamir sharing and the threshold API                     |
| `testkit` | no      | Deterministic derivation from raw seeds (tests only)     |

Enable `testkit` only from `[dev-dependencies]`, never in a shipped build.

## Usage

`tests/readme.rs` compiles and runs every `rust` example below as part of
`cargo test`, and fails if an example here no longer matches its copy there.
Change an example and its test together.

### Identity keys and DIDs

```rust
use zid::{derive_identity_signing_key, Fingerprint, IdentityId, NeuralKey};

let nk = NeuralKey::generate()?;
let sk = derive_identity_signing_key(&nk, IdentityId::new([1; 16]))?;
let vk = sk.verifying_key();

let sig = sk.sign(b"hello")?;
vk.verify(b"hello", &sig)?;

let did = vk.did();
assert!(did.starts_with("did:zid:"));
vk.matches_did(&did)?;
assert!(Fingerprint::from_did(&did)? == vk.fingerprint());
# Ok::<(), zid::CryptoError>(())
```

### Machine keys and encapsulation

```rust
use zid::{
    derive_machine_keypair, EncapBundle, IdentityId, MachineId, MachineKeyCapabilities,
    MachinePublicKey, NeuralKey,
};

let nk = NeuralKey::generate()?;
let machine = derive_machine_keypair(
    &nk,
    IdentityId::new([1; 16]),
    MachineId::new([2; 16]),
    0,
    MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT,
)?;

// Publish the public key; anyone can encapsulate to it.
let public = MachinePublicKey::from_bytes(&machine.public_key().to_bytes())?;
let (sender_secret, bundle) = public.encapsulate()?;

// Only the machine can decapsulate.
let bundle = EncapBundle::from_bytes(&bundle.to_bytes())?;
let receiver_secret = machine.decapsulate(&bundle)?;
assert_eq!(sender_secret.as_bytes(), receiver_secret.as_bytes());

// Machine keys sign too.
let sig = machine.sign(b"payload")?;
public.verify(b"payload", &sig)?;
# Ok::<(), zid::CryptoError>(())
```

### Shamir shares

```rust
use zid::{generate_identity, sign_with_shares, verify_shares, IdentityId};

let identity_id = IdentityId::new([1; 16]);
let bundle = generate_identity(3, 5, identity_id, &mut rand::thread_rng())?;

// Any 3 of the 5 shares recover the identity; the root secret exists only
// during the call and is zeroized afterwards.
let info = verify_shares(&bundle.shares[..3], identity_id)?;
assert_eq!(info.did, bundle.did);

let sig = sign_with_shares(&bundle.shares[1..4], identity_id, b"hello")?;
bundle.verifying_key.verify(b"hello", &sig)?;
# Ok::<(), zid::CryptoError>(())
```

The Shamir API takes a `rand` 0.8 (`rand_core` 0.6) RNG for the polynomial
coefficients.

## Security

zid is post-quantum only. It uses the CNSA 2.0 algorithms for signatures
and key establishment (ML-DSA-87 and ML-KEM-1024), with two caveats: the
fingerprint hash is SHA3-256, which CNSA 2.0 does not approve as a
general-purpose hash, and the implementations (the pre-1.0 `ml-dsa` and
`ml-kem` crates) are neither audited nor validated. zid does not claim to
comply with CNSA 2.0.

zid 0.4.0 gives you keys, signatures and a KEM. It is not a protocol, and
it leaves these checks to the caller. Each one is an open finding of the
review, proposed to the-grid in
[`docs/upstream-proposals.md`](docs/upstream-proposals.md):

- **Authenticate the whole `MachinePublicKey` before encapsulating to it.**
  Its DID and fingerprint cover only the ML-DSA key. The ML-KEM key, the
  capabilities and the epoch can be replaced without changing the DID, so
  get the encoded key over an authenticated channel or have it signed.
- **Compare the identity recovered from shares with the DID you expect.**
  A wrong, altered or missing share gives a different key and no error.
  Call `verify_shares` and check its `did` before `sign_with_shares` or
  `derive_machine_keypair_from_shares`.
- **Put the role and purpose in every message you sign.** Signatures have
  no context, and identity and machine keys are the same kind of key, so a
  signature made for one purpose verifies for any other.
- **Give `shamir_split` a cryptographic, OS-seeded RNG.** It accepts any
  RNG; with a predictable one a single share reveals the root secret.
- **Do not use a `SharedSecret` as a key directly.** Derive keys from it
  with a KDF that also takes the recipient's key and the purpose.
  `decapsulate` returns `Ok` with an unrelated secret for a ciphertext made
  for another key, so only an authenticated decryption shows it was right.
- **Capabilities are not enforced.** `sign` and `decapsulate` work whatever
  the flags say. Check them yourself, on a key you have authenticated.
- **There is no forward secrecy, and zid is not a session protocol.** Every
  machine KEM key of every epoch derives from the root secret, so whoever
  gets the root secret or enough shares can decrypt everything recorded.
  Messaging needs ephemeral keys and a ratchet on top of zid.
- **The final binary chooses the randomness source.** `getrandom` picks its
  backend from build flags (`--cfg getrandom_backend`); a custom backend
  replaces the entropy behind every key. zid relies on the operating
  system's generator and makes no claim about it.

The full post-quantum review of zid 0.4.0, dependencies and code, with
what was checked and what was not, is in
[`docs/security-review-post-quantum.md`](docs/security-review-post-quantum.md).
The dependency tree contains no classical public-key cryptography, and
`deny.toml` keeps it that way.

## Minimum supported Rust version

Rust 1.87 (`rust-version` in `Cargo.toml`), required by `ml-dsa` 0.1.

## Tracking the-grid

the-grid vendored zid as a post-quantum-only fork in `crates/zid`. From
0.4.0 this repo follows that fork instead of keeping the hybrid crate:

- `src/` and `tests/it/` are copied unchanged from the-grid's `crates/zid`
  (`src/` and `tests/`) at grid commit `ce78353` (2026-12-06), except
  `src/sharing/`: by the user's decision zid diverges there, with its own
  Shamir engine in place of `shamir-vault` (proposal 7). A re-sync must
  keep it.
- `Cargo.toml` is the grid's, with this repo's version (0.4.0, because this
  repo already released a different 0.3.0) and an empty `[workspace]` table
  so the crate builds inside another workspace.
- This README, `tests/readme.rs` (the README example tests),
  `tests/known_answers.rs` and `tests/vectors/` (known-answer tests that
  pin keys, DIDs and encodings to bytes recorded from grid `ce78353`),
  `CHANGELOG.md`, `Cargo.lock` and `docs/` belong to this repo. A re-sync
  replaces only `src/` and `tests/it/`.

`docs/the-grid-differences.md` records the matched commit, what stays in
the-grid, how to re-sync, and open findings to fix in the-grid first.
`docs/upstream-proposals.md` proposes a concrete fix for each finding.

## License

MIT (see the `license` field in `Cargo.toml`).
