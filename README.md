# zid

Post-quantum-only identity keys: one 256-bit root secret derives ML-DSA-87
signing keys and ML-KEM-1024 encapsulation keys with HKDF-SHA-512.

0.4.0 was the ZID of [the-grid](https://github.com/cypher-asi/the-grid)
(`crates/zid`, grid commit `ce78353`). The next release, 0.5.0, diverges
from it: the security review's proposals land here as code, starting with
signing contexts, a bound KDF for shared secrets, enforced capabilities
and zid's own Shamir engine.
See [Tracking the-grid](#tracking-the-grid).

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
  `FETCH`, ...) that say what a machine key may do. `MachineKeyPair::sign`
  needs `SIGN` and `decapsulate` needs `ENCRYPT`; the other flags are for
  the application.
- **Signature**: a pure ML-DSA-87 signature, hedged (randomized with OS
  randomness), tagged with its algorithm.
- **SigningContext**: the role and purpose a signature is made for,
  `zid:v3:<role>:<purpose>` (for example `zid:v3:identity:machine-cert`),
  passed as the FIPS 204 context string. Every `sign` and `verify` takes
  one, and a key accepts only contexts of its own role (`identity` or
  `machine`). `verify_legacy` checks the empty-context signatures of 0.4.0,
  for migration only.
- **EncapBundle / SharedSecret**: ML-KEM-1024 encapsulation to a machine
  public key. It is anonymous: the bundle does not identify or authenticate
  the sender. `SharedSecret::derive_key` turns the secret into a key bound
  to a purpose, the recipient's public keys and the bundle.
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

A `Signature` does not record its signing context: the verifier names the
context it expects. A signing context is at most 255 bytes; its purpose is
non-empty and uses only `a-z`, `0-9`, `-`, `.`, `_` and `:`. A DID suffix
longer than 44 characters is refused before it is decoded.

`SharedSecret::derive_key::<N>` (N from 16 to 64) is HKDF-SHA-512 with no
salt, the shared secret as input key material, and this info, where
`lp(x)` is `x` behind its length as u32 big-endian:

```text
lp("zid:v3:kem-derive-key") ‖ lp(purpose)
  ‖ lp(sig_alg ‖ ML-DSA-87 vk ‖ kem_alg ‖ ML-KEM-1024 ek)   (the recipient)
  ‖ lp(kem_alg ‖ ciphertext)                               (the bundle)
  ‖ N as u32 big-endian
```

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
use zid::{derive_identity_signing_key, Fingerprint, IdentityId, NeuralKey, SigningContext};

let nk = NeuralKey::generate()?;
let sk = derive_identity_signing_key(&nk, IdentityId::new([1; 16]))?;
let vk = sk.verifying_key();

// Every signature names its role and purpose: `zid:v3:identity:login`.
let ctx = SigningContext::identity("login")?;
let sig = sk.sign(&ctx, b"hello")?;
vk.verify(&ctx, b"hello", &sig)?;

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
    MachinePublicKey, NeuralKey, SigningContext,
};

let nk = NeuralKey::generate()?;
let machine = derive_machine_keypair(
    &nk,
    IdentityId::new([1; 16]),
    MachineId::new([2; 16]),
    0,
    MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT,
)?;

// Publish the public key; anyone can encapsulate to it. Get keys from the
// secret with derive_key, bound to a purpose, the recipient and the bundle.
let public = MachinePublicKey::from_bytes(&machine.public_key().to_bytes())?;
let (sender_secret, bundle) = public.encapsulate()?;
let sender_key = sender_secret.derive_key::<32>("example-envelope", &public, &bundle)?;

// Only the machine can decapsulate (it needs the ENCRYPT capability).
let bundle = EncapBundle::from_bytes(&bundle.to_bytes())?;
let receiver_secret = machine.decapsulate(&bundle)?;
let receiver_key =
    receiver_secret.derive_key::<32>("example-envelope", &machine.public_key(), &bundle)?;
assert_eq!(*sender_key, *receiver_key);

// Machine keys sign too (with SIGN), under machine contexts.
let ctx = SigningContext::machine("payload")?;
let sig = machine.sign(&ctx, b"payload")?;
public.verify(&ctx, b"payload", &sig)?;
# Ok::<(), zid::CryptoError>(())
```

### Shamir shares

```rust
use zid::{generate_identity, sign_with_shares, verify_shares, IdentityId, SigningContext};

let identity_id = IdentityId::new([1; 16]);
let bundle = generate_identity(3, 5, identity_id, &mut rand::thread_rng())?;

// Any 3 of the 5 shares recover the identity; the root secret exists only
// during the call and is zeroized afterwards.
let info = verify_shares(&bundle.shares[..3], identity_id)?;
assert_eq!(info.did, bundle.did);

let ctx = SigningContext::identity("login")?;
let sig = sign_with_shares(&bundle.shares[1..4], identity_id, &ctx, b"hello")?;
bundle.verifying_key.verify(&ctx, b"hello", &sig)?;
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

zid gives you keys, signatures and a KEM. It is not a protocol, and it
leaves the checks below to the caller. Each one is a finding of the
review, with its fix in
[`docs/upstream-proposals.md`](docs/upstream-proposals.md):

- **Authenticate the whole `MachinePublicKey` before encapsulating to it.**
  Its DID and fingerprint cover only the ML-DSA key. The ML-KEM key, the
  capabilities and the epoch can be replaced without changing the DID, so
  get the encoded key over an authenticated channel or have it signed.
- **Compare the identity recovered from shares with the DID you expect.**
  A wrong, altered or missing share gives a different key and no error.
  Call `verify_shares` and check its `did` before `sign_with_shares` or
  `derive_machine_keypair_from_shares`.
- **Give every protocol message its own signing purpose.** Since 0.5.0
  each signature is bound to a `SigningContext`, and a key accepts only
  contexts of its own role, but zid cannot tell two of your protocols apart
  if they use the same purpose. Accept `verify_legacy` (empty context) only
  for data stored before 0.5.0.
- **Give `shamir_split` a cryptographic, OS-seeded RNG.** It accepts any
  RNG; with a predictable one a single share reveals the root secret.
- **Get keys from a `SharedSecret` with `derive_key`**, never from
  `expose_raw` (`as_bytes` is deprecated). `decapsulate` returns `Ok` with
  an unrelated secret for a ciphertext made for another key, so only an
  authenticated decryption with the derived key shows it was right; a
  sender who must be known signs the bundle under a signing context.
- **Capabilities guard the holder, not the verifier.** `sign` refuses
  without `SIGN` and `decapsulate` without `ENCRYPT`, which stops mistakes
  by whoever holds the key. The flags in a `MachinePublicKey` you were
  handed are only a claim; trust capabilities only from a statement the
  identity signed.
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

the-grid vendored zid as a post-quantum-only fork in `crates/zid`. 0.4.0
of this repo is that fork:

- In 0.4.0, `src/` and `tests/it/` were copied unchanged from the-grid's
  `crates/zid` (`src/` and `tests/`) at grid commit `ce78353` (2026-12-06).
  Since then they diverge: the review proposals are implemented here
  directly (see `CHANGELOG.md`), and a re-sync from the grid is no longer
  a plain copy.
- `Cargo.toml` is the grid's, with this repo's version (0.4.0, because this
  repo already released a different 0.3.0) and an empty `[workspace]` table
  so the crate builds inside another workspace.
- This README, `tests/readme.rs` (the README example tests),
  `tests/known_answers.rs` and `tests/vectors/` (known-answer tests that
  pin keys, DIDs and encodings to bytes recorded from grid `ce78353`),
  `CHANGELOG.md`, `Cargo.lock` and `docs/` belong to this repo. A change
  taken from the grid is now merged by hand, and must pass the known-answer
  tests unchanged.

`docs/the-grid-differences.md` records the matched commit, what stays in
the-grid, how to re-sync, and open findings to fix in the-grid first.
`docs/upstream-proposals.md` proposes a concrete fix for each finding.

## License

MIT (see the `license` field in `Cargo.toml`).
