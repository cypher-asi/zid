# zid

Post-quantum-only identity keys: one 256-bit root secret derives ML-DSA-87
signing keys and ML-KEM-1024 encapsulation keys with HKDF-SHA-512.

zid 0.4.0 was the ZID of [the-grid](https://github.com/cypher-asi/the-grid)
(`crates/zid`, grid commit `ce78353`). 0.5.0 diverges from it: it
releases the fixes of a post-quantum security review as zid's own code:
signing contexts, a bound KDF for shared secrets, enforced capabilities,
zid's own Shamir engine with OS-random coefficients and identity-checked
recovery, and version 3 DIDs with identity-signed machine certificates.
Keys do not change; DIDs and the machine public key encoding do, and the
0.4.0 forms are read for migration until 0.6.0. See `CHANGELOG.md` and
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
  epoch). The key pair knows the capability flags it was derived with; the
  public key holds only the two public keys.
- **MachineCertificate**: the identity key's signed statement that a
  machine key, named by its fingerprint, belongs to the identity with the
  given identity id, machine id, epoch and capabilities. Issued by
  `MachineCertificate::issue` and checked by `verify` against the identity
  key and the machine key. Others learn a machine's capabilities and epoch
  only from a verified certificate.
- **Epoch**: a rotation counter. A new epoch derives a fresh machine key set
  from the same NeuralKey.
- **MachineKeyCapabilities**: bit flags (`SIGN`, `ENCRYPT`, `STORE`,
  `FETCH`, ...) that say what a machine key may do. `MachineKeyPair::sign`
  needs `SIGN` and `decapsulate` needs `ENCRYPT`; the other flags are for
  the application. A verifier reads them from the machine's certificate.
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
- **Fingerprint / DID**: a version 3 fingerprint is 49 bytes, `0x03`
  followed by SHA-384 over the key's role (identity or machine) and its
  public keys with their algorithm ids, written as `did:zid:` + base58. A
  machine DID covers both of the machine's public keys and never equals an
  identity DID. Version 2 DIDs (32 bytes, SHA3-256 of the ML-DSA key alone,
  from zid 0.4.0) still parse, and keys compute them with
  `fingerprint_v2()`, for migration until 0.6.0. Fingerprints compare in
  constant time, and a v2 and a v3 fingerprint are never equal.
- **ShamirShare**: a t-of-n share of the NeuralKey (`shamir` feature),
  zeroized on drop and not `Clone`. Recovering from shares always names
  the identity the shares must give (its `Fingerprint`), except in
  `identity_from_shares`.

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

In the new formats an algorithm or version byte comes before each key, a
field whose length depends on an algorithm or version is written as
`lp(x)` (`x` behind its length as u32 big-endian), and fixed-width ids and
integers have no prefix and are big-endian.

| Type | Layout | Bytes |
|------|--------|-------|
| `Signature` | `alg_id (1) ‖ ML-DSA-87 signature (4627)` | 4628 |
| `EncapBundle` | `alg_id (1) ‖ ML-KEM-1024 ciphertext (1568)` | 1569 |
| `IdentityVerifyingKey` | `alg_id (1) ‖ ML-DSA-87 vk (2592)` | 2593 |
| `Fingerprint` | `version (1) = 3 ‖ SHA-384(input) (48)` | 49 |
| `Fingerprint` from 0.4.0 | `SHA3-256("zid:fingerprint:v2" ‖ alg_id ‖ vk)`, still read | 32 |
| `MachinePublicKey` | `version (1) = 2 ‖ sig_alg (1) ‖ lp(ML-DSA-87 vk (2592)) ‖ kem_alg (1) ‖ lp(ML-KEM-1024 ek (1568))` | 4171 |
| `MachinePublicKeyV1` (0.4.0, read only) | `version (1) = 1 ‖ ML-DSA-87 vk (2592) ‖ ML-KEM-1024 ek (1568) ‖ caps (u32 LE) ‖ epoch (u64 LE)` | 4173 |
| `MachineCertificate` | `version (1) = 1 ‖ lp(identity fingerprint (49)) ‖ identity_id (16) ‖ machine_id (16) ‖ epoch (u64 BE) ‖ caps (u32 BE) ‖ lp(machine fingerprint (49)) ‖ lp(signature (4628))` | 4783 |
| `ShamirShare` | `0x01 ‖ x (1, non-zero) ‖ y (32) ‖ checksum (4)` (or hex), written by `shamir_split` | 38 |
| `ShamirShare` from 0.4.0 | `index (1, non-zero) ‖ y (32) ‖ x (1, non-zero)` (or hex), still read | 34 |

`alg_id` is 1 for ML-DSA-87 (`SignatureAlgorithm`) and 1 for ML-KEM-1024
(`KemAlgorithm`); both enums are `#[non_exhaustive]`. A share's checksum
is the first 4 bytes of
SHA-512(`"zid:shamir-share:v1" ‖ 0x01 ‖ x ‖ y`); it catches typing and
storage errors, not tampering. Shares of any other length, or with x = 0,
are refused. A new share's index is its x-coordinate; a 0.4.0 share's
index is a label that recovery ignores. With the `serde` feature a
`Signature` serializes as its tagged bytes and is decoded strictly.

The input of a v3 fingerprint is a list of `lp` fields, with role 1 for an
identity and 2 for a machine:

```text
identity: lp("zid:fingerprint:v3") ‖ lp([1]) ‖ lp([sig_alg]) ‖ lp(vk)
machine:  lp("zid:fingerprint:v3") ‖ lp([2]) ‖ lp([sig_alg]) ‖ lp(vk) ‖ lp([kem_alg]) ‖ lp(ek)
```

A DID is `did:zid:` + base58 of the 49 bytes (or of the 32 bytes of a v2
fingerprint). `Fingerprint::from_did` reads both versions; `version()`
tells them apart. `did()` and `matches_did()` on keys are v3 only.

`MACHINE_PUBLIC_KEY_VERSION` is 2, and `MachinePublicKey::from_bytes`
reads only version 2. `MachinePublicKeyV1` reads the 0.4.0 encoding, whose
capabilities and epoch are unauthenticated claims; zid no longer writes
it. A `MachineCertificate` is signed by the identity key under the signing
context `zid:v3:identity:machine-cert`, over every byte before
`lp(signature)`, and holds only v3 fingerprints.

A `Signature` does not record its signing context: the verifier names the
context it expects. A signing context is at most 255 bytes; its purpose is
non-empty and uses only `a-z`, `0-9`, `-`, `.`, `_` and `:`. A DID suffix
longer than 67 characters (the longest 49-byte value) is refused before it
is decoded.

`SharedSecret::derive_key::<N>` (N from 16 to 64) is HKDF-SHA-512 with no
salt, the shared secret as input key material, and this info:

```text
lp("zid:v3:kem-derive-key") ‖ lp(purpose)
  ‖ lp(sig_alg ‖ ML-DSA-87 vk ‖ kem_alg ‖ ML-KEM-1024 ek)   (the recipient)
  ‖ lp(kem_alg ‖ ciphertext)                               (the bundle)
  ‖ N as u32 big-endian
```

## Features

| Feature   | Default | Description                                                            |
|-----------|---------|------------------------------------------------------------------------|
| `serde`   | yes     | Serde support for `Signature`, ids and capabilities                    |
| `shamir`  | yes     | Shamir sharing and the threshold API                                   |
| `testkit` | no      | Deterministic derivation and Shamir splits from raw seeds (tests only) |

Enable `testkit` only from `[dev-dependencies]`, never in a shipped build.

## Usage

`tests/readme.rs` compiles and runs every `rust` example below as part of
`cargo test`, and fails if an example here no longer matches its copy there.
Change an example and its test together.

### Identity keys and DIDs

```rust
use zid::{
    derive_identity_signing_key, Fingerprint, FingerprintVersion, IdentityId, NeuralKey,
    SigningContext,
};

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

// A DID stored by zid 0.4.0 is version 2. Read it for migration only.
let stored = vk.fingerprint_v2().to_did();
let old = Fingerprint::from_did(&stored)?;
assert_eq!(old.version(), FingerprintVersion::V2);
assert!(old == vk.fingerprint_v2());
# Ok::<(), zid::CryptoError>(())
```

### Machine keys, certificates and encapsulation

```rust
use zid::{
    derive_identity_signing_key, derive_machine_keypair, EncapBundle, IdentityId,
    MachineCertificate, MachineId, MachineKeyCapabilities, MachinePublicKey, NeuralKey,
    SigningContext,
};

let nk = NeuralKey::generate()?;
let identity_id = IdentityId::new([1; 16]);
let machine_id = MachineId::new([2; 16]);
let identity = derive_identity_signing_key(&nk, identity_id)?;
let machine = derive_machine_keypair(
    &nk,
    identity_id,
    machine_id,
    0,
    MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT,
)?;

// The identity certifies the machine key, its epoch and its capabilities.
let cert = MachineCertificate::issue(
    &identity,
    identity_id,
    &machine.public_key(),
    machine_id,
    machine.epoch(),
    machine.capabilities(),
)?;

// Publish the public key and the certificate. Check the certificate with
// the identity key you trust before using the machine key.
let public = MachinePublicKey::from_bytes(&machine.public_key().to_bytes())?;
let cert = MachineCertificate::from_bytes(&cert.to_bytes())?;
cert.verify(&identity.verifying_key(), &public)?;
let caps = cert.capabilities();
assert!(caps.contains(MachineKeyCapabilities::ENCRYPT));

// Anyone can encapsulate to the public key. Get keys from the secret with
// derive_key, bound to a purpose, the recipient and the bundle.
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
use zid::{
    generate_identity, sign_with_shares, verify_shares, CryptoError, Fingerprint, IdentityId,
    SigningContext,
};

let identity_id = IdentityId::new([1; 16]);
let bundle = generate_identity(3, 5, identity_id)?;

// Keep the DID with the shares: recovery checks that the shares give
// this identity. Any 3 of the 5 shares do; the root secret exists only
// during the call and is zeroized afterwards.
let expected = Fingerprint::from_did(&bundle.did)?;
let info = verify_shares(&bundle.shares[..3], identity_id, &expected)?;
assert_eq!(info.did, bundle.did);

// Too few, mistyped or altered shares give another root secret, and are
// refused instead of acting for another identity.
assert!(matches!(
    verify_shares(&bundle.shares[..2], identity_id, &expected),
    Err(CryptoError::FingerprintMismatch)
));

let ctx = SigningContext::identity("login")?;
let sig = sign_with_shares(&bundle.shares[1..4], identity_id, &expected, &ctx, b"hello")?;
bundle.verifying_key.verify(&ctx, b"hello", &sig)?;
# Ok::<(), zid::CryptoError>(())
```

The Shamir coefficients come from the OS RNG, like the root secret; no
function takes an RNG. Every function that uses a key recovered from
shares (`verify_shares`, `sign_with_shares`,
`derive_machine_keypair_from_shares` and
`issue_machine_certificate_with_shares`) takes the expected identity's
`Fingerprint` and fails with `FingerprintMismatch` before using a key of
another identity. The expected fingerprint is v3, or the v2 DID that zid
0.4.0 stored with its shares, accepted until 0.6.0.
`identity_from_shares` returns the recovered identity without checking it,
for when there is nothing to compare with yet. `ShamirShare` is not
`Clone` (copy one with `from_bytes(&share.to_bytes())`), and `to_hex`
returns a `Zeroizing<String>`.

## Security

zid is post-quantum only. It uses the CNSA 2.0 algorithms for signatures
and key establishment (ML-DSA-87 and ML-KEM-1024), with two caveats: new
(version 3) DIDs use SHA-384, but the version 2 DIDs that zid still reads
for migration are SHA3-256, which CNSA 2.0 does not approve as a
general-purpose hash; and the implementations (the pre-1.0 `ml-dsa` and
`ml-kem` crates) are neither audited nor validated. zid does not claim to
comply with CNSA 2.0.

zid gives you keys, signatures and a KEM. It is not a protocol, and it
leaves the checks below to the caller. Each one comes from a finding of
the security review; zid 0.5.0 fixes what a key library can, and these
are what is left (see
[`docs/upstream-proposals.md`](docs/upstream-proposals.md) for each
fix):

- **Check a machine's certificate before using its key.** Since 0.5.0 a
  machine DID covers both public keys, so a swapped KEM key changes it.
  The DID still does not say which identity the machine belongs to or what
  it may do: verify its `MachineCertificate` with the identity key you
  trust before you encapsulate to the machine or accept its signatures.
- **Pass the identity you expect when recovering from shares.** A wrong,
  altered or missing share interpolates to a different root secret.
  Since 0.5.0 every function that uses the recovered key takes the
  expected `Fingerprint` and refuses another identity; pass one you
  already trust (the DID stored with the shares), never one computed
  from the same shares. `identity_from_shares` does not check: compare
  its `did` yourself.
- **Give every protocol message its own signing purpose.** Since 0.5.0
  each signature is bound to a `SigningContext`, and a key accepts only
  contexts of its own role, but zid cannot tell two of your protocols apart
  if they use the same purpose. Accept `verify_legacy` (empty context) only
  for data stored before 0.5.0.
- **Get keys from a `SharedSecret` with `derive_key`**, never from
  `expose_raw` (`as_bytes` is deprecated and goes in 0.6.0). `decapsulate` returns `Ok` with
  an unrelated secret for a ciphertext made for another key, so only an
  authenticated decryption with the derived key shows it was right; a
  sender who must be known signs the bundle under a signing context.
- **Capabilities guard the holder, not the verifier.** `sign` refuses
  without `SIGN` and `decapsulate` without `ENCRYPT`, which stops mistakes
  by whoever holds the key. Trust a machine's capabilities and epoch only
  from a `MachineCertificate` that verified. `MachinePublicKey` no longer
  carries them, and the ones `MachinePublicKeyV1` reads from 0.4.0 bytes
  are unauthenticated claims.
- **Accept version 2 DIDs only for migration.** `did()` and
  `matches_did()` are v3. A DID stored by 0.4.0 parses with
  `Fingerprint::from_did` (check `version()`) and compares with
  `fingerprint_v2()`; a machine's v2 DID covers only its ML-DSA key. v2
  DIDs, `fingerprint_v2()`, a v2 expected identity for shares and
  `MachinePublicKeyV1` are removed in 0.6.0.
- **There is no forward secrecy, and zid is not a session protocol.** Every
  machine KEM key of every epoch derives from the root secret, so whoever
  gets the root secret or enough shares can decrypt everything recorded.
  Messaging needs ephemeral keys and a ratchet on top of zid.
- **The final binary chooses the randomness source.** `getrandom` picks its
  backend from build flags (`--cfg getrandom_backend`); a custom backend
  replaces the entropy behind every key. zid relies on the operating
  system's generator and makes no claim about it.

The full post-quantum review of zid 0.4.0, dependencies and code, with
what was checked and what was not, and the final status of every finding
in 0.5.0, is in
[`docs/security-review-post-quantum.md`](docs/security-review-post-quantum.md).
The dependency tree contains no classical public-key cryptography, and
`deny.toml` keeps it that way.

## Minimum supported Rust version

Rust 1.87 (`rust-version` in `Cargo.toml`), required by `ml-dsa` 0.1.
zid's own lock file holds `sha2` at 0.11.0, because later 0.11 releases
need Rust 1.88; the requirement allows them, so a build on 1.88 or later
can resolve the newest 0.11. The hold is lifted when the MSRV reaches
1.88.

## Tracking the-grid

the-grid vendored zid as a post-quantum-only fork in `crates/zid`, and
zid 0.4.0 was that fork, with `src/` and `tests/it/` copied unchanged at
grid commit `ce78353` (2026-12-06). From 0.5.0 zid diverges from the-grid
(the user's decision) and is to be integrated back later:

- `src/` and `tests/it/` are zid's own code. The review's proposals are
  implemented here, and remain proposals for the grid's copy, which has
  none of them yet.
- The grid's changes to `crates/zid` are **ported by hand, not copied**:
  each grid commit is read, and either ported onto zid's code or recorded
  as not taken, with the reason. For 0.5.0 the grid was checked up to
  `3bee265`; its one change since `42336fa`, taking `rust-version` from
  the grid workspace, was not taken.
- `Cargo.toml` is this crate's own: version 0.5.0 (this repo released a
  different 0.3.0, so the grid's crate became 0.4.0 here), MSRV 1.87,
  dependency floors, and an empty `[workspace]` table so the crate builds
  inside another workspace.
- This README, `tests/readme.rs` (the README example tests),
  `tests/known_answers.rs` and `tests/vectors/` (known-answer tests that
  pin keys, DIDs and encodings, first recorded from grid `ce78353`),
  `tests/properties/`, `CHANGELOG.md`, `Cargo.lock`, `deny.toml` and
  `docs/` belong to this repo. Every ported change must pass the
  known-answer tests unchanged.

`docs/the-grid-differences.md` records the last grid commit checked, what
differs, what stays in the-grid, how to port the grid's changes (with the
port log), and what the grid's copy still lacks.
`docs/upstream-proposals.md` gives each proposal and its status.

## License

MIT (see the `license` field in `Cargo.toml`).
