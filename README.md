# zid

A post-quantum hybrid identity library for identity and machine key management.
Every signature and key agreement pairs a classical algorithm with a
post-quantum one, and both must hold.

## Core Terminology

### Root & Recovery

- **NeuralKey** — 256-bit root secret drawn from OS randomness (entropy-checked), from which all keys are deterministically derived via HKDF-SHA256. Zeroized on drop.
- **ShamirShare** — Opaque threshold share of the NeuralKey; hex-serializable for transport/storage. Zeroized on drop.

### Identity

- **IdentityId** — 128-bit identifier that scopes an identity's key derivation domain.
- **IdentitySigningKey / IdentityVerifyingKey** — Ed25519 + ML-DSA-65 hybrid keypair for signing and verification.
- **DID** — `did:key` encoding of an Ed25519 public key (multicodec `0xed01` + base58btc).

### Machine

- **MachineId** — 128-bit identifier for a device/machine.
- **MachineKeyPair / MachinePublicKey** — Full hybrid key set per machine: Ed25519 + ML-DSA-65 (signing) and X25519 + ML-KEM-768 (encryption).
- **MachineKeyCapabilities** — Bitflags (`SIGN`, `ENCRYPT`, `STORE`, `FETCH`, ...) controlling what a machine key may do.
- **Epoch** — Rotation counter; changing epoch produces a fresh machine key set from the same NeuralKey.

### Signing & Encryption

- **HybridSignature** — Signature containing both Ed25519 (64 B) and ML-DSA-65 (3 309 B) components; both must verify. The ML-DSA half is hedged (randomized), as FIPS 204 recommends.
- **Hybrid KEM** — Key encapsulation combining X25519 DH + ML-KEM-768, with shared secrets HKDF-combined.

## Key Structure

```text
NeuralKey (256-bit root secret)
│
├── HKDF("cypher:id:identity:v1")        → Ed25519 seed ──┐
├── HKDF("cypher:id:identity:pq-sign:v1")→ ML-DSA-65 seed ┘→ IdentitySigningKey
│
├── HKDF("cypher:shared:machine:v1")     → Machine Seed
│   ├── HKDF(":sign:v1")                 → Ed25519 machine sign key
│   ├── HKDF(":encrypt:v1")              → X25519 machine encrypt key
│   ├── HKDF(":pq-sign:v1")              → ML-DSA-65 machine sign key
│   └── HKDF(":pq-encrypt:v1")           → ML-KEM-768 machine encrypt key
│                                           └→ MachineKeyPair
│
└── Shamir split                          → ShamirShares (t-of-n)
```

## Wire Formats

The `from_bytes` decoders are strict: a wrong length, an unknown version
byte, an invalid ML-DSA/ML-KEM encoding, an invalid, non-canonical or
small-order Ed25519 key, or an unknown capability bit is an error. X25519 keys
accept any 32 bytes; a low-order point is rejected at key agreement
(`X25519ZeroSharedSecret`). The serde form of `HybridSignature` is not
validated until `verify`.

| Type | Layout | Bytes |
|------|--------|-------|
| `HybridSignature` | `ed25519 (64) ‖ ml_dsa_65 (3309)` | 3373 |
| `EncapBundle` | `sender x25519 (32) ‖ ml_kem_768 ciphertext (1088)` | 1120 |
| `IdentityVerifyingKey` | `version (1) ‖ ed25519 (32) ‖ ml_dsa_65 vk (1952)` | 1985 |
| `MachinePublicKey` | `version (1) ‖ ed25519 (32) ‖ x25519 (32) ‖ ml_dsa_65 vk (1952) ‖ ml_kem_768 ek (1184) ‖ caps (u32 LE) ‖ epoch (u64 LE)` | 3213 |

## File Structure

```text
zid/
  Cargo.toml          # Crate manifest, feature flags, dependencies
  CHANGELOG.md
  README.md
  docs/
    the-grid-differences.md  # How this crate relates to the-grid's PQ-only fork
  src/
    lib.rs            # Public API re-exports, testkit module
    types.rs          # IdentityId, MachineId newtypes
    error.rs          # CryptoError enum (thiserror)
    keys/
      neural.rs       # NeuralKey (root secret, entropy checks, commitment)
      identity.rs     # IdentitySigningKey, IdentityVerifyingKey (+ encoding)
      machine.rs      # MachineKeyPair, MachinePublicKey (+ encoding)
      capabilities.rs # MachineKeyCapabilities
    ops/
      derivation.rs   # HKDF-SHA256 key derivation with domain separation
      signing.rs      # HybridSignature, hybrid sign/verify, key decoders
      encapsulation.rs# Hybrid KEM: X25519 + ML-KEM-768 encap/decap
    sharing/          # (feature = "shamir")
      shamir.rs       # ShamirShare, split, combine
      shares_api.rs   # generate_identity, sign_with_shares, derive_machine_keypair_from_shares
    did.rs            # (feature = "did") did:key encode/decode/verify
  tests/it/           # Integration tests; compat.rs pins known-answer vectors
```

## Usage

### Cargo Features

| Feature      | Default | Description |
|--------------|---------|-------------|
| `serde`      | yes     | Serde `Serialize`/`Deserialize` on signatures, IDs and capabilities |
| `did`        | yes     | DID key encoding/decoding (`bs58` dep) |
| `shamir`     | yes     | Shamir secret sharing (`shamir-vault` + `hex` deps) |
| `commitment` | no      | BLAKE3 commitment of the NeuralKey, constant-time check |
| `uuid`       | no      | `From<Uuid>` conversions for `IdentityId` / `MachineId` |
| `server`     | no      | No-op, kept for compatibility |
| `testkit`    | no      | Deterministic key derivation from raw seeds. Tests only; never ship it |

Disable defaults for a minimal build:

```toml
zid = { version = "0.3", default-features = false }
```

### Identity Generation and Signing

```rust
use zid::*;

let identity_id = IdentityId::new([0x01u8; 16]);
let mut rng = rand::thread_rng();

// Generate an identity split into 5 shares (3 needed to recover)
let bundle = generate_identity(3, 5, identity_id, &mut rng)?;

// Sign with threshold shares
let sig = sign_with_shares(&bundle.shares[..3], identity_id, b"hello")?;

// Verify
bundle.verifying_key.verify(b"hello", &sig)?;
# Ok::<(), zid::CryptoError>(())
```

### Deriving Keys from a NeuralKey

```rust
use zid::*;

let nk = NeuralKey::generate()?;
let isk = derive_identity_signing_key(&nk, IdentityId::new([0x01; 16]))?;
let sig = isk.sign(b"hello")?;
isk.verifying_key().verify(b"hello", &sig)?;
# Ok::<(), zid::CryptoError>(())
```

### Machine Key Derivation

```rust
use zid::*;

let identity_id = IdentityId::new([0x01u8; 16]);
let machine_id = MachineId::new([0x02u8; 16]);
let mut rng = rand::thread_rng();

let bundle = generate_identity(3, 5, identity_id, &mut rng)?;

let caps = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT;
let mkp = derive_machine_keypair_from_shares(
    &bundle.shares[..3],
    identity_id,
    machine_id,
    1, // epoch
    caps,
)?;

let sig = mkp.sign(b"machine msg")?;
mkp.public_key().verify(b"machine msg", &sig)?;
# Ok::<(), zid::CryptoError>(())
```

### Hybrid KEM

```rust
use zid::*;

let id = IdentityId::new([0x01u8; 16]);
let nk = NeuralKey::generate()?;
let caps = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT;
let sender = derive_machine_keypair(&nk, id, MachineId::new([0xAA; 16]), 1, caps)?;
let receiver = derive_machine_keypair(&nk, id, MachineId::new([0xBB; 16]), 1, caps)?;

// Public keys travel as bytes
let receiver_pk = MachinePublicKey::from_bytes(&receiver.public_key().to_bytes())?;
let sender_pk = MachinePublicKey::from_bytes(&sender.public_key().to_bytes())?;

// Encapsulate to receiver, then decapsulate on the receiver side
let (ss_send, encap_bundle) = receiver_pk.encapsulate(&sender)?;
let ss_recv = receiver.decapsulate(&EncapBundle::from_bytes(&encap_bundle.to_bytes())?, &sender_pk)?;

assert_eq!(ss_send.as_bytes(), ss_recv.as_bytes());
# Ok::<(), zid::CryptoError>(())
```

### Shamir Shares

```rust
use zid::*;

let identity_id = IdentityId::new([0x01u8; 16]);
let mut rng = rand::thread_rng();
let bundle = generate_identity(3, 5, identity_id, &mut rng)?;

// Serialize shares to hex for transport/storage (plain Strings: the caller
// is responsible for wiping them)
let hex_strings: Vec<String> = bundle.shares.iter().map(|s| s.to_hex()).collect();

// Reconstruct from hex
let recovered = hex_strings
    .iter()
    .map(|h| ShamirShare::from_hex(h))
    .collect::<Result<Vec<_>, _>>()?;
let info = verify_shares(&recovered[..3], identity_id)?;
assert_eq!(info.verifying_key, bundle.verifying_key);
# Ok::<(), zid::CryptoError>(())
```

### DID Encoding

```rust
use zid::*;

let identity_id = IdentityId::new([0x01u8; 16]);
let mut rng = rand::thread_rng();
let bundle = generate_identity(3, 5, identity_id, &mut rng)?;

// The bundle includes the did:key string
assert!(bundle.did.starts_with("did:key:z"));

// Round-trip
let pk = bundle.verifying_key.ed25519_bytes();
let did = ed25519_to_did_key(&pk);
assert_eq!(did_key_to_ed25519(&did)?, pk);
# Ok::<(), zid::CryptoError>(())
```

## Compatibility and the-grid

zid was split out of [the-grid](https://github.com/cypher-asi/the-grid). In
December 2026 the-grid vendored a **post-quantum-only fork** back into its
workspace as `crates/zid` (ML-DSA-87 + ML-KEM-1024, HKDF-SHA-512 with
`zid:v2:*` labels, tagged wire formats, `did:zid` fingerprints). That fork
also calls itself version 0.3.0, but it is a different crate with different
keys; the two are not interchangeable.

This crate stays **hybrid and zero-id compatible**:

- Derivation labels, algorithms and wire formats are unchanged from 0.2. The
  same NeuralKey derives the same keys, and 0.2 signatures and encapsulation
  bundles still verify and decapsulate (`tests/it/compat.rs` pins this with
  vectors generated by 0.2.0).
- 0.3.0 ports the-grid's algorithm-independent hardening: the ml-dsa
  RUSTSEC-2025-0144 fix, hedged signing, OS-RNG NeuralKey generation with
  entropy checks, zeroization of the intermediate secrets zid holds, strict
  decoders and versioned public key encodings. Where that broke the API, this crate
  took the-grid's option; see `CHANGELOG.md`.

`docs/the-grid-differences.md` lists every difference and what was left out.

## License

Licensed under the [MIT License](LICENSE-MIT).
