# zid

Post-quantum-only identity keys: one 256-bit root secret derives ML-DSA-87
signing keys and ML-KEM-1024 encapsulation keys with HKDF-SHA-512.

zid 0.4.0 was the ZID of [the-grid](https://github.com/cypher-asi/the-grid)
(`crates/zid`, grid commit `ce78353`). 0.5.0 diverges from it: it
releases the fixes of a post-quantum security review as zid's own code:
signing contexts, a bound KDF for shared secrets, enforced capabilities,
zid's own Shamir engine with OS-random coefficients and identity-checked
recovery, and version 3 fingerprints with identity-signed machine certificates.
Keys did not change. 0.6.0 removes the `did:zid:` strings: use `Fingerprint`. 0.7.0 adds HPKE
(RFC 9180) with ML-KEM-1024 for encrypting to a machine key, and
`Transcript` for unambiguous signed messages. 0.7.1 changes no API and no
encoding: it hardens how secrets are handled in memory, checks the
primitives against the NIST and Wycheproof test vectors, and puts the
dependency policy under CI.

0.8.0 is a breaking security release. Machine certificates carry a serial
number and a validity and are checked against what the verifier expects;
HPKE envelopes are bound to the recipient and to a context the caller
names; a signed envelope tells the recipient which machine sent it; and
everything that was kept only to read zid 0.4.0 data is gone, so there is
one version of each format. Keys did not change. Certificates must be
reissued: see [Upgrading to 0.8.0](#upgrading-to-080), `CHANGELOG.md` and
[Tracking the-grid](#tracking-the-grid).

0.9.0 brings 0.7.1 and 0.8.0 onto the main line together with their
tests, fuzzing and CI, and removes the last two things kept for old
callers: the shares of zid 0.4.0 no longer decode, and the
`SERVICE_ACCESS` alias is gone. Keys did not change. See
[Upgrading to 0.9.0](#upgrading-to-090).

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
  given identity id, machine id, epoch and capabilities, under a serial
  number and for a stated time (`CertificateClaims`). Issued by
  `MachineCertificate::issue`. `verify` takes what the verifier expects
  (`CertificateExpectations`: the identity key, the machine key, both ids,
  the lowest epoch and serial still accepted, the time, and the
  capabilities needed) and returns a `VerifiedCertificate`. Others learn a
  machine's capabilities and epoch only from that.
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
  `machine`). There is no empty context: the signatures zid 0.4.0 made
  without one no longer verify.
- **EncapBundle / SharedSecret**: ML-KEM-1024 encapsulation to a machine
  public key. It is anonymous: the bundle does not identify or authenticate
  the sender. `SharedSecret::derive_key` turns the secret into a key bound
  to a purpose, the recipient's public keys and the bundle.
- **SealedEnvelope (HPKE)**: `MachinePublicKey::seal` encrypts to a
  machine key with HPKE (RFC 9180), base mode, single shot, in one suite:
  ML-KEM-1024 (KEM `0x0042`, draft-ietf-hpke-pq), HKDF-SHA384 (`0x0002`)
  and AES-256-GCM (`0x0002`). `MachineKeyPair::open` decrypts (it needs
  `ENCRYPT`). `send_export` / `receive_export` establish a shared secret
  without a payload. Every call takes a non-empty application context;
  zid binds the envelope to it and to the recipient's v3 fingerprint, so
  it opens only for that machine key (both of its public keys) and that
  context. HPKE's `enc` is the raw ML-KEM ciphertext and the recipient key
  the raw ML-KEM key, so other HPKE implementations of the suite
  interoperate when they build the same `info`. Prefer it to building your
  own envelope from `encapsulate` and `derive_key`.
- **SignedEnvelope**: `MachineKeyPair::seal_signed` encrypts to a machine
  key like `seal` and signs the envelope with the sender's ML-DSA-87 key
  (it needs `SIGN`); `open_signed` checks the signature of the sender the
  caller names, then decrypts (it needs `ENCRYPT`). Both machines'
  fingerprints and a random 16-byte message id go into the key schedule and
  under the signature, so replacing the signature does not make the
  envelope someone else's. `open_signed` returns the message id with the
  plaintext for the caller to refuse replays with.
- **Transcript**: a list of fields, each behind its length as u32
  big-endian, to build the messages you sign (or pass as HPKE `info` or
  `aad`) without ambiguity.
- **Fingerprint**: `fingerprint()` returns a 49-byte fingerprint: `0x03`
  followed by SHA-384 over the key's role and its public keys with their
  algorithm ids. A machine fingerprint binds both public keys and is
  distinct from an identity fingerprint even for the same signing key.
  Fingerprints compare in constant time. This is version 3, the only one:
  the 32-byte version 2 fingerprints of zid 0.4.0 no longer decode.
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
non-canonical key, or an unknown capability bit is an error.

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
| `MachinePublicKey` | `version (1) = 2 ‖ sig_alg (1) ‖ lp(ML-DSA-87 vk (2592)) ‖ kem_alg (1) ‖ lp(ML-KEM-1024 ek (1568))` | 4171 |
| `MachineCertificate` | `version (1) = 2 ‖ lp(identity fingerprint (49)) ‖ identity_id (16) ‖ machine_id (16) ‖ epoch (u64 BE) ‖ caps (u32 BE) ‖ serial (u64 BE) ‖ not_before (u64 BE) ‖ not_after (u64 BE) ‖ lp(machine fingerprint (49)) ‖ lp(signature (4628))` | 4807 |
| `SealedEnvelope` | `version (1) = 2 ‖ enc: ML-KEM-1024 ciphertext (1568) ‖ AES-256-GCM ciphertext and tag (plaintext + 16)` | 1585 + plaintext |
| `SignedEnvelope` | `version (1) = 1 ‖ message id (16) ‖ enc: ML-KEM-1024 ciphertext (1568) ‖ signature (4628) ‖ AES-256-GCM ciphertext and tag (plaintext + 16)` | 6229 + plaintext |
| `Transcript` | `lp(field_1) ‖ lp(field_2) ‖ …` | 4 per field + fields |
| `ShamirShare` | `0x01 ‖ x (1, non-zero) ‖ y (32) ‖ checksum (4)` (or hex), written by `shamir_split` | 38 |

`alg_id` is 1 for ML-DSA-87 (`SignatureAlgorithm`) and 1 for ML-KEM-1024
(`KemAlgorithm`); both enums are `#[non_exhaustive]`. A share's checksum
is the first 4 bytes of
SHA-512(`"zid:shamir-share:v1" ‖ 0x01 ‖ x ‖ y`); it catches typing and
storage errors, not tampering. Shares of any other length (the 34-byte
shares of zid 0.4.0 included), or with x = 0, are refused. A share's index
is its x-coordinate. With the `serde` feature a
`Signature` serializes as its tagged bytes and is decoded strictly.

The input of a fingerprint is a list of `lp` fields, with role 1 for an
identity and 2 for a machine:

```text
identity: lp("zid:fingerprint:v3") ‖ lp([1]) ‖ lp([sig_alg]) ‖ lp(vk)
machine:  lp("zid:fingerprint:v3") ‖ lp([2]) ‖ lp([sig_alg]) ‖ lp(vk) ‖ lp([kem_alg]) ‖ lp(ek)
```

Persist `Fingerprint::as_bytes()` and load with `Fingerprint::from_bytes`,
which takes exactly 49 bytes starting with `0x03`. Decoding shows only
that: any 48 bytes may follow, so a fingerprint is worth what its source
is. `Display` prints the bytes as lowercase hex and `Debug` as
`Fingerprint(<hex>)`. Neither is a storage format.

`MACHINE_PUBLIC_KEY_VERSION` is 2, and `MachinePublicKey::from_bytes`
reads only version 2. The version 1 encoding of zid 0.4.0 (4173 bytes),
whose capabilities and epoch were unauthenticated claims, is refused. A
`MachineCertificate` is signed by the identity key under the signing
context `zid:v3:identity:machine-cert`, over every byte before
`lp(signature)`, and holds only v3 fingerprints. `not_before` and
`not_after` are seconds since the Unix epoch, both inside the validity.
`MACHINE_CERTIFICATE_VERSION` is 2 since 0.8.0; version 1 certificates
(0.5.0 to 0.7.1, 4783 bytes, no serial or validity) are refused and must be
reissued.

A `Signature` does not record its signing context: the verifier names the
context it expects. A signing context is at most 255 bytes; its purpose is
non-empty and uses only `a-z`, `0-9`, `-`, `.`, `_` and `:`.

`SharedSecret::derive_key::<N>` (N from 32 to 64) is HKDF-SHA-512 with no
salt, the shared secret as input key material, and this info:

```text
lp("zid:v3:kem-derive-key") ‖ lp(purpose)
  ‖ lp(sig_alg ‖ ML-DSA-87 vk ‖ kem_alg ‖ ML-KEM-1024 ek)   (the recipient)
  ‖ lp(kem_alg ‖ ciphertext)                               (the bundle)
  ‖ N as u32 big-endian
```

`SealedEnvelope` version 2 is HPKE base mode with suite id
`"HPKE" ‖ 0x0042 ‖ 0x0002 ‖ 0x0002`, sequence number 0 (one message per
encapsulation), `aad` passed through unchanged, and

```text
info = lp(label) ‖ lp(recipient fingerprint, v3 (49)) ‖ lp(context)
```

with the label `zid:v3:hpke-seal` for `seal` and `open`, and
`zid:v3:hpke-export` for `send_export` and `receive_export`. The context is
the caller's and must not be empty. The construction under `info` is
checked against the test vectors of draft-ietf-hpke-pq (appendix A.3) and
Wycheproof, the key schedule against RFC 9180, and the `info` layout by a
known answer recomputed outside zid. Exported secrets are 32 to 64 bytes.
Version 1 envelopes (zid 0.7, `info` passed through unchanged) are refused.

`SignedEnvelope` version 1 is the same HPKE with

```text
info = lp("zid:v3:hpke-signed") ‖ lp(sender fingerprint, v3 (49))
     ‖ lp(recipient fingerprint, v3 (49)) ‖ lp(message id (16)) ‖ lp(context)
```

and the sender's signature, under the signing context
`zid:v3:machine:hpke-envelope`, over

```text
lp(version) ‖ lp(message id) ‖ lp(sender fingerprint) ‖ lp(recipient fingerprint)
  ‖ lp(context) ‖ lp(aad) ‖ lp(enc) ‖ lp(ciphertext)
```

The message id is 16 bytes from the operating system's generator.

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

### Identity keys and fingerprints

```rust
use zid::{
    derive_identity_signing_key, Fingerprint, IdentityId, NeuralKey, SigningContext,
    FINGERPRINT_VERSION,
};

let nk = NeuralKey::generate()?;
let sk = derive_identity_signing_key(&nk, IdentityId::new([1; 16]))?;
let vk = sk.verifying_key();

// Every signature names its role and purpose: `zid:v3:identity:login`.
let ctx = SigningContext::identity("login")?;
let sig = sk.sign(&ctx, b"hello")?;
vk.verify(&ctx, b"hello", &sig)?;

// Store the fingerprint's 49 bytes; compare a loaded one with the key's.
let fingerprint = vk.fingerprint();
assert_eq!(fingerprint.as_bytes().len(), Fingerprint::LEN);
assert_eq!(fingerprint.as_bytes()[0], FINGERPRINT_VERSION);
let stored = Fingerprint::from_bytes(fingerprint.as_bytes())?;
assert!(stored == sk.fingerprint());
# Ok::<(), zid::CryptoError>(())
```

### Machine keys, certificates and encapsulation

```rust
use zid::{
    derive_identity_signing_key, derive_machine_keypair, CertificateClaims,
    CertificateExpectations, EncapBundle, IdentityId, MachineCertificate, MachineId,
    MachineKeyCapabilities, MachinePublicKey, NeuralKey, SigningContext,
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

// The identity certifies the machine key: which machine it is, its epoch
// and capabilities, a serial number and the time it is valid for (seconds
// since the Unix epoch; here from a fixed clock).
let now = 1_800_000_000;
let cert = MachineCertificate::issue(
    &identity,
    &machine.public_key(),
    &CertificateClaims {
        identity_id,
        machine_id,
        epoch: machine.epoch(),
        capabilities: machine.capabilities(),
        serial: 1,
        not_before: now,
        not_after: now + 90 * 86_400,
    },
)?;

// Publish the public key and the certificate. Before using the machine
// key, check the certificate against what you expect of it: the identity
// key you trust, the machine you mean, the lowest epoch and serial you
// still accept, the time, and the capabilities you are about to rely on.
let public = MachinePublicKey::from_bytes(&machine.public_key().to_bytes())?;
let cert = MachineCertificate::from_bytes(&cert.to_bytes())?;
let verified = cert.verify(&CertificateExpectations {
    identity_key: &identity.verifying_key(),
    machine_key: &public,
    identity_id,
    machine_id,
    min_epoch: 0,
    min_serial: 1,
    now: now + 3_600,
    required_capabilities: MachineKeyCapabilities::ENCRYPT,
})?;
assert_eq!(verified.serial(), 1);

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

### Encrypting to a machine key (HPKE)

```rust
use zid::{
    derive_machine_keypair, IdentityId, MachineId, MachineKeyCapabilities, NeuralKey,
    SealedEnvelope, Transcript,
};

let nk = NeuralKey::generate()?;
let machine = derive_machine_keypair(
    &nk,
    IdentityId::new([1; 16]),
    MachineId::new([2; 16]),
    0,
    MachineKeyCapabilities::FULL_DEVICE,
)?;
// Check the machine's certificate before sealing to its public key.
let public = machine.public_key();

// Name the protocol and the purpose in the context (it must not be empty).
// zid binds the envelope to it and to the recipient's fingerprint.
let context = Transcript::from_fields(&[b"example-protocol/v1", b"backup-delivery"])?;
let envelope = public.seal(context.as_bytes(), b"request-42", b"secret payload")?;

let received = SealedEnvelope::from_bytes(&envelope.to_bytes())?;
let plaintext = machine.open(context.as_bytes(), b"request-42", &received)?;
assert_eq!(plaintext.as_slice(), b"secret payload");

// A shared secret without a payload: send the bundle, keep the key.
let (bundle, sender_key) = public.send_export::<32>(context.as_bytes(), b"session")?;
let receiver_key = machine.receive_export::<32>(&bundle, context.as_bytes(), b"session")?;
assert_eq!(*sender_key, *receiver_key);
# Ok::<(), zid::CryptoError>(())
```

### Encrypting to a machine key and signing as another

```rust
use zid::{
    derive_machine_keypair, IdentityId, MachineId, MachineKeyCapabilities, NeuralKey,
    SignedEnvelope,
};

let nk = NeuralKey::generate()?;
let identity_id = IdentityId::new([1; 16]);
let caps = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT;
let laptop = derive_machine_keypair(&nk, identity_id, MachineId::new([2; 16]), 0, caps)?;
let phone = derive_machine_keypair(&nk, identity_id, MachineId::new([3; 16]), 0, caps)?;

// The laptop encrypts to the phone and signs the envelope (it needs SIGN).
// Check the phone's certificate first.
let context = b"example-protocol/v1:sync";
let sealed = laptop.seal_signed(&phone.public_key(), context, b"header", b"secret payload")?;

// The phone names the sender it expects (after checking the laptop's
// certificate, which must grant SIGN). The signature is checked first.
let received = SignedEnvelope::from_bytes(&sealed.to_bytes())?;
let opened = phone.open_signed(&laptop.public_key(), context, b"header", &received)?;
assert_eq!(opened.plaintext.as_slice(), b"secret payload");

// zid does not refuse replays. Remember the sender's fingerprint with the
// message id, and refuse a pair you have already accepted.
let seen = (laptop.public_key().fingerprint(), opened.message_id);
let again = phone.open_signed(&laptop.public_key(), context, b"header", &received)?;
assert_eq!((laptop.public_key().fingerprint(), again.message_id), seen);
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

// Keep the fingerprint with the shares: recovery checks that the shares give
// this identity. Any 3 of the 5 shares do; the root secret exists only
// during the call and is zeroized afterwards.
let expected = Fingerprint::from_bytes(bundle.fingerprint.as_bytes())?;
let info = verify_shares(&bundle.shares[..3], identity_id, &expected)?;
assert_eq!(info.fingerprint, bundle.fingerprint);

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
another identity. Pass a fingerprint you already trust.
`identity_from_shares` returns the recovered identity without checking it,
for when there is nothing to compare with yet. `ShamirShare` is not
`Clone` (copy one with `from_bytes(&share.to_bytes())`), and `to_hex`
returns a `Zeroizing<String>`. `from_hex` takes exactly 76 hex characters,
upper or lower case, with no whitespace; it decodes
without tables or branches on the digits, into a fixed buffer that is
wiped, and its errors never quote the input. The string you pass in is
yours to wipe.

## Upgrading to 0.9.0

Keys, fingerprints, signatures, certificates and envelopes are as in
0.8.0. Two things that 0.8.0 still accepted are gone:

| Stored by | What | In 0.9.0 | Before upgrading |
|-----------|------|----------|------------------|
| 0.4.0 | Shamir shares (34 bytes, 68 hex characters, no checksum) | `ShamirShare::from_bytes` and `from_hex` refuse them | With zid 0.5.0 to 0.8.0, recombine them under the expected identity (`verify_shares`), split the root secret again with `shamir_split` and hand out the new shares. The root secret, and so every key, stays the same. |
| any | Code naming `MachineKeyCapabilities::SERVICE_ACCESS` | Does not compile | Use `SERVICE_MACHINE`: it has the same bits (`0x23`). |

Coming from 0.7 or earlier, convert with zid 0.7 first, as the next
section says; 0.8.0 was never published, so there is no 0.8 release to
stop at.

`ShamirShare::index` is now always the share's x-coordinate, and its
`Debug` output no longer names an encoding.

## Upgrading to 0.8.0

0.8.0 reads and writes one version of each format. Identity and machine
keys do not change: the same NeuralKey, ids and epoch derive the same
keys, and version 3 fingerprints, context signatures, machine public keys
(version 2), shares and `derive_key` outputs of 32 bytes or more are what
they were. What 0.8.0 no longer accepts has to be converted **before**
upgrading, with zid 0.7 (0.7.0 or 0.7.1), which still reads it:

| Stored by | What | In 0.8.0 | Before upgrading |
|-----------|------|----------|------------------|
| 0.5.0 to 0.7.1 | Machine certificates (version 1, 4783 bytes) | `MachineCertificate::from_bytes` refuses them | Reissue every certificate with `CertificateClaims`. This needs the identity key: the root secret, or enough shares for `issue_machine_certificate_with_shares`. |
| 0.7 | HPKE envelopes (version 1) | `SealedEnvelope::from_bytes` refuses them | Open with 0.7 and seal again with a context, or let them expire. |
| 0.4.0 | Signatures with an empty context | No `verify_legacy`; they verify under no context | Verify with 0.7, then have the key sign the data again under a `SigningContext`, or keep a record that it verified. |
| 0.4.0 | Version 2 fingerprints (32 bytes) | `Fingerprint::from_bytes` refuses them; no `fingerprint_v2()` | With 0.7, compare the stored bytes with the key's `fingerprint_v2()`; on a match store `fingerprint().as_bytes()`. For a machine, authenticate the KEM key first (a version 2 fingerprint covers only the signing key). |
| 0.4.0 | Machine public keys (version 1, 4173 bytes) | No `MachinePublicKeyV1` | With 0.7, read the key, store `to_bytes()` (version 2), and have the identity issue a certificate for its capabilities and epoch. |

Changes in calls:

- `MachineCertificate::issue` takes `&CertificateClaims`; `verify` takes
  `&CertificateExpectations` and returns a `VerifiedCertificate`.
  `issue_machine_certificate_with_shares` takes the claims too.
- `seal`, `open`, `send_export` and `receive_export` take a `context`
  where they took `info`. It must not be empty, and it no longer reaches
  HPKE unchanged: see [Wire formats](#wire-formats) for the `info` zid
  builds. An envelope sealed by 0.7 under the same bytes does not open.
- `derive_key::<N>` and the HPKE exports need N of at least 32. A key that
  0.7 derived with a smaller N cannot be derived again: N is part of the
  derivation, so a longer key is a different key.
- `SharedSecret::as_bytes` is gone: use `derive_key`, or `expose_raw` as
  the input of a derivation of your own.
- `FingerprintVersion`, `Fingerprint::version` and `Fingerprint::V2_LEN`
  are gone. Every `Fingerprint` is version 3.
- Shares written by zid 0.4.0 (34 bytes) were still read by 0.8.0. 0.9.0
  refuses them: see above.
- Rust 1.88 or later.

The `did:zid:` strings went in 0.6.0. To convert those, parse each one
with zid 0.5.0 (`Fingerprint::from_did`), which yields the bytes above.

For share recovery, never create the expected identity from
`identity_from_shares`: altered shares yield a key too. A successful
decode alone does not establish trust.

## Security

zid is post-quantum only. It uses the CNSA 2.0 algorithms for signatures
and key establishment (ML-DSA-87 and ML-KEM-1024; HPKE with HKDF-SHA384
and AES-256-GCM), SHA-384 for fingerprints and SHA-512 for key derivation,
and no symmetric key shorter than 256 bits. One caveat: the
implementations (the pre-1.0 `ml-dsa` and `ml-kem` crates) are neither
audited nor validated. zid does not claim to comply with CNSA 2.0.

zid gives you keys, signatures and a KEM. It is not a protocol, and it
leaves the checks below to the caller. Each one comes from a finding of
the security review; zid 0.5.0 fixes what a key library can, and these
are what is left (see
[`docs/upstream-proposals.md`](docs/upstream-proposals.md) for each
fix):

- **Check a machine's certificate before using its key.** A machine
  fingerprint covers both public keys, so a swapped KEM key changes it.
  The fingerprint does not say which identity the machine belongs to or what
  it may do: verify its `MachineCertificate` with the identity key you
  trust before you encapsulate to the machine or accept its signatures.
- **Say what you expect of a certificate.** A signature shows only that the
  identity made the statement once. An old certificate of the same machine
  key, with wider capabilities or from before a rotation, is just as
  authentic, and until 0.7.1 it verified. Since 0.8.0 `verify` takes
  `CertificateExpectations` and refuses a certificate that falls short,
  with `CertificateRejected` and the reason. What you pass decides what you
  get:
  - `required_capabilities`: what you are about to let the machine do
    (`SIGN` before accepting its signature, `ENCRYPT` before sealing to it).
  - `min_epoch` and `min_serial`: how you retire certificates. Raise
    `min_epoch` when a machine key is rotated, and `min_serial` to retire
    everything issued before a given certificate. Passing 0 for both
    accepts every certificate the identity ever issued for that key, until
    it expires. Store the highest values you have accepted.
  - `now`: your clock, in seconds since the Unix epoch. Issue certificates
    with short validity; expiry is the only limit that needs no state at
    the verifier.
  - **zid has no revocation list** and keeps no state. Revoking one
    certificate before it expires, without raising a minimum, means keeping
    your own list of refused serials or machine fingerprints.
  - Serial numbers are the issuer's: use a counter per identity that only
    grows. zid does not check that two certificates have different serials.
- **Pass the identity you expect when recovering from shares.** A wrong,
  altered or missing share interpolates to a different root secret.
  Since 0.5.0 every function that uses the recovered key takes the
  expected `Fingerprint` and refuses another identity; pass one you
  already trust, never one computed from the same shares. `identity_from_shares`
  does not check: compare the returned `fingerprint` with a trusted value.
- **Give every protocol message its own signing purpose.** Since 0.5.0
  each signature is bound to a `SigningContext`, and a key accepts only
  contexts of its own role, but zid cannot tell two of your protocols apart
  if they use the same purpose.
- **Get keys from a `SharedSecret` with `derive_key`**, never from
  `expose_raw`. `decapsulate` returns `Ok` with
  an unrelated secret for a ciphertext made for another key, so only an
  authenticated decryption with the derived key shows it was right; a
  sender who must be known signs the bundle under a signing context.
- **HPKE envelopes are anonymous.** `seal` proves nothing about the
  sender, and `open` fails with `DecryptionFailed` for any wrong machine
  key, context, `aad` or byte. Sign the envelope (or a transcript naming
  it) when the sender must be known. There is no forward secrecy: whoever
  later gets the recipient's key opens every envelope sealed to it. `receive_export` cannot detect a wrong
  bundle (ML-KEM implicit rejection): confirm the exported key before
  relying on it.
- **Capabilities guard the holder, not the verifier.** `sign` refuses
  without `SIGN` and `decapsulate` without `ENCRYPT`, which stops mistakes
  by whoever holds the key. Trust a machine's capabilities and epoch only
  from a `MachineCertificate` that verified. `MachinePublicKey` does not
  carry them.
- **A key from `IdentitySigningKey::from_seed` is as good as its seed.**
  zid does not check the 32 bytes, mix anything into them or wipe your
  copy. Take them from a cryptographic RNG or from a key derivation with a
  256-bit secret behind it, and use them for nothing else.
- **A signed envelope names its sender, and that is all it adds.**
  `open_signed` shows that the machine key you named made this envelope
  for this recipient, context and `aad`. What it does not give:
  - **Replay protection.** zid keeps no state and opens the same envelope
    every time. Record the sender's fingerprint together with the message
    id that `open_signed` returns, for as long as you would accept the
    envelope again, and refuse a pair you have seen. Key the record on
    both: another sender can reuse an id it has observed, and a record
    keyed on the id alone would then refuse the first sender's message.
    The id carries no order; put a counter in `aad` if order matters.
  - **Forward secrecy.** As for every envelope: whoever later gets the
    recipient's key opens it. That needs a session protocol with ephemeral
    keys.
  - **Deniability.** The signature proves to anyone, not only the
    recipient, that the sender made the envelope. Where that matters, send
    a plain `seal` envelope inside a session that is authenticated some
    other way.
  - **Trust in the sender's key.** Check the sender's certificate (with
    `SIGN` required) before you name it to `open_signed`.
- **There is no forward secrecy, and zid is not a session protocol.** Every
  machine KEM key of every epoch derives from the root secret, so whoever
  gets the root secret or enough shares can decrypt everything recorded.
  Messaging needs ephemeral keys and a ratchet on top of zid.
- **The final binary chooses the randomness source.** `getrandom` picks its
  backend from build flags (`--cfg getrandom_backend`); a custom backend
  replaces the entropy behind every key. zid relies on the operating
  system's generator and makes no claim about it. When it fails, every
  operation that needs it (key generation, signing, encapsulation,
  splitting) stops with `RandomnessUnavailable`.
- **Zeroization is best effort, and stops at zid's own buffers.** Wiped
  on drop: the root secret, seeds, signing and decapsulation keys, shares,
  shared secrets, derived keys, HPKE key-schedule secrets, decrypted
  plaintext, and the hash states inside HKDF and HMAC. Not wiped, because
  safe Rust cannot reach them: values a dependency keeps on the stack
  while it runs (HMAC's padded key block, HKDF's previous output block,
  the 32 random bytes of a hedged signature), anything the compiler
  copied when it moved a value, and whatever you copy out of a
  `Zeroizing` buffer. Nothing is locked against swap or excluded from
  core dumps; do that in the process that holds the keys.
- **Constant time is checked in the source, and for some builds in the
  compiled code.** zid's own arithmetic on secrets (Shamir, the share hex
  codec, the entropy check) uses no secret-dependent branch or table.
  The x86_64 release build was disassembled to confirm it for Shamir and
  the hex codec; other targets and compilers were not. A test
  (`tests/timing.rs`, run daily) measures whether the time of that code
  depends on the secret bytes, and found no difference on x86_64; that
  is a measurement on one machine, not a proof. ML-DSA and ML-KEM are as
  constant-time as the `ml-dsa` and `ml-kem` crates make them.

The full post-quantum review of zid 0.4.0, dependencies and code, with
what was checked and what was not, and the final status of every finding
in 0.5.0, is in
[`docs/security-review-post-quantum.md`](docs/security-review-post-quantum.md).
The same record has the review of 0.7.0 that led to 0.7.1 and 0.8.0, and
the checks added since, which 0.9.0 releases. zid has had no outside audit;
[`docs/audit-scope.md`](docs/audit-scope.md) says what one should cover.
The dependency tree contains no classical public-key cryptography, and
`deny.toml` keeps it that way: it bans the known classical crates by
name and allows only the crates listed in
[`docs/dependency-ledger.md`](docs/dependency-ledger.md), which records
for every package in `Cargo.lock` why it is there, its advisory history
and the security fixes that never got an advisory. A test fails when the
ledger and `Cargo.lock` differ. CI (`.github/workflows/`) runs the tests
on stable and on the MSRV, the NIST ACVP and Wycheproof vectors for
ML-KEM-1024, ML-DSA-87 and the HPKE suite, `cargo audit`, `cargo deny`,
both minimal-versions resolutions, the fuzz targets of `fuzz/` for 30
seconds each and part of the unit tests under Miri on every change. Daily
it runs the advisory checks, and the long forms: the property tests from
a new seed, the fuzz targets for 15 minutes each, the timing test and
the slow unit tests under Miri. Their commands were run by hand for each
release; no run of the workflows on a hosted runner is recorded yet.

## Minimum supported Rust version

Rust 1.88 (`rust-version` in `Cargo.toml`), since zid 0.8.0. `ml-dsa`
0.1 needs 1.87; the step to 1.88 is for `sha2` 0.11.1 and later, which
fix the AArch64 backends. CI builds and tests on 1.88 and on the current
stable release.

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
- `Cargo.toml` is this crate's own: version 0.9.0 (this repo released a
  different 0.3.0, so the grid's crate became 0.4.0 here), MSRV 1.88,
  dependency floors, and an empty `[workspace]` table so the crate builds
  inside another workspace.
- This README, `tests/readme.rs` (the README example tests),
  `tests/known_answers.rs` and `tests/vectors/` (known-answer tests that
  pin keys, fingerprint bytes and encodings, first recorded from grid `ce78353`),
  `tests/properties/`, `CHANGELOG.md`, `Cargo.lock`, `deny.toml` and
  `docs/` belong to this repo. Every ported change must pass the
  known-answer tests unchanged.

`docs/the-grid-differences.md` records the last grid commit checked, what
differs, what stays in the-grid, how to port the grid's changes (with the
port log), and what the grid's copy still lacks.
`docs/upstream-proposals.md` gives each proposal and its status.

## License

MIT (see the `license` field in `Cargo.toml`).
