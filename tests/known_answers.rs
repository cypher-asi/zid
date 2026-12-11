//! Known-answer tests: pin ZID's deterministic outputs to fixed bytes.
//!
//! Every other test compares the code with itself, so a changed HKDF label,
//! hash, seed length, byte order, fingerprint label or fingerprint encoding would
//! still pass while silently changing every user's keys. These tests compare
//! with bytes recorded once instead.
//!
//! How the expected values were produced: a one-off generator (not kept) ran
//! ZID 0.4.0, whose `src/` is identical to the-grid's `crates/zid` at commit
//! `ce78353`, with ml-dsa 0.1.2 and ml-kem 0.3.4, on the fixed inputs below.
//! It wrote the large values to `tests/vectors/*.hex` and printed the small
//! ones, which are inlined here. The HKDF seeds and the fingerprint formula
//! are also recomputed independently in this file from the documented
//! construction, so a failure says which layer moved.
//!
//! - Root key: bytes `(i * 97 + 13) mod 256` for `i` in `0..32`.
//! - Identity id `*b"zid-kat-identity"`, machine id `*b"zid-kat-machine1"`.
//! - Epoch `0x0102030405060708` (big- and little-endian differ).
//! - Capabilities `SERVICE_MACHINE | ENCRYPT` (`0x27`).
//! - KEM ciphertext: ml-kem `encapsulate_deterministic` to the machine key
//!   with `m = *b"zid known-answer kem message 32b"`.
//! - Signatures and Shamir shares: made once with OS randomness (signing is
//!   hedged and splitting is random), so only their verification and
//!   recombination are pinned, not how to reproduce them.
//!
//! Added for ZID 0.5.0 (signing contexts and the shared-secret KDF, review
//! proposals 13 and 14), recorded once in the same way from the 0.5.0 code
//! with the same inputs; no earlier value was changed:
//!
//! - Signatures under the contexts `zid:v3:identity:known-answer` and
//!   `zid:v3:machine:known-answer`, over the same two messages
//!   (`tests/vectors/*_signature_ctx.hex`). The 0.4.0 signatures, made with
//!   an empty context, are kept (see 0.8.0 below).
//! - `SharedSecret::derive_key::<32>` with purpose `known-answer` for the
//!   fixed ciphertext, also recomputed independently from the documented
//!   info layout.
//!
//! Added for ZID 0.5.0 (version 3 identifiers, review proposal 11),
//! recorded once in the same way from the 0.5.0 code with the same inputs,
//! by a throwaway test that was then deleted; no earlier value was changed.
//!
//! - The v3 identity and machine fingerprints, also recomputed
//!   independently with SHA-384 from the documented layout.
//! - The version 2 machine public key (`tests/vectors/machine_public_key_v2.hex`),
//!   deterministic, also checked field by field against the keys in the
//!   version 1 vector.
//! - A machine certificate issued by the identity key for the machine key
//!   (`tests/vectors/machine_certificate.hex`), hedged like the signatures,
//!   so only its verification and layout are pinned. Its signed bytes are
//!   rebuilt by hand and its signature checked with `ml-dsa` directly under
//!   the literal context.
//! - Three fixed v3 byte sequences must decode as v3 and round-trip unchanged.
//!
//! Changed for ZID 0.8.0 (machine certificate version 2: serial and
//! validity, checked against the verifier's expectations):
//!
//! - `tests/vectors/machine_certificate.hex` is a version 2 certificate,
//!   issued once by the 0.8.0 code for the same keys and ids by a throwaway
//!   test that was then deleted, with serial `0x1112131415161718` and
//!   validity 2026-12-01T00:00:00Z to 2100-01-01T00:00:00Z. Hedged, so its
//!   verification and layout are pinned, as before.
//! - The version 1 certificate of 0.5.0 is kept unchanged as
//!   `tests/vectors/machine_certificate_v1.hex` and must be refused.
//!
//! Added for ZID 0.8.0 (HPKE envelope version 2 and signed envelopes),
//! recorded once from the 0.8.0 code by a throwaway test that was then
//! deleted. Encapsulation and signing are randomized, so what is pinned is
//! that the stored bytes keep decoding, verifying and decrypting, and
//! their layout:
//!
//! - `tests/vectors/sealed_envelope.hex`: `seal` to the machine key, with
//!   context `zid-kat:hpke`, aad `zid known-answer aad` and the machine
//!   message as the plaintext.
//! - `tests/vectors/signed_envelope.hex`: `seal_signed` by the machine key
//!   to the machine key of the next epoch, with the same context, aad and
//!   plaintext.
//!
//! Changed for ZID 0.8.0 (the legacy readers are removed). No stored value
//! was changed or deleted; what ZID does with four of them is now the
//! opposite:
//!
//! - The 0.4.0 signatures (`identity_signature.hex`,
//!   `machine_signature.hex`) are still valid ML-DSA-87 signatures with an
//!   empty context, which is checked with `ml-dsa` directly. ZID must
//!   verify them under no context.
//! - The version 1 machine public key (`machine_public_key.hex`) still pins
//!   the derived keys: the test rebuilds that layout by hand from the
//!   derived key pair and takes the two keys out of it by offset. ZID must
//!   refuse to decode it.
//! - The two version 2 fingerprints of 0.4.0 (32 bytes) must not decode.
//!   Their SHA3-256 recomputation was dropped with ZID's use of `sha3`.
//!
//! Changed for ZID 0.9.0 (the 0.4.0 share reader is removed). The three
//! 0.4.0 shares are kept unchanged and must now be refused. Their points
//! are stored again in today's share encoding, with the checksum computed
//! outside ZID, and those shares pin the recovery that the 0.4.0 shares
//! pinned before.
//!
//! A mismatch here is a compatibility break: existing keys, fingerprints, stored
//! signatures or ciphertexts would no longer match. Fix the code, or add a
//! new derivation version on purpose and keep the old one. Never just
//! regenerate the vectors to make the test pass.

use hkdf::Hkdf;
use sha2::{Digest, Sha384, Sha512};
use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::IdentityId;
use zid::{
    CertificateClaims, CertificateExpectations, CertificateRejection, CryptoError, EncapBundle,
    Fingerprint, IdentitySigningKey, IdentityVerifyingKey, KemAlgorithm, MachineCertificate,
    MachineId, MachineKeyCapabilities, MachineKeyPair, MachinePublicKey, NeuralKey, Signature,
    SignatureAlgorithm, SigningContext, FINGERPRINT_VERSION, KEM_DERIVE_KEY_LABEL,
    MACHINE_CERTIFICATE_PURPOSE, MACHINE_CERTIFICATE_VERSION, MACHINE_PUBLIC_KEY_VERSION,
    MAX_DERIVED_KEY_LEN, MAX_SIGNING_CONTEXT_LEN, MIN_DERIVED_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
    ML_DSA_87_VERIFYING_KEY_LEN, ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_ENCAPSULATION_KEY_LEN,
    SIGNING_CONTEXT_PREFIX,
};
use zid::{SealedEnvelope, SignedEnvelope, MESSAGE_ID_LEN, SIGNED_ENVELOPE_VERSION};

// ---------------------------------------------------------------------------
// Fixed inputs
// ---------------------------------------------------------------------------

const NEURAL_KEY_HEX: &str = "0d6ecf3091f253b41576d73899fa5bbc1d7edf40a10263c42586e748a90a6bcc";
const IDENTITY: IdentityId = IdentityId::new(*b"zid-kat-identity");
const MACHINE: MachineId = MachineId::new(*b"zid-kat-machine1");
const EPOCH: u64 = 0x0102_0304_0506_0708;
const KEM_MESSAGE: [u8; 32] = *b"zid known-answer kem message 32b";
const IDENTITY_MESSAGE: &[u8] = b"zid known-answer identity signature";
const MACHINE_MESSAGE: &[u8] = b"zid known-answer machine signature";
/// Purpose of the 0.5.0 context signatures and of the derived key.
const KNOWN_ANSWER_PURPOSE: &str = "known-answer";
const IDENTITY_CONTEXT: &[u8] = b"zid:v3:identity:known-answer";
const MACHINE_CONTEXT: &[u8] = b"zid:v3:machine:known-answer";

/// Application context and aad of the stored HPKE envelopes.
const HPKE_CONTEXT: &[u8] = b"zid-kat:hpke";
const HPKE_AAD: &[u8] = b"zid known-answer aad";

fn capabilities() -> MachineKeyCapabilities {
    MachineKeyCapabilities::SERVICE_MACHINE | MachineKeyCapabilities::ENCRYPT
}

// ---------------------------------------------------------------------------
// Expected outputs
// ---------------------------------------------------------------------------

const IDENTITY_SEED_HEX: &str = "476221790c4e3c0c96a900a23ddadf47033fc5d9ad9d26e594abdb6c6d88c91f";
const MACHINE_SEED_HEX: &str = "79b70e5882ed8eefcb4e3fc1639a96e5d501a33252d0ecd27f9a214665d8a9f4";
const MACHINE_SIGN_SEED_HEX: &str =
    "509247b393872f21c422ad1d34f419eff98302b3f22874a77d2497240b14bb97";
const MACHINE_KEM_SEED_HEX: &str = "2f70e82a936e1adb75c75f53d2474a90a0d915633335ca78ce7beadb8cbabb51\
                                    459f4f73eb39124a3a4b8c74e83c66c4e77ed563c85c0acaa90f77675a0b4446";

/// The version 2 fingerprints that ZID 0.4.0 computed for these keys
/// (`SHA3-256("zid:fingerprint:v2" ‖ 0x01 ‖ ML-DSA-87 vk)`). ZID 0.8.0
/// neither computes nor decodes them.
const IDENTITY_FINGERPRINT_V2_HEX: &str =
    "9cc9778502fa8ec643eb7beae6f17c3f357f3d58a5092c5c69abb95c7065c1f3";
const MACHINE_FINGERPRINT_V2_HEX: &str =
    "c9f4833fc047c30207573ca744d4857748e8ac7919871d7a2dc5a53bb0b023a0";

/// v3 fingerprints (0.5.0).
const IDENTITY_FINGERPRINT_V3_HEX: &str = "0393793e46ed7886350aeb2ee544597a091274ea4dbb828de5\
                                           dcba1adb79d5567f84d9651e0227266ae9c8ef1455d5700b";
const MACHINE_FINGERPRINT_V3_HEX: &str = "03d17a877c325c6b0e42b4fac5738766edc6264b6f037f92fe\
                                          a8586ef32b30d785be800b8f8e2bef0402336fa29e3e61f7";

const SHARED_SECRET_HEX: &str = "0d04eb19a4732a0c5e103e3217086834943ea22d997f4859f8889e5bb54cd21f";
/// Implicit-rejection secret for the bundle with ciphertext byte 0 flipped.
const REJECTION_SECRET_HEX: &str =
    "24aecdd8b8e26e7ff1519548e8f8c66e8173d1c724c19e7c5ea3550999def013";

/// `derive_key::<32>("known-answer", machine public key, fixed bundle)` of
/// the fixed shared secret (0.5.0).
const DERIVED_KEY_HEX: &str = "b43a527f8e7be0dfd367bd6f0a6868ed2e1f123fd718a3d23ed489efd18d0566";

const IDENTITY_VERIFYING_KEY: &str = include_str!("vectors/identity_verifying_key.hex");
const MACHINE_PUBLIC_KEY: &str = include_str!("vectors/machine_public_key.hex");
const ENCAP_BUNDLE: &str = include_str!("vectors/encap_bundle.hex");
const IDENTITY_SIGNATURE: &str = include_str!("vectors/identity_signature.hex");
const MACHINE_SIGNATURE: &str = include_str!("vectors/machine_signature.hex");
const IDENTITY_SIGNATURE_CTX: &str = include_str!("vectors/identity_signature_ctx.hex");
const MACHINE_SIGNATURE_CTX: &str = include_str!("vectors/machine_signature_ctx.hex");
const MACHINE_PUBLIC_KEY_V2: &str = include_str!("vectors/machine_public_key_v2.hex");
const MACHINE_CERTIFICATE: &str = include_str!("vectors/machine_certificate.hex");
const MACHINE_CERTIFICATE_V1: &str = include_str!("vectors/machine_certificate_v1.hex");
const SEALED_ENVELOPE: &str = include_str!("vectors/sealed_envelope.hex");
const SIGNED_ENVELOPE: &str = include_str!("vectors/signed_envelope.hex");

/// Byte offsets of the fields of the version 1 machine public key
/// (ZID 0.4.0).
const MPK_DSA: core::ops::Range<usize> = 1..2593;
const MPK_KEM: core::ops::Range<usize> = 2593..4161;
const MPK_CAPS: core::ops::Range<usize> = 4161..4165;
const MPK_EPOCH: core::ops::Range<usize> = 4165..4173;
const MPK_V1_LEN: usize = 4173;

/// Byte offsets of the version 2 [`MachinePublicKey`] fields.
const MPK2_DSA_LEN: core::ops::Range<usize> = 2..6;
const MPK2_DSA: core::ops::Range<usize> = 6..2598;
const MPK2_KEM_ALG: usize = 2598;
const MPK2_KEM_LEN: core::ops::Range<usize> = 2599..2603;
const MPK2_KEM: core::ops::Range<usize> = 2603..4171;

/// Byte offsets of the [`MachineCertificate`] fields (version 2).
const CERT_IDENTITY_FP_LEN: core::ops::Range<usize> = 1..5;
const CERT_IDENTITY_FP: core::ops::Range<usize> = 5..54;
const CERT_IDENTITY_ID: core::ops::Range<usize> = 54..70;
const CERT_MACHINE_ID: core::ops::Range<usize> = 70..86;
const CERT_EPOCH: core::ops::Range<usize> = 86..94;
const CERT_CAPS: core::ops::Range<usize> = 94..98;
const CERT_SERIAL: core::ops::Range<usize> = 98..106;
const CERT_NOT_BEFORE: core::ops::Range<usize> = 106..114;
const CERT_NOT_AFTER: core::ops::Range<usize> = 114..122;
const CERT_MACHINE_FP_LEN: core::ops::Range<usize> = 122..126;
const CERT_MACHINE_FP: core::ops::Range<usize> = 126..175;
const CERT_SIGNATURE_LEN: core::ops::Range<usize> = 175..179;
const CERT_SIGNATURE: core::ops::Range<usize> = 179..4807;
/// Where the version 1 certificate's signature field began.
const CERT_V1_SIGNATURE_LEN: core::ops::Range<usize> = 151..155;
const CERT_V1_LEN: usize = 4783;

/// The claims of the stored certificate that version 2 added.
const CERT_SERIAL_VALUE: u64 = 0x1112_1314_1516_1718;
/// 2026-12-01T00:00:00Z.
const CERT_NOT_BEFORE_VALUE: u64 = 1_796_083_200;
/// 2100-01-01T00:00:00Z.
const CERT_NOT_AFTER_VALUE: u64 = 4_102_444_800;
/// A time inside the stored certificate's validity: 2027-01-01T00:00:00Z.
const CERT_NOW: u64 = 1_798_761_600;
const CERT_CONTEXT: &[u8] = b"zid:v3:identity:machine-cert";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Decode hex, skipping `#` comment lines and whitespace.
fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .flat_map(str::bytes)
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    assert_eq!(digits.len() % 2, 0, "odd number of hex digits");
    digits
        .chunks(2)
        .map(|pair| {
            let s = std::str::from_utf8(pair).expect("ascii hex");
            u8::from_str_radix(s, 16).expect("hex digit")
        })
        .collect()
}

fn unhex32(text: &str) -> [u8; 32] {
    unhex(text).try_into().expect("32 bytes")
}

fn neural_key() -> NeuralKey {
    NeuralKey::from_bytes(&unhex32(NEURAL_KEY_HEX))
}

fn identity_ctx(purpose: &str) -> SigningContext {
    SigningContext::identity(purpose).unwrap()
}

fn machine_ctx(purpose: &str) -> SigningContext {
    SigningContext::machine(purpose).unwrap()
}

/// Verify a tagged signature against a tagged or versioned key's ML-DSA-87
/// bytes with ml-dsa directly, under the FIPS 204 context `ctx`.
fn ml_dsa_verifies(vk: &[u8], ctx: &[u8], msg: &[u8], tagged_sig: &[u8]) -> bool {
    let enc = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(vk).unwrap();
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&enc);
    let sig = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(&tagged_sig[1..]).unwrap();
    vk.verify_with_context(msg, ctx, &sig)
}

fn identity_key() -> IdentitySigningKey {
    zid::derive_identity_signing_key(&neural_key(), IDENTITY).unwrap()
}

fn machine_keypair() -> MachineKeyPair {
    zid::derive_machine_keypair(&neural_key(), IDENTITY, MACHINE, EPOCH, capabilities()).unwrap()
}

/// The machine key of the next epoch: the recipient of the stored signed
/// envelope.
fn next_machine_keypair() -> MachineKeyPair {
    zid::derive_machine_keypair(&neural_key(), IDENTITY, MACHINE, EPOCH + 1, capabilities())
        .unwrap()
}

/// The claims of the stored certificate.
fn cert_claims() -> CertificateClaims {
    CertificateClaims {
        identity_id: IDENTITY,
        machine_id: MACHINE,
        epoch: EPOCH,
        capabilities: capabilities(),
        serial: CERT_SERIAL_VALUE,
        not_before: CERT_NOT_BEFORE_VALUE,
        not_after: CERT_NOT_AFTER_VALUE,
    }
}

/// What a verifier that wants exactly the stored certificate expects.
fn cert_expectations<'a>(
    identity_key: &'a IdentityVerifyingKey,
    machine_key: &'a MachinePublicKey,
) -> CertificateExpectations<'a> {
    CertificateExpectations {
        identity_key,
        machine_key,
        identity_id: IDENTITY,
        machine_id: MACHINE,
        min_epoch: EPOCH,
        min_serial: CERT_SERIAL_VALUE,
        now: CERT_NOW,
        required_capabilities: capabilities(),
    }
}

fn hkdf_sha512<const N: usize>(ikm: &[u8], info_parts: &[&[u8]]) -> [u8; N] {
    let mut out = [0u8; N];
    Hkdf::<Sha512>::new(None, ikm)
        .expand(&info_parts.concat(), &mut out)
        .unwrap();
    out
}

/// `x` behind its length as u32 big-endian.
fn lp(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

/// `0x03 || SHA-384(lp("zid:fingerprint:v3") || lp(field) || ...)`, as
/// documented.
fn independent_fingerprint_v3(fields: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha384::new();
    h.update(lp(b"zid:fingerprint:v3"));
    for field in fields {
        h.update(lp(field));
    }
    [&[0x03][..], &h.finalize()].concat()
}

/// The version 1 encoding of ZID 0.4.0, built by hand from a key.
fn v1_layout(pk: &MachinePublicKey, caps: MachineKeyCapabilities, epoch: u64) -> Vec<u8> {
    [
        &[0x01][..],
        &pk.ml_dsa_bytes(),
        &pk.ml_kem_bytes(),
        &caps.bits().to_le_bytes(),
        &epoch.to_le_bytes(),
    ]
    .concat()
}

/// The machine key as ZID 0.4.0 stored it. ZID no longer reads that
/// encoding, so the two keys are taken out of it by offset and put into
/// the version 2 layout.
fn v1_machine_key() -> MachinePublicKey {
    let v1 = unhex(MACHINE_PUBLIC_KEY);
    assert_eq!(v1.len(), MPK_V1_LEN);
    let v2 = [
        &[0x02, 0x01][..],
        &lp(&v1[MPK_DSA]),
        &[0x01],
        &lp(&v1[MPK_KEM]),
    ]
    .concat();
    MachinePublicKey::from_bytes(&v2).unwrap()
}

fn assert_invalid_length<T: core::fmt::Debug>(
    result: Result<T, CryptoError>,
    expected_len: usize,
    got_len: usize,
) {
    match result {
        Err(CryptoError::InvalidLength { expected, got, .. }) => {
            assert_eq!((expected, got), (expected_len, got_len));
        }
        other => panic!("expected InvalidLength, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Inputs and derivation
// ---------------------------------------------------------------------------

#[test]
fn root_key_is_the_documented_constant() {
    let mut expected = [0u8; 32];
    for (i, b) in expected.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(97).wrapping_add(13);
    }
    assert_eq!(unhex32(NEURAL_KEY_HEX), expected);
    assert!(neural_key().validate_entropy().is_ok());
}

#[test]
fn hkdf_seeds_match_the_documented_construction() {
    let nk = unhex32(NEURAL_KEY_HEX);
    let identity_seed: [u8; 32] = hkdf_sha512(&nk, &[b"zid:v2:identity", IDENTITY.as_bytes()]);
    assert_eq!(identity_seed, unhex32(IDENTITY_SEED_HEX));

    let machine_seed: [u8; 32] = hkdf_sha512(
        &nk,
        &[
            b"zid:v2:machine",
            IDENTITY.as_bytes(),
            MACHINE.as_bytes(),
            &EPOCH.to_be_bytes(),
        ],
    );
    assert_eq!(machine_seed, unhex32(MACHINE_SEED_HEX));

    let sign_seed: [u8; 32] =
        hkdf_sha512(&machine_seed, &[b"zid:v2:machine:sign", MACHINE.as_bytes()]);
    assert_eq!(sign_seed, unhex32(MACHINE_SIGN_SEED_HEX));

    let kem_seed: [u8; 64] =
        hkdf_sha512(&machine_seed, &[b"zid:v2:machine:kem", MACHINE.as_bytes()]);
    assert_eq!(kem_seed.as_slice(), unhex(MACHINE_KEM_SEED_HEX).as_slice());
}

#[test]
fn identity_key_is_built_from_the_pinned_seed() {
    let from_seed = IdentitySigningKey::from_seed(&unhex32(IDENTITY_SEED_HEX));
    assert_eq!(from_seed.verifying_key(), identity_key().verifying_key());
}

#[test]
fn machine_key_is_built_from_the_pinned_seeds() {
    let kem_seed: [u8; 64] = unhex(MACHINE_KEM_SEED_HEX).try_into().unwrap();
    let from_seeds = MachineKeyPair::from_seeds(
        &unhex32(MACHINE_SIGN_SEED_HEX),
        &kem_seed,
        capabilities(),
        EPOCH,
    );
    assert_eq!(from_seeds.public_key(), machine_keypair().public_key());
}

// ---------------------------------------------------------------------------
// Identity key
// ---------------------------------------------------------------------------

#[test]
fn identity_verifying_key_bytes() {
    let expected = unhex(IDENTITY_VERIFYING_KEY);
    assert_eq!(expected.len(), IdentityVerifyingKey::ENCODED_LEN);
    let vk = identity_key().verifying_key();
    assert_eq!(vk.to_bytes(), expected);
    assert_eq!(vk.ml_dsa_bytes(), expected[1..]);
    assert_eq!(IdentityVerifyingKey::from_bytes(&expected).unwrap(), vk);

    let via_testkit =
        derive_identity_signing_key_from_seed(&unhex32(NEURAL_KEY_HEX), IDENTITY).unwrap();
    assert_eq!(via_testkit.verifying_key().to_bytes(), expected);
}

/// The 32-byte version 2 fingerprints that ZID 0.4.0 stored for these keys
/// do not decode, so they cannot be passed as an expected identity.
#[test]
fn stored_version_2_fingerprints_are_refused() {
    for hex in [IDENTITY_FINGERPRINT_V2_HEX, MACHINE_FINGERPRINT_V2_HEX] {
        assert_invalid_length(Fingerprint::from_bytes(&unhex32(hex)), 49, 32);
    }
}

#[test]
fn identity_v3_fingerprint() {
    let sk = identity_key();
    let vk = sk.verifying_key();
    let fingerprint = unhex(IDENTITY_FINGERPRINT_V3_HEX);
    assert_eq!(fingerprint.len(), Fingerprint::LEN);
    assert_eq!(vk.fingerprint().as_bytes(), fingerprint.as_slice());
    assert_eq!(sk.fingerprint().as_bytes(), fingerprint.as_slice());
    assert_eq!(fingerprint[0], 0x03);

    // Role 1 (identity), signature algorithm 1 (ML-DSA-87), the key.
    let vk_bytes = unhex(IDENTITY_VERIFYING_KEY);
    assert_eq!(
        independent_fingerprint_v3(&[&[0x01], &[0x01], &vk_bytes[1..]]),
        fingerprint
    );
    assert_eq!(
        Fingerprint::from_bytes(&fingerprint).unwrap(),
        vk.fingerprint()
    );
}

// ---------------------------------------------------------------------------
// Machine key
// ---------------------------------------------------------------------------

#[test]
fn machine_public_key_bytes() {
    // The version 1 encoding of ZID 0.4.0: ZID neither writes nor reads
    // it, so it is rebuilt from the derived keys and checked byte for
    // byte. This is what pins the derived machine keys to 0.4.0.
    let expected = unhex(MACHINE_PUBLIC_KEY);
    assert_eq!(expected.len(), MPK_V1_LEN);
    let pk = machine_keypair().public_key();
    assert_eq!(v1_layout(&pk, capabilities(), EPOCH), expected);

    let via_testkit = derive_machine_keypair_from_seed(
        &unhex32(NEURAL_KEY_HEX),
        IDENTITY,
        MACHINE,
        EPOCH,
        capabilities(),
    )
    .unwrap();
    assert_eq!(
        v1_layout(&via_testkit.public_key(), capabilities(), EPOCH),
        expected
    );
    assert_eq!(via_testkit.epoch(), EPOCH);
    assert_eq!(via_testkit.capabilities(), capabilities());

    assert_eq!(v1_machine_key(), pk);
}

#[test]
fn machine_public_key_layout() {
    let bytes = unhex(MACHINE_PUBLIC_KEY);
    let pk = machine_keypair().public_key();
    assert_eq!(bytes[0], 0x01);
    assert_eq!(pk.ml_dsa_bytes(), bytes[MPK_DSA]);
    assert_eq!(pk.ml_kem_bytes(), bytes[MPK_KEM]);
    assert_eq!(bytes[MPK_CAPS], [0x27, 0x00, 0x00, 0x00]);
    assert_eq!(
        bytes[MPK_EPOCH],
        [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
    );
    assert_eq!(MPK_EPOCH.end, MPK_V1_LEN);
}

/// The version 1 machine public key carried capabilities and an epoch that
/// nothing authenticated. The stored one is refused by its version byte,
/// whatever its claims.
#[test]
fn stored_version_1_machine_public_key_is_refused() {
    let bytes = unhex(MACHINE_PUBLIC_KEY);
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes),
        Err(CryptoError::UnknownAlgorithm { id: 1, .. })
    ));
    let mut other_claims = bytes.clone();
    other_claims[MPK_CAPS].copy_from_slice(&0xffu32.to_le_bytes());
    other_claims[MPK_EPOCH].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        MachinePublicKey::from_bytes(&other_claims),
        Err(CryptoError::UnknownAlgorithm { id: 1, .. })
    ));
    // Relabelled as version 2 it has the wrong length and layout.
    let mut relabelled = bytes;
    relabelled[0] = MACHINE_PUBLIC_KEY_VERSION;
    assert!(MachinePublicKey::from_bytes(&relabelled).is_err());
}

#[test]
fn machine_public_key_v2_bytes() {
    let expected = unhex(MACHINE_PUBLIC_KEY_V2);
    assert_eq!(expected.len(), MachinePublicKey::ENCODED_LEN);
    let pk = machine_keypair().public_key();
    assert_eq!(pk.to_bytes(), expected);
    assert_eq!(MachinePublicKey::from_bytes(&expected).unwrap(), pk);
    assert_eq!(v1_machine_key(), pk);

    // The same two keys as the version 1 vector, each behind its algorithm
    // id and its length as u32 big-endian; no capabilities or epoch.
    let v1 = unhex(MACHINE_PUBLIC_KEY);
    assert_eq!(expected[0], 0x02);
    assert_eq!(expected[1], 0x01);
    assert_eq!(expected[MPK2_DSA_LEN], 2592u32.to_be_bytes());
    assert_eq!(expected[MPK2_DSA], v1[MPK_DSA]);
    assert_eq!(expected[MPK2_KEM_ALG], 0x01);
    assert_eq!(expected[MPK2_KEM_LEN], 1568u32.to_be_bytes());
    assert_eq!(expected[MPK2_KEM], v1[MPK_KEM]);
    assert_eq!(MPK2_KEM.end, MachinePublicKey::ENCODED_LEN);

    // Capabilities and epoch are not in the encoding.
    let other_caps = zid::derive_machine_keypair(
        &neural_key(),
        IDENTITY,
        MACHINE,
        EPOCH,
        MachineKeyCapabilities::SIGN,
    )
    .unwrap();
    assert_eq!(other_caps.public_key().to_bytes(), expected);

    assert!(matches!(
        MachinePublicKey::from_bytes(&v1),
        Err(CryptoError::UnknownAlgorithm { id: 1, .. })
    ));
}

#[test]
fn machine_v3_fingerprint() {
    let pk = machine_keypair().public_key();
    let fingerprint = unhex(MACHINE_FINGERPRINT_V3_HEX);
    assert_eq!(fingerprint.len(), Fingerprint::LEN);
    assert_eq!(pk.fingerprint().as_bytes(), fingerprint.as_slice());
    assert_eq!(fingerprint[0], 0x03);

    // Role 2 (machine), signature algorithm 1 and the ML-DSA-87 key, KEM
    // algorithm 1 and the ML-KEM-1024 key.
    let bytes = unhex(MACHINE_PUBLIC_KEY);
    assert_eq!(
        independent_fingerprint_v3(&[&[0x02], &[0x01], &bytes[MPK_DSA], &[0x01], &bytes[MPK_KEM]]),
        fingerprint
    );
    assert_eq!(
        Fingerprint::from_bytes(&fingerprint).unwrap(),
        pk.fingerprint()
    );

    // The same ML-DSA key as an identity key has another v3 fingerprint: the role
    // is part of the fingerprint.
    let as_identity =
        IdentityVerifyingKey::from_bytes(&[&[0x01][..], &bytes[MPK_DSA]].concat()).unwrap();
    assert_ne!(as_identity.fingerprint(), pk.fingerprint());

    // Capabilities and epoch stay out of the fingerprint.
    let other_caps = zid::derive_machine_keypair(
        &neural_key(),
        IDENTITY,
        MACHINE,
        EPOCH,
        MachineKeyCapabilities::SIGN,
    )
    .unwrap();
    assert_eq!(
        other_caps.public_key().fingerprint().as_bytes(),
        fingerprint.as_slice()
    );
}

// ---------------------------------------------------------------------------
// Fingerprints without any key
// ---------------------------------------------------------------------------

#[test]
fn fixed_32_byte_sequences_are_not_fingerprints() {
    let mut sequential = [0u8; 32];
    for (i, b) in sequential.iter_mut().enumerate() {
        *b = i as u8;
    }
    // Before 0.8.0 each of these decoded as a version 2 fingerprint.
    for bytes in [[0; 32], sequential, [0xff; 32], [0x03; 32]] {
        assert_invalid_length(Fingerprint::from_bytes(&bytes), 49, 32);
    }
}

#[test]
fn fixed_v3_fingerprint_bytes() {
    let v3 = |fill: &dyn Fn(usize) -> u8| -> [u8; 49] {
        let mut bytes = [0u8; 49];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = fill(i);
        }
        bytes[0] = FINGERPRINT_VERSION;
        bytes
    };
    for bytes in [v3(&|_| 0), v3(&|i| i as u8), v3(&|_| 0xff)] {
        let fp = Fingerprint::from_bytes(&bytes).unwrap();
        assert_eq!(fp.as_bytes(), &bytes);
    }
}

// ---------------------------------------------------------------------------
// KEM
// ---------------------------------------------------------------------------

#[test]
fn decapsulates_the_fixed_ciphertext() {
    let bytes = unhex(ENCAP_BUNDLE);
    assert_eq!(bytes.len(), 1 + ML_KEM_1024_CIPHERTEXT_LEN);
    assert_eq!(bytes[0], 0x01);
    let bundle = EncapBundle::from_bytes(&bytes).unwrap();
    assert_eq!(bundle.algorithm(), KemAlgorithm::MlKem1024);
    assert_eq!(bundle.ciphertext(), &bytes[1..]);
    assert_eq!(bundle.to_bytes(), bytes);

    let secret = machine_keypair().decapsulate(&bundle).unwrap();
    assert_eq!(secret.expose_raw(), &unhex32(SHARED_SECRET_HEX));
}

#[test]
fn fixed_ciphertext_is_reproducible_from_the_public_key() {
    let pk_bytes = unhex(MACHINE_PUBLIC_KEY);
    let key =
        ml_kem::Key::<ml_kem::EncapsulationKey<ml_kem::MlKem1024>>::try_from(&pk_bytes[MPK_KEM])
            .unwrap();
    let ek = ml_kem::EncapsulationKey::<ml_kem::MlKem1024>::new(&key).unwrap();
    let (ciphertext, secret) = ek.encapsulate_deterministic(&ml_kem::B32::from(KEM_MESSAGE));
    assert_eq!(ciphertext.as_slice(), &unhex(ENCAP_BUNDLE)[1..]);
    assert_eq!(secret.as_slice(), unhex32(SHARED_SECRET_HEX));
}

#[test]
fn tampered_ciphertext_gives_the_pinned_rejection_secret() {
    let mut bytes = unhex(ENCAP_BUNDLE);
    bytes[1] ^= 0x01;
    let bundle = EncapBundle::from_bytes(&bytes).unwrap();
    let secret = machine_keypair().decapsulate(&bundle).unwrap();
    assert_eq!(secret.expose_raw(), &unhex32(REJECTION_SECRET_HEX));
}

#[test]
fn other_key_does_not_recover_the_fixed_secret() {
    let bundle = EncapBundle::from_bytes(&unhex(ENCAP_BUNDLE)).unwrap();
    let other =
        zid::derive_machine_keypair(&neural_key(), IDENTITY, MACHINE, EPOCH + 1, capabilities())
            .unwrap();
    let secret = other.decapsulate(&bundle).unwrap();
    assert_ne!(secret.expose_raw(), &unhex32(SHARED_SECRET_HEX));
    assert_ne!(secret.expose_raw(), &unhex32(REJECTION_SECRET_HEX));
}

#[test]
fn derived_key_of_the_fixed_secret() {
    let bundle = EncapBundle::from_bytes(&unhex(ENCAP_BUNDLE)).unwrap();
    let secret = machine_keypair().decapsulate(&bundle).unwrap();
    // The recipient built from the keys in either vector gives the same
    // key.
    let from_v1 = v1_machine_key();
    let from_v2 = MachinePublicKey::from_bytes(&unhex(MACHINE_PUBLIC_KEY_V2)).unwrap();
    for pk in [&from_v1, &from_v2] {
        let key = secret
            .derive_key::<32>(KNOWN_ANSWER_PURPOSE, pk, &bundle)
            .unwrap();
        assert_eq!(*key, unhex32(DERIVED_KEY_HEX));
    }
}

/// The derived key from the documented construction: HKDF-SHA-512, no
/// salt, IKM the shared secret, info of u32 big-endian length-prefixed
/// fields (label, purpose, recipient keys, bundle) and then the output
/// length as u32 big-endian.
#[test]
fn derived_key_matches_the_documented_construction() {
    let pk = unhex(MACHINE_PUBLIC_KEY);
    let recipient = [&[0x01][..], &pk[MPK_DSA], &[0x01][..], &pk[MPK_KEM]].concat();
    let info = [
        lp(b"zid:v3:kem-derive-key"),
        lp(b"known-answer"),
        lp(&recipient),
        lp(&unhex(ENCAP_BUNDLE)),
        32u32.to_be_bytes().to_vec(),
    ]
    .concat();
    let key: [u8; 32] = hkdf_sha512(&unhex32(SHARED_SECRET_HEX), &[&info]);
    assert_eq!(key, unhex32(DERIVED_KEY_HEX));
}

// ---------------------------------------------------------------------------
// Stored signatures
// ---------------------------------------------------------------------------

/// Every signing context a verifier could name, for the checks that a
/// 0.4.0 signature verifies under none of them.
fn some_contexts(role: fn(&str) -> SigningContext) -> Vec<SigningContext> {
    [KNOWN_ANSWER_PURPOSE, "machine-cert", "hpke-envelope", "a"]
        .into_iter()
        .map(role)
        .collect()
}

/// A 0.4.0 identity signature was made with an empty context, bound to no
/// role or purpose. It is still a valid ML-DSA-87 signature (checked with
/// ml-dsa directly), and ZID verifies it under no context: there is no
/// empty context and no legacy verifier any more.
#[test]
fn stored_legacy_identity_signature_is_refused() {
    let bytes = unhex(IDENTITY_SIGNATURE);
    assert_eq!(bytes.len(), 1 + ML_DSA_87_SIGNATURE_LEN);
    assert_eq!(bytes[0], 0x01);
    let sig = Signature::from_bytes(&bytes).unwrap();
    assert_eq!(sig.algorithm(), SignatureAlgorithm::MlDsa87);
    assert_eq!(sig.as_bytes(), &bytes[1..]);
    assert_eq!(sig.to_bytes(), bytes);

    let vk_bytes = unhex(IDENTITY_VERIFYING_KEY);
    assert!(ml_dsa_verifies(
        &vk_bytes[1..],
        &[],
        IDENTITY_MESSAGE,
        &bytes
    ));
    assert!(!ml_dsa_verifies(
        &vk_bytes[1..],
        &[],
        MACHINE_MESSAGE,
        &bytes
    ));

    let vk = IdentityVerifyingKey::from_bytes(&vk_bytes).unwrap();
    for ctx in some_contexts(identity_ctx) {
        assert!(matches!(
            vk.verify(&ctx, IDENTITY_MESSAGE, &sig),
            Err(CryptoError::SignatureVerifyFailed)
        ));
    }
    for ctx in some_contexts(machine_ctx) {
        assert!(matches!(
            vk.verify(&ctx, IDENTITY_MESSAGE, &sig),
            Err(CryptoError::InvalidSigningContext(_))
        ));
        assert!(machine_keypair()
            .public_key()
            .verify(&ctx, IDENTITY_MESSAGE, &sig)
            .is_err());
    }
}

/// The same for the 0.4.0 machine signature.
#[test]
fn stored_legacy_machine_signature_is_refused() {
    let bytes = unhex(MACHINE_SIGNATURE);
    let sig = Signature::from_bytes(&bytes).unwrap();
    assert_eq!(sig.to_bytes(), bytes);

    let pk_bytes = unhex(MACHINE_PUBLIC_KEY);
    assert!(ml_dsa_verifies(
        &pk_bytes[MPK_DSA],
        &[],
        MACHINE_MESSAGE,
        &bytes
    ));
    assert!(!ml_dsa_verifies(
        &pk_bytes[MPK_DSA],
        &[],
        IDENTITY_MESSAGE,
        &bytes
    ));

    let pk = v1_machine_key();
    for ctx in some_contexts(machine_ctx) {
        assert!(matches!(
            pk.verify(&ctx, MACHINE_MESSAGE, &sig),
            Err(CryptoError::SignatureVerifyFailed)
        ));
    }
    for ctx in some_contexts(identity_ctx) {
        assert!(matches!(
            pk.verify(&ctx, MACHINE_MESSAGE, &sig),
            Err(CryptoError::InvalidSigningContext(_))
        ));
        assert!(identity_key()
            .verifying_key()
            .verify(&ctx, MACHINE_MESSAGE, &sig)
            .is_err());
    }
}

#[test]
fn stored_identity_context_signature_verifies() {
    let bytes = unhex(IDENTITY_SIGNATURE_CTX);
    assert_eq!(bytes.len(), 1 + ML_DSA_87_SIGNATURE_LEN);
    assert_eq!(bytes[0], 0x01);
    let sig = Signature::from_bytes(&bytes).unwrap();
    assert_eq!(sig.to_bytes(), bytes);

    let ctx = identity_ctx(KNOWN_ANSWER_PURPOSE);
    assert_eq!(ctx.as_bytes(), IDENTITY_CONTEXT);
    let vk_bytes = unhex(IDENTITY_VERIFYING_KEY);
    let vk = IdentityVerifyingKey::from_bytes(&vk_bytes).unwrap();
    assert!(vk.verify(&ctx, IDENTITY_MESSAGE, &sig).is_ok());
    assert!(ml_dsa_verifies(
        &vk_bytes[1..],
        IDENTITY_CONTEXT,
        IDENTITY_MESSAGE,
        &bytes
    ));

    assert!(!ml_dsa_verifies(
        &vk_bytes[1..],
        &[],
        IDENTITY_MESSAGE,
        &bytes
    ));
    assert!(vk
        .verify(&identity_ctx("other"), IDENTITY_MESSAGE, &sig)
        .is_err());
    assert!(vk.verify(&ctx, MACHINE_MESSAGE, &sig).is_err());
    assert!(matches!(
        vk.verify(&machine_ctx(KNOWN_ANSWER_PURPOSE), IDENTITY_MESSAGE, &sig),
        Err(CryptoError::InvalidSigningContext(_))
    ));
}

#[test]
fn stored_machine_context_signature_verifies() {
    let bytes = unhex(MACHINE_SIGNATURE_CTX);
    assert_eq!(bytes.len(), 1 + ML_DSA_87_SIGNATURE_LEN);
    let sig = Signature::from_bytes(&bytes).unwrap();
    assert_eq!(sig.to_bytes(), bytes);

    let ctx = machine_ctx(KNOWN_ANSWER_PURPOSE);
    assert_eq!(ctx.as_bytes(), MACHINE_CONTEXT);
    let pk_bytes = unhex(MACHINE_PUBLIC_KEY);
    let pk = v1_machine_key();
    assert!(pk.verify(&ctx, MACHINE_MESSAGE, &sig).is_ok());
    assert!(ml_dsa_verifies(
        &pk_bytes[MPK_DSA],
        MACHINE_CONTEXT,
        MACHINE_MESSAGE,
        &bytes
    ));

    assert!(!ml_dsa_verifies(
        &pk_bytes[MPK_DSA],
        &[],
        MACHINE_MESSAGE,
        &bytes
    ));
    assert!(!ml_dsa_verifies(
        &pk_bytes[MPK_DSA],
        IDENTITY_CONTEXT,
        MACHINE_MESSAGE,
        &bytes
    ));
    assert!(pk
        .verify(&machine_ctx("other"), MACHINE_MESSAGE, &sig)
        .is_err());

    // The same ML-DSA key taken as an identity key does not accept it.
    let as_identity =
        IdentityVerifyingKey::from_bytes(&[&[0x01][..], &pk_bytes[MPK_DSA]].concat()).unwrap();
    assert!(as_identity
        .verify(&identity_ctx(KNOWN_ANSWER_PURPOSE), MACHINE_MESSAGE, &sig)
        .is_err());
    assert!(matches!(
        as_identity.verify(&ctx, MACHINE_MESSAGE, &sig),
        Err(CryptoError::InvalidSigningContext(_))
    ));
}

#[test]
fn stored_signature_with_a_flipped_bit_fails() {
    let vk = identity_key().verifying_key();
    let ctx = identity_ctx(KNOWN_ANSWER_PURPOSE);
    let stored = Signature::from_bytes(&unhex(IDENTITY_SIGNATURE_CTX)).unwrap();
    assert!(vk.verify(&ctx, IDENTITY_MESSAGE, &stored).is_ok());
    for pos in [1, 64, 2000, ML_DSA_87_SIGNATURE_LEN - 100] {
        let mut bytes = unhex(IDENTITY_SIGNATURE_CTX);
        bytes[pos] ^= 0x01;
        if let Ok(sig) = Signature::from_bytes(&bytes) {
            assert!(
                vk.verify(&ctx, IDENTITY_MESSAGE, &sig).is_err(),
                "flip at {pos} verified"
            );
        }
    }
}

#[test]
fn signing_is_hedged_but_verifies() {
    let sk = identity_key();
    let ctx = identity_ctx(KNOWN_ANSWER_PURPOSE);
    let fresh = sk.sign(&ctx, IDENTITY_MESSAGE).unwrap();
    assert_ne!(fresh.to_bytes(), unhex(IDENTITY_SIGNATURE_CTX));
    assert!(sk
        .verifying_key()
        .verify(&ctx, IDENTITY_MESSAGE, &fresh)
        .is_ok());
}

// ---------------------------------------------------------------------------
// Machine certificate
// ---------------------------------------------------------------------------

#[test]
fn stored_machine_certificate_verifies() {
    let bytes = unhex(MACHINE_CERTIFICATE);
    assert_eq!(bytes.len(), MachineCertificate::ENCODED_LEN);
    let cert = MachineCertificate::from_bytes(&bytes).unwrap();
    assert_eq!(cert.to_bytes(), bytes);

    // Against the stored keys, and against the keys derived again.
    let vk = IdentityVerifyingKey::from_bytes(&unhex(IDENTITY_VERIFYING_KEY)).unwrap();
    let pk = MachinePublicKey::from_bytes(&unhex(MACHINE_PUBLIC_KEY_V2)).unwrap();
    let verified = cert.verify(&cert_expectations(&vk, &pk)).unwrap();
    assert!(cert
        .verify(&cert_expectations(
            &identity_key().verifying_key(),
            &machine_keypair().public_key()
        ))
        .is_ok());
    // A machine key read from the 0.4.0 encoding is the same key.
    assert!(cert
        .verify(&cert_expectations(&vk, &v1_machine_key()))
        .is_ok());

    assert_eq!(
        verified.identity_fingerprint().as_bytes(),
        unhex(IDENTITY_FINGERPRINT_V3_HEX).as_slice()
    );
    assert_eq!(
        cert.claimed_identity_fingerprint(),
        verified.identity_fingerprint()
    );
    assert_eq!(verified.claims(), &cert_claims());
    assert_eq!(verified.identity_id(), IDENTITY);
    assert_eq!(verified.machine_id(), MACHINE);
    assert_eq!(verified.epoch(), EPOCH);
    assert_eq!(verified.capabilities(), capabilities());
    assert_eq!(verified.serial(), CERT_SERIAL_VALUE);
    assert_eq!(verified.not_before(), CERT_NOT_BEFORE_VALUE);
    assert_eq!(verified.not_after(), CERT_NOT_AFTER_VALUE);
    assert_eq!(
        verified.machine_fingerprint().as_bytes(),
        unhex(MACHINE_FINGERPRINT_V3_HEX).as_slice()
    );
    assert_eq!(
        cert.claimed_machine_fingerprint(),
        verified.machine_fingerprint()
    );
}

#[test]
fn stored_machine_certificate_layout() {
    let bytes = unhex(MACHINE_CERTIFICATE);
    assert_eq!(bytes[0], 0x02);
    assert_eq!(bytes[CERT_IDENTITY_FP_LEN], 49u32.to_be_bytes());
    assert_eq!(bytes[CERT_IDENTITY_FP], unhex(IDENTITY_FINGERPRINT_V3_HEX));
    assert_eq!(&bytes[CERT_IDENTITY_ID], b"zid-kat-identity");
    assert_eq!(&bytes[CERT_MACHINE_ID], b"zid-kat-machine1");
    // Big-endian, like the epoch in the HKDF info (review note N1).
    assert_eq!(
        bytes[CERT_EPOCH],
        [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    );
    assert_eq!(bytes[CERT_CAPS], [0x00, 0x00, 0x00, 0x27]);
    assert_eq!(
        bytes[CERT_SERIAL],
        [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]
    );
    assert_eq!(
        bytes[CERT_NOT_BEFORE],
        [0x00, 0x00, 0x00, 0x00, 0x6b, 0x0e, 0x0e, 0x00]
    );
    assert_eq!(
        bytes[CERT_NOT_AFTER],
        [0x00, 0x00, 0x00, 0x00, 0xf4, 0x86, 0x57, 0x00]
    );
    assert_eq!(bytes[CERT_MACHINE_FP_LEN], 49u32.to_be_bytes());
    assert_eq!(bytes[CERT_MACHINE_FP], unhex(MACHINE_FINGERPRINT_V3_HEX));
    assert_eq!(
        bytes[CERT_SIGNATURE_LEN],
        (1 + ML_DSA_87_SIGNATURE_LEN as u32).to_be_bytes()
    );
    assert_eq!(bytes[CERT_SIGNATURE][0], 0x01);
    assert_eq!(CERT_SIGNATURE.end, MachineCertificate::ENCODED_LEN);

    // The signed bytes, rebuilt from the documented layout, and the
    // signature checked with ml-dsa under the literal context.
    let signed = [
        &[0x02][..],
        &lp(&unhex(IDENTITY_FINGERPRINT_V3_HEX)),
        IDENTITY.as_bytes(),
        MACHINE.as_bytes(),
        &EPOCH.to_be_bytes(),
        &capabilities().bits().to_be_bytes(),
        &CERT_SERIAL_VALUE.to_be_bytes(),
        &CERT_NOT_BEFORE_VALUE.to_be_bytes(),
        &CERT_NOT_AFTER_VALUE.to_be_bytes(),
        &lp(&unhex(MACHINE_FINGERPRINT_V3_HEX)),
    ]
    .concat();
    assert_eq!(signed, bytes[..CERT_SIGNATURE_LEN.start]);
    let vk = unhex(IDENTITY_VERIFYING_KEY);
    let sig = &bytes[CERT_SIGNATURE];
    assert!(ml_dsa_verifies(&vk[1..], CERT_CONTEXT, &signed, sig));
    assert!(!ml_dsa_verifies(&vk[1..], &[], &signed, sig));
    assert!(!ml_dsa_verifies(
        &vk[1..],
        b"zid:v3:machine:machine-cert",
        &signed,
        sig
    ));
}

#[test]
fn stored_machine_certificate_refuses_changes_and_other_keys() {
    let bytes = unhex(MACHINE_CERTIFICATE);
    let vk = identity_key().verifying_key();
    let pk = machine_keypair().public_key();
    // A verifier that would accept any claims, so that only the signature
    // is left to refuse a change.
    let lenient = CertificateExpectations {
        min_epoch: 0,
        min_serial: 0,
        required_capabilities: MachineKeyCapabilities::empty(),
        ..cert_expectations(&vk, &pk)
    };

    let mut epoch = bytes.clone();
    epoch[CERT_EPOCH.end - 1] ^= 0x01;
    let mut caps = bytes.clone();
    caps[CERT_CAPS.end - 1] = 0x2f;
    let mut machine_id = bytes.clone();
    machine_id[CERT_MACHINE_ID.start] ^= 0x01;
    let mut identity_id = bytes.clone();
    identity_id[CERT_IDENTITY_ID.start] ^= 0x01;
    let mut serial = bytes.clone();
    serial[CERT_SERIAL.end - 1] ^= 0x01;
    let mut not_before = bytes.clone();
    not_before[CERT_NOT_BEFORE.end - 1] ^= 0x01;
    let mut not_after = bytes.clone();
    not_after[CERT_NOT_AFTER.end - 1] ^= 0x01;
    for changed in [
        epoch,
        caps,
        machine_id,
        identity_id,
        serial,
        not_before,
        not_after,
    ] {
        let cert = MachineCertificate::from_bytes(&changed).unwrap();
        assert!(matches!(
            cert.verify(&lenient),
            Err(CryptoError::SignatureVerifyFailed)
        ));
    }

    let cert = MachineCertificate::from_bytes(&bytes).unwrap();
    let next_epoch =
        zid::derive_machine_keypair(&neural_key(), IDENTITY, MACHINE, EPOCH + 1, capabilities())
            .unwrap()
            .public_key();
    assert!(matches!(
        cert.verify(&cert_expectations(&vk, &next_epoch)),
        Err(CryptoError::FingerprintMismatch)
    ));
    let other_identity =
        zid::derive_identity_signing_key(&neural_key(), IdentityId::new(*b"zid-kat-other-id"))
            .unwrap()
            .verifying_key();
    assert!(matches!(
        cert.verify(&cert_expectations(&other_identity, &pk)),
        Err(CryptoError::FingerprintMismatch)
    ));
}

/// The stored certificate is authentic, so what refuses it below is the
/// verifier's expectation alone.
#[test]
fn stored_machine_certificate_is_checked_against_expectations() {
    let cert = MachineCertificate::from_bytes(&unhex(MACHINE_CERTIFICATE)).unwrap();
    let vk = identity_key().verifying_key();
    let pk = machine_keypair().public_key();
    let ok = cert_expectations(&vk, &pk);
    assert!(cert.verify(&ok).is_ok());
    let rejected = |expected: CertificateExpectations<'_>| match cert.verify(&expected) {
        Err(CryptoError::CertificateRejected(reason)) => reason,
        other => panic!("expected a rejection, got {other:?}"),
    };
    type R = CertificateRejection;

    assert_eq!(
        rejected(CertificateExpectations {
            identity_id: IdentityId::new(*b"zid-kat-other-id"),
            ..ok
        }),
        R::IdentityId
    );
    assert_eq!(
        rejected(CertificateExpectations {
            machine_id: MachineId::new(*b"zid-kat-machine2"),
            ..ok
        }),
        R::MachineId
    );
    assert_eq!(
        rejected(CertificateExpectations {
            min_epoch: EPOCH + 1,
            ..ok
        }),
        R::Epoch
    );
    assert_eq!(
        rejected(CertificateExpectations {
            min_serial: CERT_SERIAL_VALUE + 1,
            ..ok
        }),
        R::Serial
    );
    assert_eq!(
        rejected(CertificateExpectations {
            now: CERT_NOT_BEFORE_VALUE - 1,
            ..ok
        }),
        R::NotYetValid
    );
    assert_eq!(
        rejected(CertificateExpectations {
            now: CERT_NOT_AFTER_VALUE + 1,
            ..ok
        }),
        R::Expired
    );
    // The stored certificate grants 0x27; bit 0x08 is not among them.
    let missing = MachineKeyCapabilities::from_bits(0x08).unwrap();
    assert!(!capabilities().contains(missing));
    assert_eq!(
        rejected(CertificateExpectations {
            required_capabilities: missing,
            ..ok
        }),
        R::Capabilities
    );

    // The ends of the validity are inside it.
    for now in [CERT_NOT_BEFORE_VALUE, CERT_NOT_AFTER_VALUE] {
        assert!(cert.verify(&CertificateExpectations { now, ..ok }).is_ok());
    }
}

/// The version 1 certificate of ZID 0.5.0 to 0.7.1 (no serial, no
/// validity, verified without expectations) is refused, and its signature
/// does not carry over to a version 2 certificate with the same fields.
#[test]
fn stored_version_1_certificate_is_refused() {
    let v1 = unhex(MACHINE_CERTIFICATE_V1);
    assert_eq!(v1.len(), CERT_V1_LEN);
    assert_eq!(v1[0], 0x01);
    assert!(matches!(
        MachineCertificate::from_bytes(&v1),
        Err(CryptoError::UnknownAlgorithm {
            kind: "machine certificate version",
            id: 1
        })
    ));
    // It is a genuine version 1 certificate of the same keys.
    let vk = unhex(IDENTITY_VERIFYING_KEY);
    let (signed_v1, rest) = v1.split_at(CERT_V1_SIGNATURE_LEN.start);
    let signature = &rest[CERT_V1_SIGNATURE_LEN.len()..];
    assert!(ml_dsa_verifies(
        &vk[1..],
        CERT_CONTEXT,
        signed_v1,
        signature
    ));

    // Its fields and signature in a version 2 encoding, with any serial
    // and validity: decodes, and fails on the signature.
    let v2 = unhex(MACHINE_CERTIFICATE);
    for added in [&v2[CERT_SERIAL.start..CERT_NOT_AFTER.end], &[0u8; 24][..]] {
        let moved = [
            &[0x02][..],
            &v1[1..CERT_SERIAL.start],
            added,
            &v1[CERT_SERIAL.start..],
        ]
        .concat();
        let cert = MachineCertificate::from_bytes(&moved).unwrap();
        let vk = identity_key().verifying_key();
        let pk = machine_keypair().public_key();
        assert!(matches!(
            cert.verify(&cert_expectations(&vk, &pk)),
            Err(CryptoError::SignatureVerifyFailed)
        ));
    }
}

// ---------------------------------------------------------------------------
// HPKE envelopes
// ---------------------------------------------------------------------------

/// Byte offsets of the fixed fields of a [`SignedEnvelope`].
const SIGNED_ID: core::ops::Range<usize> = 1..17;
const SIGNED_ENC: core::ops::Range<usize> = 17..1585;
const SIGNED_SIGNATURE: core::ops::Range<usize> = 1585..6213;
const SIGNED_CIPHERTEXT: usize = 6213;

#[test]
fn stored_sealed_envelope_opens() {
    let bytes = unhex(SEALED_ENVELOPE);
    assert_eq!(bytes[0], 0x02);
    assert_eq!(
        bytes.len(),
        1 + ML_KEM_1024_CIPHERTEXT_LEN + MACHINE_MESSAGE.len() + 16
    );
    let envelope = SealedEnvelope::from_bytes(&bytes).unwrap();
    assert_eq!(envelope.to_bytes(), bytes);
    assert_eq!(envelope.enc().ciphertext(), &bytes[1..1569]);
    assert_eq!(envelope.ciphertext(), &bytes[1569..]);

    let machine = machine_keypair();
    let plaintext = machine.open(HPKE_CONTEXT, HPKE_AAD, &envelope).unwrap();
    assert_eq!(plaintext.as_slice(), MACHINE_MESSAGE);

    let failed = |r: Result<_, CryptoError>| matches!(r, Err(CryptoError::DecryptionFailed));
    assert!(failed(machine.open(b"zid-kat:other", HPKE_AAD, &envelope)));
    assert!(failed(machine.open(HPKE_CONTEXT, b"", &envelope)));
    assert!(failed(next_machine_keypair().open(
        HPKE_CONTEXT,
        HPKE_AAD,
        &envelope
    )));
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 0x01;
    assert!(failed(machine.open(
        HPKE_CONTEXT,
        HPKE_AAD,
        &SealedEnvelope::from_bytes(&changed).unwrap()
    )));
    // As version 1 it is refused outright.
    changed[0] = 0x01;
    assert!(matches!(
        SealedEnvelope::from_bytes(&changed),
        Err(CryptoError::UnknownAlgorithm { id: 1, .. })
    ));
}

#[test]
fn stored_signed_envelope_opens() {
    let bytes = unhex(SIGNED_ENVELOPE);
    assert_eq!(bytes[0], 0x01);
    assert_eq!(
        bytes.len(),
        SignedEnvelope::MIN_ENCODED_LEN + MACHINE_MESSAGE.len()
    );
    let envelope = SignedEnvelope::from_bytes(&bytes).unwrap();
    assert_eq!(envelope.to_bytes(), bytes);
    assert_eq!(envelope.message_id(), &bytes[SIGNED_ID]);

    let sender = machine_keypair().public_key();
    let recipient = next_machine_keypair();
    let opened = recipient
        .open_signed(&sender, HPKE_CONTEXT, HPKE_AAD, &envelope)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), MACHINE_MESSAGE);
    assert_eq!(opened.message_id, bytes[SIGNED_ID]);

    // Against the stored sender key too.
    let stored_sender = MachinePublicKey::from_bytes(&unhex(MACHINE_PUBLIC_KEY_V2)).unwrap();
    assert!(recipient
        .open_signed(&stored_sender, HPKE_CONTEXT, HPKE_AAD, &envelope)
        .is_ok());
}

#[test]
fn stored_signed_envelope_layout() {
    let bytes = unhex(SIGNED_ENVELOPE);
    assert_eq!(bytes[SIGNED_SIGNATURE][0], 0x01);
    assert_eq!(SIGNED_SIGNATURE.len(), 1 + ML_DSA_87_SIGNATURE_LEN);
    assert_eq!(SIGNED_ENC.len(), ML_KEM_1024_CIPHERTEXT_LEN);
    assert_eq!(SignedEnvelope::MIN_ENCODED_LEN, SIGNED_CIPHERTEXT + 16);
    assert_eq!(SIGNED_ENVELOPE_VERSION, 1);
    assert_eq!(MESSAGE_ID_LEN, 16);

    // The signed message, rebuilt from the documented layout, and the
    // signature checked with ml-dsa under the literal context.
    let recipient_fingerprint = next_machine_keypair().public_key().fingerprint();
    let signed = [
        &lp(&[0x01])[..],
        &lp(&bytes[SIGNED_ID]),
        &lp(&unhex(MACHINE_FINGERPRINT_V3_HEX)),
        &lp(recipient_fingerprint.as_bytes()),
        &lp(HPKE_CONTEXT),
        &lp(HPKE_AAD),
        &lp(&bytes[SIGNED_ENC]),
        &lp(&bytes[SIGNED_CIPHERTEXT..]),
    ]
    .concat();
    let mpk = unhex(MACHINE_PUBLIC_KEY_V2);
    let sig = &bytes[SIGNED_SIGNATURE];
    assert!(ml_dsa_verifies(
        &mpk[MPK2_DSA],
        b"zid:v3:machine:hpke-envelope",
        &signed,
        sig
    ));
    assert!(!ml_dsa_verifies(&mpk[MPK2_DSA], &[], &signed, sig));
    assert!(!ml_dsa_verifies(
        &mpk[MPK2_DSA],
        b"zid:v3:identity:hpke-envelope",
        &signed,
        sig
    ));
}

#[test]
fn stored_signed_envelope_refuses_changes_and_other_keys() {
    let bytes = unhex(SIGNED_ENVELOPE);
    let sender = machine_keypair().public_key();
    let recipient = next_machine_keypair();
    let envelope = SignedEnvelope::from_bytes(&bytes).unwrap();
    let failed = |r: Result<zid::OpenedEnvelope, CryptoError>| {
        matches!(r, Err(CryptoError::SignatureVerifyFailed))
    };

    for at in [
        SIGNED_ID.start,
        SIGNED_ENC.start,
        SIGNED_CIPHERTEXT,
        bytes.len() - 1,
    ] {
        let mut changed = bytes.clone();
        changed[at] ^= 0x01;
        let changed = SignedEnvelope::from_bytes(&changed).unwrap();
        assert!(
            failed(recipient.open_signed(&sender, HPKE_CONTEXT, HPKE_AAD, &changed)),
            "byte {at}"
        );
    }
    assert!(failed(recipient.open_signed(
        &sender,
        b"zid-kat:other",
        HPKE_AAD,
        &envelope
    )));
    assert!(failed(recipient.open_signed(
        &sender,
        HPKE_CONTEXT,
        b"",
        &envelope
    )));
    // The recipient is not the sender, and the sender is not the recipient.
    assert!(failed(recipient.open_signed(
        &recipient.public_key(),
        HPKE_CONTEXT,
        HPKE_AAD,
        &envelope
    )));
    assert!(failed(machine_keypair().open_signed(
        &sender,
        HPKE_CONTEXT,
        HPKE_AAD,
        &envelope
    )));
}

// ---------------------------------------------------------------------------
// Shamir shares
// ---------------------------------------------------------------------------

#[cfg(feature = "shamir")]
mod shamir {
    use super::*;
    use zid::testkit::shamir_share_from_point;
    use zid::ShamirShare;

    /// A 2-of-3 split of the root key, made once by ZID 0.4.0 with
    /// `shamir_split`: `index ‖ y (32) ‖ x`, no checksum. Refused since
    /// 0.9.0, and kept unchanged: the points in it still pin the
    /// recovery.
    const SHARES_0_4_0_HEX: [&str; 3] = [
        "017bd8990b72b9f5ce1965f7a837cea72be50a693e679db834e44763fa16eb402426",
        "02e4a452c96cada3c38be6a3c97437a8646d5b15b4cdc7cda960c3af01183ba8863b",
        "03a2f8e6ea9dfa86e1ef865155e0695d344dfa4943e526063884279f880b2df2dffb",
    ];

    /// The same three points as shares of today's encoding,
    /// `0x01 ‖ x ‖ y ‖ checksum`, computed for ZID 0.9.0 outside ZID
    /// (Python `hashlib`) from the 0.4.0 shares above.
    const SHARES_HEX: [&str; 3] = [
        "01267bd8990b72b9f5ce1965f7a837cea72be50a693e679db834e44763fa16eb40249d64c4f6",
        "013be4a452c96cada3c38be6a3c97437a8646d5b15b4cdc7cda960c3af01183ba886ad3b6b5f",
        "01fba2f8e6ea9dfa86e1ef865155e0695d344dfa4943e526063884279f880b2df2dffa3bd2df",
    ];

    /// The x-coordinates of the stored shares. A 0.4.0 share's index was
    /// a label; today a share's index is its x.
    const SHARE_XS: [u8; 3] = [0x26, 0x3b, 0xfb];

    fn shares() -> Vec<ShamirShare> {
        SHARES_HEX.iter().map(|h| share(h)).collect()
    }

    fn share(hex: &str) -> ShamirShare {
        ShamirShare::from_hex(hex).unwrap()
    }

    /// `(x, y)` of a 0.4.0 share, read by offset.
    fn point_0_4_0(hex: &str) -> (u8, [u8; 32]) {
        let raw = unhex(hex);
        assert_eq!(raw.len(), 34);
        (raw[33], raw[1..33].try_into().unwrap())
    }

    /// The share checksum from its documented construction: the first 4
    /// bytes of `SHA-512("zid:shamir-share:v1" ‖ 0x01 ‖ x ‖ y)`.
    fn checksum(x: u8, y: &[u8; 32]) -> [u8; 4] {
        let digest = Sha512::new()
            .chain_update(b"zid:shamir-share:v1")
            .chain_update([1, x])
            .chain_update(y)
            .finalize();
        digest[..4].try_into().unwrap()
    }

    #[test]
    fn stored_shares_recombine_to_the_root_key() {
        let all = shares();
        let root = unhex32(NEURAL_KEY_HEX);
        for (i, share) in all.iter().enumerate() {
            assert_eq!(share.index(), SHARE_XS[i]);
            assert_eq!(*share.to_hex(), SHARES_HEX[i]);
        }
        for pair in [[0, 1], [0, 2], [1, 2]] {
            let subset = [share(SHARES_HEX[pair[0]]), share(SHARES_HEX[pair[1]])];
            assert_eq!(*zid::shamir_combine(&subset).unwrap(), root);
        }
        assert_eq!(*zid::shamir_combine(&all).unwrap(), root);
    }

    /// The stored shares are the 0.4.0 points in today's encoding, with
    /// the checksum recomputed here, and ZID encodes those points the
    /// same way.
    #[test]
    fn stored_shares_are_the_0_4_0_points() {
        for (i, old) in SHARES_0_4_0_HEX.iter().enumerate() {
            let (x, y) = point_0_4_0(old);
            assert_eq!(x, SHARE_XS[i]);
            let mut expected = vec![1, x];
            expected.extend_from_slice(&y);
            expected.extend_from_slice(&checksum(x, &y));
            assert_eq!(unhex(SHARES_HEX[i]), expected);
            let made = shamir_share_from_point(x, &y).unwrap();
            assert_eq!(*made.to_bytes(), expected);
        }
    }

    /// ZID 0.4.0 shares are refused since 0.9.0, as hex and as bytes.
    #[test]
    fn stored_0_4_0_shares_are_refused() {
        for old in SHARES_0_4_0_HEX {
            assert!(matches!(
                ShamirShare::from_hex(old),
                Err(CryptoError::ShamirRecoveryFailed(_))
            ));
            assert!(matches!(
                ShamirShare::from_bytes(&unhex(old)),
                Err(CryptoError::ShamirRecoveryFailed(_))
            ));
        }
    }

    /// The stored shares recover the pinned identity, checked
    /// against its fingerprint. The version 2 fingerprint that 0.4.0
    /// stored with them does not decode, so it cannot be the expected
    /// identity.
    #[test]
    fn stored_shares_give_the_pinned_keys() {
        let all = shares();
        let v3 = Fingerprint::from_bytes(&unhex(IDENTITY_FINGERPRINT_V3_HEX)).unwrap();
        assert!(Fingerprint::from_bytes(&unhex(IDENTITY_FINGERPRINT_V2_HEX)).is_err());
        let info = zid::verify_shares(&all[1..], IDENTITY, &v3).unwrap();
        assert_eq!(info.fingerprint, v3);
        assert_eq!(info.verifying_key.to_bytes(), unhex(IDENTITY_VERIFYING_KEY));
        let unchecked = zid::identity_from_shares(&all[..2], IDENTITY).unwrap();
        assert_eq!(unchecked.fingerprint, v3);

        let kp = zid::derive_machine_keypair_from_shares(
            &all[..2],
            IDENTITY,
            &v3,
            MACHINE,
            EPOCH,
            capabilities(),
        )
        .unwrap();
        assert_eq!(
            v1_layout(&kp.public_key(), kp.capabilities(), kp.epoch()),
            unhex(MACHINE_PUBLIC_KEY)
        );
        assert_eq!(kp.public_key().to_bytes(), unhex(MACHINE_PUBLIC_KEY_V2));

        let ctx = identity_ctx(KNOWN_ANSWER_PURPOSE);
        let sig = zid::sign_with_shares(&all[..2], IDENTITY, &v3, &ctx, b"m").unwrap();
        let vk = IdentityVerifyingKey::from_bytes(&unhex(IDENTITY_VERIFYING_KEY)).unwrap();
        assert!(vk.verify(&ctx, b"m", &sig).is_ok());
    }

    /// Any other expected identity is refused: another identity id's fingerprint,
    /// the machine fingerprint, and the pinned fingerprint with the shares of a different
    /// identity id.
    #[test]
    fn stored_shares_refuse_other_expected_identities() {
        let all = shares();
        let other_id = IdentityId::new(*b"zid-kat-other-id");
        let other = zid::derive_identity_signing_key(&neural_key(), other_id).unwrap();
        let machine = Fingerprint::from_bytes(&unhex(MACHINE_FINGERPRINT_V3_HEX)).unwrap();
        for wrong in [other.fingerprint(), machine] {
            assert!(matches!(
                zid::verify_shares(&all, IDENTITY, &wrong),
                Err(CryptoError::FingerprintMismatch)
            ));
        }
        let pinned = Fingerprint::from_bytes(&unhex(IDENTITY_FINGERPRINT_V3_HEX)).unwrap();
        assert!(matches!(
            zid::verify_shares(&all, other_id, &pinned),
            Err(CryptoError::FingerprintMismatch)
        ));
    }

    /// A certificate issued from the stored shares verifies and, apart from
    /// its hedged signature, is the stored certificate byte for byte.
    #[test]
    fn stored_shares_issue_the_pinned_certificate() {
        let all = shares();
        let expected = Fingerprint::from_bytes(&unhex(IDENTITY_FINGERPRINT_V3_HEX)).unwrap();
        let pk = MachinePublicKey::from_bytes(&unhex(MACHINE_PUBLIC_KEY_V2)).unwrap();
        let cert =
            zid::issue_machine_certificate_with_shares(&all[1..], &expected, &pk, &cert_claims())
                .unwrap();
        let vk = IdentityVerifyingKey::from_bytes(&unhex(IDENTITY_VERIFYING_KEY)).unwrap();
        assert!(cert.verify(&cert_expectations(&vk, &pk)).is_ok());
        let bytes = cert.to_bytes();
        let stored = unhex(MACHINE_CERTIFICATE);
        assert_eq!(bytes.len(), stored.len());
        assert_eq!(
            bytes[..CERT_SIGNATURE_LEN.end],
            stored[..CERT_SIGNATURE_LEN.end]
        );
    }
}

// ---------------------------------------------------------------------------
// Wire constants
// ---------------------------------------------------------------------------

#[test]
fn wire_constants() {
    assert_eq!(SignatureAlgorithm::MlDsa87.id(), 1);
    assert_eq!(KemAlgorithm::MlKem1024.id(), 1);
    assert_eq!(MACHINE_PUBLIC_KEY_VERSION, 2);
    assert_eq!(MACHINE_CERTIFICATE_VERSION, 2);
    assert_eq!(MACHINE_CERTIFICATE_PURPOSE, "machine-cert");
    assert_eq!(FINGERPRINT_VERSION, 3);
    assert_eq!(Fingerprint::LEN, 49);
    assert_eq!(SIGNING_CONTEXT_PREFIX, "zid:v3:");
    assert_eq!(MAX_SIGNING_CONTEXT_LEN, 255);
    assert_eq!(KEM_DERIVE_KEY_LABEL, "zid:v3:kem-derive-key");
    assert_eq!((MIN_DERIVED_KEY_LEN, MAX_DERIVED_KEY_LEN), (32, 64));

    assert_eq!(ML_DSA_87_SIGNATURE_LEN, 4627);
    assert_eq!(ML_DSA_87_VERIFYING_KEY_LEN, 2592);
    assert_eq!(ML_KEM_1024_CIPHERTEXT_LEN, 1568);
    assert_eq!(ML_KEM_1024_ENCAPSULATION_KEY_LEN, 1568);
    assert_eq!(SignatureAlgorithm::MlDsa87.signature_len(), 4627);
    assert_eq!(SignatureAlgorithm::MlDsa87.verifying_key_len(), 2592);
    assert_eq!(KemAlgorithm::MlKem1024.ciphertext_len(), 1568);
    assert_eq!(KemAlgorithm::MlKem1024.encapsulation_key_len(), 1568);
    assert_eq!(IdentityVerifyingKey::ENCODED_LEN, 2593);
    assert_eq!(MachinePublicKey::ENCODED_LEN, 4171);
    assert_eq!(MachineCertificate::ENCODED_LEN, 4807);
}

#[test]
fn capability_bits() {
    type C = MachineKeyCapabilities;
    let cases = [
        (C::AUTHENTICATE, 0x01, "AUTHENTICATE"),
        (C::SIGN, 0x02, "SIGN"),
        (C::ENCRYPT, 0x04, "ENCRYPT"),
        (C::SVK_UNWRAP, 0x08, "SVK_UNWRAP"),
        (C::MLS_MESSAGING, 0x10, "MLS_MESSAGING"),
        (C::VAULT_OPERATIONS, 0x20, "VAULT_OPERATIONS"),
        (C::STORE, 0x40, "STORE"),
        (C::FETCH, 0x80, "FETCH"),
    ];
    for (flag, bits, name) in cases {
        assert_eq!(flag.bits(), bits);
        assert_eq!(flag.to_string_vec(), vec![name]);
    }
    assert_eq!(C::FULL_DEVICE.bits(), 0xff);
    assert_eq!(C::SERVICE_MACHINE.bits(), 0x23);
    assert_eq!(C::LIMITED_DEVICE.bits(), 0x13);
    assert_eq!(C::all().bits(), 0xff);
    assert_eq!(
        C::FULL_DEVICE.to_string_vec(),
        cases.map(|(_, _, name)| name).to_vec()
    );
}

// ---------------------------------------------------------------------------
// Strict decoding
// ---------------------------------------------------------------------------

/// Every tag other than 1 is unknown, for every tagged encoding.
#[test]
fn decoders_reject_unknown_tags() {
    let vectors = [
        unhex(IDENTITY_SIGNATURE),
        unhex(IDENTITY_VERIFYING_KEY),
        unhex(ENCAP_BUNDLE),
    ];
    for tag in (0..=u8::MAX).filter(|&t| t != 1) {
        let retag = |v: &[u8]| {
            let mut v = v.to_vec();
            v[0] = tag;
            v
        };
        let unknown = |r: Result<(), CryptoError>| {
            assert!(
                matches!(r, Err(CryptoError::UnknownAlgorithm { id, .. }) if id == tag),
                "tag {tag}: {r:?}"
            );
        };
        unknown(Signature::from_bytes(&retag(&vectors[0])).map(drop));
        unknown(IdentityVerifyingKey::from_bytes(&retag(&vectors[1])).map(drop));
        unknown(EncapBundle::from_bytes(&retag(&vectors[2])).map(drop));
    }
}

/// The version 3 formats: every version byte but their own is unknown,
/// and so is every algorithm id inside the machine public key but 1.
#[test]
fn versioned_decoders_reject_unknown_versions() {
    let mpk = unhex(MACHINE_PUBLIC_KEY_V2);
    let cert = unhex(MACHINE_CERTIFICATE);
    for tag in 0..=u8::MAX {
        let retag = |v: &[u8], at: usize| {
            let mut v = v.to_vec();
            v[at] = tag;
            v
        };
        let unknown = |r: Result<(), CryptoError>| {
            assert!(
                matches!(r, Err(CryptoError::UnknownAlgorithm { id, .. }) if id == tag),
                "tag {tag}: {r:?}"
            );
        };
        if tag != 2 {
            unknown(MachinePublicKey::from_bytes(&retag(&mpk, 0)).map(drop));
            // Version 1 of the certificate included.
            unknown(MachineCertificate::from_bytes(&retag(&cert, 0)).map(drop));
        }
        if tag != 1 {
            unknown(MachinePublicKey::from_bytes(&retag(&mpk, 1)).map(drop));
            unknown(MachinePublicKey::from_bytes(&retag(&mpk, MPK2_KEM_ALG)).map(drop));
        }
        if tag != 3 {
            // The version byte of a fingerprint inside the certificate.
            unknown(
                MachineCertificate::from_bytes(&retag(&cert, CERT_IDENTITY_FP.start)).map(drop),
            );
            unknown(MachineCertificate::from_bytes(&retag(&cert, CERT_MACHINE_FP.start)).map(drop));
        }
    }
}

#[test]
fn length_prefixes_must_match_the_algorithm() {
    let mpk = unhex(MACHINE_PUBLIC_KEY_V2);
    let cert = unhex(MACHINE_CERTIFICATE);
    for at in [
        MPK2_DSA_LEN.start,
        MPK2_DSA_LEN.end - 1,
        MPK2_KEM_LEN.end - 1,
    ] {
        let mut bad = mpk.clone();
        bad[at] ^= 0x01;
        assert!(matches!(
            MachinePublicKey::from_bytes(&bad),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }
    for at in [
        CERT_IDENTITY_FP_LEN.end - 1,
        CERT_MACHINE_FP_LEN.end - 1,
        CERT_SIGNATURE_LEN.end - 1,
    ] {
        let mut bad = cert.clone();
        bad[at] ^= 0x01;
        assert!(matches!(
            MachineCertificate::from_bytes(&bad),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }
}

#[test]
fn signature_rejects_bad_lengths() {
    let bytes = unhex(IDENTITY_SIGNATURE);
    let n = bytes.len();
    assert_invalid_length(Signature::from_bytes(&[]), n, 0);
    assert_invalid_length(Signature::from_bytes(&bytes[..1]), n, 1);
    assert_invalid_length(Signature::from_bytes(&bytes[..n - 1]), n, n - 1);
    let mut long = bytes.clone();
    long.push(0);
    assert_invalid_length(Signature::from_bytes(&long), n, n + 1);
}

#[test]
fn signature_rejects_malformed_hints() {
    // The last byte is the final hint count, which may not exceed omega (75).
    let mut bytes = unhex(IDENTITY_SIGNATURE);
    let last = bytes.len() - 1;
    bytes[last] = 0xff;
    assert!(matches!(
        Signature::from_bytes(&bytes),
        Err(CryptoError::InvalidEncoding(_))
    ));
}

#[test]
fn identity_verifying_key_rejects_bad_lengths() {
    let bytes = unhex(IDENTITY_VERIFYING_KEY);
    let n = bytes.len();
    assert_invalid_length(IdentityVerifyingKey::from_bytes(&[]), n, 0);
    assert_invalid_length(IdentityVerifyingKey::from_bytes(&bytes[..1]), n, 1);
    assert_invalid_length(IdentityVerifyingKey::from_bytes(&bytes[..n - 1]), n, n - 1);
    let mut long = bytes.clone();
    long.push(0);
    assert_invalid_length(IdentityVerifyingKey::from_bytes(&long), n, n + 1);
}

#[test]
fn encap_bundle_rejects_bad_lengths() {
    let bytes = unhex(ENCAP_BUNDLE);
    let n = bytes.len();
    assert_invalid_length(EncapBundle::from_bytes(&[]), n, 0);
    assert_invalid_length(EncapBundle::from_bytes(&bytes[..1]), n, 1);
    assert_invalid_length(EncapBundle::from_bytes(&bytes[..n - 1]), n, n - 1);
    let mut long = bytes.clone();
    long.push(0);
    assert_invalid_length(EncapBundle::from_bytes(&long), n, n + 1);
    assert_invalid_length(
        EncapBundle::new(KemAlgorithm::MlKem1024, bytes[1..n - 1].to_vec()),
        n - 1,
        n - 2,
    );
}

#[test]
fn machine_public_key_v2_and_certificate_reject_bad_lengths() {
    let bytes = unhex(MACHINE_PUBLIC_KEY_V2);
    let n = bytes.len();
    assert_invalid_length(MachinePublicKey::from_bytes(&[]), n, 0);
    assert_invalid_length(MachinePublicKey::from_bytes(&bytes[..1]), n, 1);
    assert_invalid_length(MachinePublicKey::from_bytes(&bytes[..n - 1]), n, n - 1);
    let mut long = bytes.clone();
    long.push(0);
    assert_invalid_length(MachinePublicKey::from_bytes(&long), n, n + 1);

    let bytes = unhex(MACHINE_CERTIFICATE);
    let n = bytes.len();
    assert_invalid_length(MachineCertificate::from_bytes(&[]), n, 0);
    assert_invalid_length(MachineCertificate::from_bytes(&bytes[..1]), n, 1);
    assert_invalid_length(MachineCertificate::from_bytes(&bytes[..n - 1]), n, n - 1);
    let mut long = bytes.clone();
    long.push(0);
    assert_invalid_length(MachineCertificate::from_bytes(&long), n, n + 1);
}

#[test]
fn certificate_rejects_unknown_capability_bits() {
    let cert = unhex(MACHINE_CERTIFICATE);
    for bit in 8..32 {
        let caps = 0x27u32 | (1 << bit);
        let mut bad = cert.clone();
        bad[CERT_CAPS].copy_from_slice(&caps.to_be_bytes());
        assert!(
            matches!(
                MachineCertificate::from_bytes(&bad),
                Err(CryptoError::InvalidEncoding(_))
            ),
            "certificate capability bit {bit} accepted"
        );
    }
}

#[test]
fn machine_public_key_rejects_non_canonical_kem_key() {
    // First 12-bit ML-KEM coefficient set to 0xfff, which is not below q.
    let mut bytes = unhex(MACHINE_PUBLIC_KEY_V2);
    bytes[MPK2_KEM.start] = 0xff;
    bytes[MPK2_KEM.start + 1] |= 0x0f;
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes),
        Err(CryptoError::InvalidEncoding(_))
    ));
}
