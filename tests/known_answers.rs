//! Known-answer tests: pin zid's deterministic outputs to fixed bytes.
//!
//! Every other test compares the code with itself, so a changed HKDF label,
//! hash, seed length, byte order, fingerprint label or DID encoding would
//! still pass while silently changing every user's keys. These tests compare
//! with bytes recorded once instead.
//!
//! How the expected values were produced: a one-off generator (not kept) ran
//! zid 0.4.0, whose `src/` is identical to the-grid's `crates/zid` at commit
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
//! Added for zid 0.5.0 (signing contexts and the shared-secret KDF, review
//! proposals 13 and 14), recorded once in the same way from the 0.5.0 code
//! with the same inputs; no earlier value was changed:
//!
//! - Signatures under the contexts `zid:v3:identity:known-answer` and
//!   `zid:v3:machine:known-answer`, over the same two messages
//!   (`tests/vectors/*_signature_ctx.hex`). The 0.4.0 signatures, made with
//!   an empty context, are kept and must keep verifying through
//!   `verify_legacy`.
//! - `SharedSecret::derive_key::<32>` with purpose `known-answer` for the
//!   fixed ciphertext, also recomputed independently from the documented
//!   info layout.
//!
//! A mismatch here is a compatibility break: existing keys, DIDs, stored
//! signatures or ciphertexts would no longer match. Fix the code, or add a
//! new derivation version on purpose and keep the old one. Never just
//! regenerate the vectors to make the test pass.

use hkdf::Hkdf;
use sha2::Sha512;
use sha3::{Digest, Sha3_256};
use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::IdentityId;
use zid::{
    CryptoError, EncapBundle, Fingerprint, IdentitySigningKey, IdentityVerifyingKey, KemAlgorithm,
    MachineId, MachineKeyCapabilities, MachineKeyPair, MachinePublicKey, NeuralKey, Signature,
    SignatureAlgorithm, SigningContext, DID_PREFIX, KEM_DERIVE_KEY_LABEL,
    MACHINE_PUBLIC_KEY_VERSION, MAX_DERIVED_KEY_LEN, MAX_SIGNING_CONTEXT_LEN, MIN_DERIVED_KEY_LEN,
    ML_DSA_87_SIGNATURE_LEN, ML_DSA_87_VERIFYING_KEY_LEN, ML_KEM_1024_CIPHERTEXT_LEN,
    ML_KEM_1024_ENCAPSULATION_KEY_LEN, SIGNING_CONTEXT_PREFIX,
};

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

const IDENTITY_FINGERPRINT_HEX: &str =
    "9cc9778502fa8ec643eb7beae6f17c3f357f3d58a5092c5c69abb95c7065c1f3";
const IDENTITY_DID: &str = "did:zid:BZ2nC9N8C3UWwT27YbhiyMPhMspdcDWQhz3jwbX5UioC";
const MACHINE_FINGERPRINT_HEX: &str =
    "c9f4833fc047c30207573ca744d4857748e8ac7919871d7a2dc5a53bb0b023a0";
const MACHINE_DID: &str = "did:zid:EbMCLi7RiuNUgY5ZmnF6pa9wJz5wXJ9CscwQr51P7Gb1";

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

/// Byte offsets of the [`MachinePublicKey`] fields.
const MPK_DSA: core::ops::Range<usize> = 1..2593;
const MPK_KEM: core::ops::Range<usize> = 2593..4161;
const MPK_CAPS: core::ops::Range<usize> = 4161..4165;
const MPK_EPOCH: core::ops::Range<usize> = 4165..4173;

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

fn hkdf_sha512<const N: usize>(ikm: &[u8], info_parts: &[&[u8]]) -> [u8; N] {
    let mut out = [0u8; N];
    Hkdf::<Sha512>::new(None, ikm)
        .expand(&info_parts.concat(), &mut out)
        .unwrap();
    out
}

/// `SHA3-256("zid:fingerprint:v2" || 0x01 || vk)`, as documented.
fn independent_fingerprint(ml_dsa_vk: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"zid:fingerprint:v2");
    h.update([0x01]);
    h.update(ml_dsa_vk);
    h.finalize().into()
}

fn independent_did(fingerprint: &[u8; 32]) -> String {
    format!("did:zid:{}", bs58::encode(fingerprint).into_string())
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

#[test]
fn identity_fingerprint_and_did() {
    let sk = identity_key();
    let vk = sk.verifying_key();
    let fingerprint = unhex32(IDENTITY_FINGERPRINT_HEX);
    assert_eq!(vk.fingerprint().as_bytes(), &fingerprint);
    assert_eq!(sk.fingerprint().as_bytes(), &fingerprint);
    assert_eq!(vk.did(), IDENTITY_DID);
    assert_eq!(sk.did(), IDENTITY_DID);
    assert_eq!(vk.fingerprint().to_string(), IDENTITY_DID);

    let vk_bytes = unhex(IDENTITY_VERIFYING_KEY);
    assert_eq!(independent_fingerprint(&vk_bytes[1..]), fingerprint);
    assert_eq!(independent_did(&fingerprint), IDENTITY_DID);

    assert_eq!(
        Fingerprint::from_did(IDENTITY_DID).unwrap().as_bytes(),
        &fingerprint
    );
    assert!(vk.matches_did(IDENTITY_DID).is_ok());
    assert!(matches!(
        vk.matches_did(MACHINE_DID),
        Err(CryptoError::FingerprintMismatch)
    ));
}

// ---------------------------------------------------------------------------
// Machine key
// ---------------------------------------------------------------------------

#[test]
fn machine_public_key_bytes() {
    let expected = unhex(MACHINE_PUBLIC_KEY);
    assert_eq!(expected.len(), MachinePublicKey::ENCODED_LEN);
    let pk = machine_keypair().public_key();
    assert_eq!(pk.to_bytes(), expected);

    let via_testkit = derive_machine_keypair_from_seed(
        &unhex32(NEURAL_KEY_HEX),
        IDENTITY,
        MACHINE,
        EPOCH,
        capabilities(),
    )
    .unwrap();
    assert_eq!(via_testkit.public_key().to_bytes(), expected);

    let decoded = MachinePublicKey::from_bytes(&expected).unwrap();
    assert_eq!(decoded, pk);
    assert_eq!(decoded.epoch(), EPOCH);
    assert_eq!(decoded.capabilities(), capabilities());
}

#[test]
fn machine_public_key_layout() {
    let bytes = unhex(MACHINE_PUBLIC_KEY);
    let pk = MachinePublicKey::from_bytes(&bytes).unwrap();
    assert_eq!(bytes[0], 0x01);
    assert_eq!(pk.ml_dsa_bytes(), bytes[MPK_DSA]);
    assert_eq!(pk.ml_kem_bytes(), bytes[MPK_KEM]);
    assert_eq!(bytes[MPK_CAPS], [0x27, 0x00, 0x00, 0x00]);
    assert_eq!(
        bytes[MPK_EPOCH],
        [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
    );
    assert_eq!(MPK_EPOCH.end, MachinePublicKey::ENCODED_LEN);
}

#[test]
fn machine_fingerprint_and_did() {
    let pk = machine_keypair().public_key();
    let fingerprint = unhex32(MACHINE_FINGERPRINT_HEX);
    assert_eq!(pk.fingerprint().as_bytes(), &fingerprint);
    assert_eq!(pk.did(), MACHINE_DID);

    let bytes = unhex(MACHINE_PUBLIC_KEY);
    assert_eq!(independent_fingerprint(&bytes[MPK_DSA]), fingerprint);
    assert_eq!(independent_did(&fingerprint), MACHINE_DID);
    // The same ML-DSA key, tagged as an identity key, has the same v2 DID.
    let as_identity =
        IdentityVerifyingKey::from_bytes(&[&[0x01][..], &bytes[MPK_DSA]].concat()).unwrap();
    assert_eq!(as_identity.fingerprint().as_bytes(), &fingerprint);
    assert!(as_identity.matches_did(MACHINE_DID).is_ok());

    // The fingerprint covers only the ML-DSA key, not caps or epoch.
    let other_caps = zid::derive_machine_keypair(
        &neural_key(),
        IDENTITY,
        MACHINE,
        EPOCH,
        MachineKeyCapabilities::SIGN,
    )
    .unwrap();
    assert_eq!(other_caps.public_key().did(), MACHINE_DID);
}

// ---------------------------------------------------------------------------
// Fingerprints and DIDs without any key
// ---------------------------------------------------------------------------

#[test]
fn fixed_fingerprint_dids() {
    let mut sequential = [0u8; 32];
    for (i, b) in sequential.iter_mut().enumerate() {
        *b = i as u8;
    }
    let cases: [([u8; 32], &str); 3] = [
        ([0x00; 32], "did:zid:11111111111111111111111111111111"),
        (
            sequential,
            "did:zid:1thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE",
        ),
        (
            [0xff; 32],
            "did:zid:JEKNVnkbo3jma5nREBBJCDoXFVeKkD56V3xKrvRmWxFG",
        ),
    ];
    for (bytes, did) in cases {
        let fp = Fingerprint::from_bytes(bytes);
        assert_eq!(fp.to_did(), did);
        assert_eq!(Fingerprint::from_did(did).unwrap().as_bytes(), &bytes);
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
    let pk = MachinePublicKey::from_bytes(&unhex(MACHINE_PUBLIC_KEY)).unwrap();
    let secret = machine_keypair().decapsulate(&bundle).unwrap();
    let key = secret
        .derive_key::<32>(KNOWN_ANSWER_PURPOSE, &pk, &bundle)
        .unwrap();
    assert_eq!(*key, unhex32(DERIVED_KEY_HEX));
}

/// The derived key from the documented construction: HKDF-SHA-512, no
/// salt, IKM the shared secret, info of u32 big-endian length-prefixed
/// fields (label, purpose, recipient keys, bundle) and then the output
/// length as u32 big-endian.
#[test]
fn derived_key_matches_the_documented_construction() {
    fn lp(bytes: &[u8]) -> Vec<u8> {
        [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
    }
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

#[test]
fn stored_identity_signature_verifies() {
    let bytes = unhex(IDENTITY_SIGNATURE);
    assert_eq!(bytes.len(), 1 + ML_DSA_87_SIGNATURE_LEN);
    assert_eq!(bytes[0], 0x01);
    let sig = Signature::from_bytes(&bytes).unwrap();
    assert_eq!(sig.algorithm(), SignatureAlgorithm::MlDsa87);
    assert_eq!(sig.as_bytes(), &bytes[1..]);
    assert_eq!(sig.to_bytes(), bytes);

    // A 0.4.0 signature: empty context, so it verifies only as legacy.
    let vk_bytes = unhex(IDENTITY_VERIFYING_KEY);
    let vk = IdentityVerifyingKey::from_bytes(&vk_bytes).unwrap();
    assert!(vk.verify_legacy(IDENTITY_MESSAGE, &sig).is_ok());
    assert!(identity_key()
        .verifying_key()
        .verify_legacy(IDENTITY_MESSAGE, &sig)
        .is_ok());
    assert!(ml_dsa_verifies(
        &vk_bytes[1..],
        &[],
        IDENTITY_MESSAGE,
        &bytes
    ));
    assert!(vk.verify_legacy(MACHINE_MESSAGE, &sig).is_err());
    assert!(vk
        .verify(&identity_ctx(KNOWN_ANSWER_PURPOSE), IDENTITY_MESSAGE, &sig)
        .is_err());
    assert!(machine_keypair()
        .public_key()
        .verify_legacy(IDENTITY_MESSAGE, &sig)
        .is_err());
}

#[test]
fn stored_machine_signature_verifies() {
    let bytes = unhex(MACHINE_SIGNATURE);
    let sig = Signature::from_bytes(&bytes).unwrap();
    assert_eq!(sig.to_bytes(), bytes);

    // A 0.4.0 signature: empty context, so it verifies only as legacy.
    let pk_bytes = unhex(MACHINE_PUBLIC_KEY);
    let pk = MachinePublicKey::from_bytes(&pk_bytes).unwrap();
    assert!(pk.verify_legacy(MACHINE_MESSAGE, &sig).is_ok());
    assert!(ml_dsa_verifies(
        &pk_bytes[MPK_DSA],
        &[],
        MACHINE_MESSAGE,
        &bytes
    ));
    assert!(pk.verify_legacy(IDENTITY_MESSAGE, &sig).is_err());
    assert!(pk
        .verify(&machine_ctx(KNOWN_ANSWER_PURPOSE), MACHINE_MESSAGE, &sig)
        .is_err());
    assert!(identity_key()
        .verifying_key()
        .verify_legacy(MACHINE_MESSAGE, &sig)
        .is_err());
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
    assert!(vk.verify_legacy(IDENTITY_MESSAGE, &sig).is_err());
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
    let pk = MachinePublicKey::from_bytes(&pk_bytes).unwrap();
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
    assert!(pk.verify_legacy(MACHINE_MESSAGE, &sig).is_err());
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
    for pos in [1, 64, 2000, ML_DSA_87_SIGNATURE_LEN - 100] {
        let mut bytes = unhex(IDENTITY_SIGNATURE);
        bytes[pos] ^= 0x01;
        if let Ok(sig) = Signature::from_bytes(&bytes) {
            assert!(
                vk.verify_legacy(IDENTITY_MESSAGE, &sig).is_err(),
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
// Shamir shares
// ---------------------------------------------------------------------------

#[cfg(feature = "shamir")]
mod shamir {
    use super::*;
    use zid::ShamirShare;

    /// A 2-of-3 split of the root key, made once with `shamir_split`.
    const SHARES_HEX: [&str; 3] = [
        "017bd8990b72b9f5ce1965f7a837cea72be50a693e679db834e44763fa16eb402426",
        "02e4a452c96cada3c38be6a3c97437a8646d5b15b4cdc7cda960c3af01183ba8863b",
        "03a2f8e6ea9dfa86e1ef865155e0695d344dfa4943e526063884279f880b2df2dffb",
    ];

    fn shares() -> Vec<ShamirShare> {
        SHARES_HEX
            .iter()
            .map(|h| ShamirShare::from_hex(h).unwrap())
            .collect()
    }

    #[test]
    fn stored_shares_recombine_to_the_root_key() {
        let all = shares();
        let root = unhex32(NEURAL_KEY_HEX);
        for (i, share) in all.iter().enumerate() {
            assert_eq!(usize::from(share.index()), i + 1);
            assert_eq!(share.to_hex(), SHARES_HEX[i]);
        }
        for pair in [[0, 1], [0, 2], [1, 2]] {
            let subset = [all[pair[0]].clone(), all[pair[1]].clone()];
            assert_eq!(*zid::shamir_combine(&subset).unwrap(), root);
        }
        assert_eq!(*zid::shamir_combine(&all).unwrap(), root);
    }

    #[test]
    fn stored_shares_give_the_pinned_keys() {
        let all = shares();
        let info = zid::verify_shares(&all[1..], IDENTITY).unwrap();
        assert_eq!(info.did, IDENTITY_DID);
        assert_eq!(info.verifying_key.to_bytes(), unhex(IDENTITY_VERIFYING_KEY));

        let kp = zid::derive_machine_keypair_from_shares(
            &all[..2],
            IDENTITY,
            MACHINE,
            EPOCH,
            capabilities(),
        )
        .unwrap();
        assert_eq!(kp.public_key().to_bytes(), unhex(MACHINE_PUBLIC_KEY));

        let ctx = identity_ctx(KNOWN_ANSWER_PURPOSE);
        let sig = zid::sign_with_shares(&all[..2], IDENTITY, &ctx, b"m").unwrap();
        assert!(info.verifying_key.verify(&ctx, b"m", &sig).is_ok());
    }
}

// ---------------------------------------------------------------------------
// Wire constants
// ---------------------------------------------------------------------------

#[test]
fn wire_constants() {
    assert_eq!(SignatureAlgorithm::MlDsa87.id(), 1);
    assert_eq!(KemAlgorithm::MlKem1024.id(), 1);
    assert_eq!(MACHINE_PUBLIC_KEY_VERSION, 1);
    assert_eq!(DID_PREFIX, "did:zid:");
    assert_eq!(SIGNING_CONTEXT_PREFIX, "zid:v3:");
    assert_eq!(MAX_SIGNING_CONTEXT_LEN, 255);
    assert_eq!(KEM_DERIVE_KEY_LABEL, "zid:v3:kem-derive-key");
    assert_eq!((MIN_DERIVED_KEY_LEN, MAX_DERIVED_KEY_LEN), (16, 64));

    assert_eq!(ML_DSA_87_SIGNATURE_LEN, 4627);
    assert_eq!(ML_DSA_87_VERIFYING_KEY_LEN, 2592);
    assert_eq!(ML_KEM_1024_CIPHERTEXT_LEN, 1568);
    assert_eq!(ML_KEM_1024_ENCAPSULATION_KEY_LEN, 1568);
    assert_eq!(SignatureAlgorithm::MlDsa87.signature_len(), 4627);
    assert_eq!(SignatureAlgorithm::MlDsa87.verifying_key_len(), 2592);
    assert_eq!(KemAlgorithm::MlKem1024.ciphertext_len(), 1568);
    assert_eq!(IdentityVerifyingKey::ENCODED_LEN, 2593);
    assert_eq!(MachinePublicKey::ENCODED_LEN, 4173);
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
    assert_eq!(C::SERVICE_ACCESS.bits(), 0x23);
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
        unhex(MACHINE_PUBLIC_KEY),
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
        unknown(MachinePublicKey::from_bytes(&retag(&vectors[3])).map(drop));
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
fn machine_public_key_rejects_bad_lengths() {
    let bytes = unhex(MACHINE_PUBLIC_KEY);
    let n = bytes.len();
    assert_invalid_length(MachinePublicKey::from_bytes(&[]), n, 0);
    assert_invalid_length(MachinePublicKey::from_bytes(&bytes[..1]), n, 1);
    assert_invalid_length(MachinePublicKey::from_bytes(&bytes[..n - 1]), n, n - 1);
    let mut long = bytes.clone();
    long.push(0);
    assert_invalid_length(MachinePublicKey::from_bytes(&long), n, n + 1);
}

#[test]
fn machine_public_key_rejects_unknown_capability_bits() {
    let bytes = unhex(MACHINE_PUBLIC_KEY);
    for bit in 8..32 {
        let mut bad = bytes.clone();
        let caps = 0x27u32 | (1 << bit);
        bad[MPK_CAPS].copy_from_slice(&caps.to_le_bytes());
        assert!(
            matches!(
                MachinePublicKey::from_bytes(&bad),
                Err(CryptoError::InvalidEncoding(_))
            ),
            "capability bit {bit} accepted"
        );
    }
}

#[test]
fn machine_public_key_rejects_non_canonical_kem_key() {
    // First 12-bit ML-KEM coefficient set to 0xfff, which is not below q.
    let mut bytes = unhex(MACHINE_PUBLIC_KEY);
    bytes[MPK_KEM.start] = 0xff;
    bytes[MPK_KEM.start + 1] |= 0x0f;
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes),
        Err(CryptoError::InvalidEncoding(_))
    ));
}
