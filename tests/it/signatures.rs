use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::{CryptoError, HybridSignature, IdentitySigningKey};

use crate::{sign_encrypt, IDENTITY, MACHINE};

fn identity() -> IdentitySigningKey {
    derive_identity_signing_key_from_seed([0x42; 32], IDENTITY).unwrap()
}

#[test]
fn identity_sign_verify() {
    let isk = identity();
    let sig = isk.sign(b"hello, zid").unwrap();
    assert!(isk.verifying_key().verify(b"hello, zid", &sig).is_ok());
}

#[test]
fn machine_sign_verify() {
    let mk =
        derive_machine_keypair_from_seed([0xBB; 32], IDENTITY, MACHINE, 1, sign_encrypt()).unwrap();
    let sig = mk.sign(b"machine key test message").unwrap();
    assert!(mk
        .public_key()
        .verify(b"machine key test message", &sig)
        .is_ok());
}

#[test]
fn wrong_message_fails() {
    let isk = identity();
    let sig = isk.sign(b"correct message").unwrap();
    assert!(isk.verifying_key().verify(b"wrong message", &sig).is_err());
}

#[test]
fn wrong_key_fails() {
    let other = derive_identity_signing_key_from_seed([0x43; 32], IDENTITY).unwrap();
    let sig = identity().sign(b"msg").unwrap();
    assert!(other.verifying_key().verify(b"msg", &sig).is_err());
}

#[test]
fn tampered_ed25519_component_rejected() {
    let isk = identity();
    let mut sig = isk.sign(b"test").unwrap();
    sig.ed25519[0] ^= 0xFF;
    assert!(matches!(
        isk.verifying_key().verify(b"test", &sig),
        Err(CryptoError::Ed25519VerifyFailed)
    ));
}

#[test]
fn tampered_ml_dsa_component_rejected() {
    let isk = identity();
    let mut sig = isk.sign(b"test").unwrap();
    sig.ml_dsa[0] ^= 0xFF;
    assert!(matches!(
        isk.verifying_key().verify(b"test", &sig),
        Err(CryptoError::MlDsaVerifyFailed)
    ));
}

#[test]
fn zeroed_ml_dsa_component_rejected() {
    let isk = identity();
    let mut sig = isk.sign(b"test").unwrap();
    sig.ml_dsa = [0u8; HybridSignature::ML_DSA_65_LEN];
    assert!(isk.verifying_key().verify(b"test", &sig).is_err());
}

#[test]
fn signature_bytes_round_trip() {
    let sig = identity().sign(b"round-trip test").unwrap();
    let bytes = sig.to_bytes();
    assert_eq!(bytes.len(), HybridSignature::ENCODED_LEN);
    assert_eq!(HybridSignature::from_bytes(&bytes).unwrap(), sig);
}

#[test]
fn signature_decoding_is_strict() {
    let bytes = identity().sign(b"m").unwrap().to_bytes();
    assert!(HybridSignature::from_bytes(&[0u8; 63]).is_err());
    assert!(HybridSignature::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(matches!(
        HybridSignature::from_bytes(&trailing),
        Err(CryptoError::InvalidKeyLength { .. })
    ));
}

#[test]
fn signing_is_hedged_and_every_signature_verifies() {
    let isk = identity();
    let vk = isk.verifying_key();
    let a = isk.sign(b"same").unwrap();
    let b = isk.sign(b"same").unwrap();
    assert_eq!(a.ed25519, b.ed25519, "Ed25519 is deterministic");
    assert_ne!(a.ml_dsa, b.ml_dsa, "ML-DSA-65 is hedged");
    assert!(vk.verify(b"same", &a).is_ok());
    assert!(vk.verify(b"same", &b).is_ok());
}
