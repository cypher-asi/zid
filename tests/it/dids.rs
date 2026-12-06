use zid::{CryptoError, Fingerprint, IdentitySigningKey, DID_PREFIX};

use crate::{fixed_neural_key, machine_keypair, IDENTITY};

#[test]
fn fingerprint_did_round_trip() {
    let vk = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY)
        .unwrap()
        .verifying_key();
    let fp = vk.fingerprint();
    let did = vk.did();
    assert!(did.starts_with(DID_PREFIX));
    assert_eq!(did, fp.to_did());
    assert_eq!(did, fp.to_string());
    assert_eq!(Fingerprint::from_did(&did).unwrap(), fp);
    assert!(vk.matches_did(&did).is_ok());
    assert!(fp.matches_did(&did).is_ok());
}

#[test]
fn did_is_deterministic() {
    let a = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    let b = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    assert_eq!(a.did(), b.did());
    assert_eq!(a.fingerprint(), b.fingerprint());
    assert_eq!(a.did(), a.verifying_key().did());
    // Signing is randomized; the DID only depends on the public key.
    let ctx = zid::SigningContext::identity("x").unwrap();
    let _ = a.sign(&ctx, b"x").unwrap();
    assert_eq!(a.did(), b.did());
}

#[test]
fn different_keys_have_different_dids() {
    let a = IdentitySigningKey::from_seed(&[1u8; 32]);
    let b = IdentitySigningKey::from_seed(&[2u8; 32]);
    assert_ne!(a.did(), b.did());
    assert!(matches!(
        a.verifying_key().matches_did(&b.did()),
        Err(CryptoError::FingerprintMismatch)
    ));
}

#[test]
fn machine_did_is_the_did_of_its_ml_dsa_key() {
    let pk = machine_keypair(&fixed_neural_key(), 0).public_key();
    let tagged = [
        &[zid::SignatureAlgorithm::MlDsa87.id()][..],
        &pk.ml_dsa_bytes(),
    ]
    .concat();
    let as_identity = zid::IdentityVerifyingKey::from_bytes(&tagged).unwrap();
    assert_eq!(pk.did(), as_identity.did());
    assert_eq!(pk.fingerprint(), as_identity.fingerprint());
    let identity = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    assert_ne!(pk.did(), identity.did());
}

#[test]
fn from_did_is_strict() {
    let did = Fingerprint::from_bytes([0x5A; 32]).to_did();
    let suffix = &did[DID_PREFIX.len()..];
    let bad = [
        String::new(),
        DID_PREFIX.to_string(),
        format!("did:key:{suffix}"),
        format!("DID:ZID:{suffix}"),
        format!("did:zid:{suffix} "),
        format!(" {did}"),
        format!("{did}1"),
        format!("did:zid:0{suffix}"),
        format!("did:zid:{}", bs58::encode([1u8; 31]).into_string()),
        format!("did:zid:{}", bs58::encode([1u8; 33]).into_string()),
    ];
    for s in &bad {
        assert!(
            matches!(Fingerprint::from_did(s), Err(CryptoError::InvalidDid(_))),
            "accepted {s:?}"
        );
    }
}

/// Code L6: a long suffix is refused before base58 decoding, which takes
/// time quadratic in its input. 1,000,000 characters took 200 s in 0.4.0.
#[test]
fn from_did_rejects_long_suffix_without_decoding() {
    let huge = format!("{DID_PREFIX}{}", "z".repeat(1_000_000));
    assert!(matches!(
        Fingerprint::from_did(&huge),
        Err(CryptoError::InvalidDid(_))
    ));
    let just_over = format!("{DID_PREFIX}{}", "z".repeat(45));
    assert!(Fingerprint::from_did(&just_over).is_err());
    let longest = Fingerprint::from_bytes([0xFF; 32]).to_did();
    assert_eq!(longest.len(), DID_PREFIX.len() + 44);
    assert!(Fingerprint::from_did(&longest).is_ok());
}

#[test]
fn from_did_rejects_non_canonical_leading_zeros() {
    let did = Fingerprint::from_bytes([0u8; 32]).to_did();
    assert!(Fingerprint::from_did(&did).is_ok());
    let padded = did.replacen(DID_PREFIX, "did:zid:1", 1);
    assert!(Fingerprint::from_did(&padded).is_err());
}
