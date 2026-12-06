use zid::testkit::derive_identity_signing_key_from_seed;
use zid::{did_key_to_ed25519, ed25519_to_did_key, verify_did_ed25519, IdentitySigningKey};

use crate::IDENTITY;

fn identity() -> IdentitySigningKey {
    derive_identity_signing_key_from_seed([0x42; 32], IDENTITY).unwrap()
}

#[test]
fn did_key_round_trip() {
    let pk = identity().ed25519_public_bytes();
    let did = ed25519_to_did_key(&pk);
    assert!(did.starts_with("did:key:z6Mk"));
    assert_eq!(did_key_to_ed25519(&did).unwrap(), pk);
}

#[test]
fn malformed_dids_rejected() {
    let encode = |bytes: &[u8]| format!("did:key:z{}", bs58::encode(bytes).into_string());
    let mut wrong_codec = vec![0x00, 0x00];
    wrong_codec.extend_from_slice(&[0u8; 32]);
    let mut too_long = vec![0xed, 0x01];
    too_long.extend_from_slice(&[0u8; 33]);
    for did in [
        "did:web:example.com".to_string(),
        "did:key:z!!!invalid!!!".to_string(),
        encode(&wrong_codec),
        encode(&[0xed, 0x01, 0x00]),
        encode(&too_long),
        encode(&[0xed]),
    ] {
        assert!(did_key_to_ed25519(&did).is_err(), "accepted {did}");
    }
}

#[test]
fn verify_did_ed25519_checks_the_classical_half() {
    let isk = identity();
    let did = ed25519_to_did_key(&isk.ed25519_public_bytes());
    let sig = isk.sign(b"did verify test").unwrap().to_bytes();
    assert!(verify_did_ed25519(&did, b"did verify test", &sig).is_ok());
    assert!(verify_did_ed25519(&did, b"tampered", &sig).is_err());
    assert!(verify_did_ed25519(&did, b"did verify test", &[0u8; 10]).is_err());
}

#[test]
fn verify_did_ed25519_rejects_small_order_keys() {
    // With the identity point as key, (R = identity, s = 0) satisfies the
    // non-strict verification equation for every message.
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;
    let did = ed25519_to_did_key(&identity_point);
    let mut sig = [0u8; 64];
    sig[0] = 1;
    assert!(verify_did_ed25519(&did, b"anything", &sig).is_err());
}
