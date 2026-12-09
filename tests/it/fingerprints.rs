use zid::{
    CryptoError, Fingerprint, IdentitySigningKey, IdentityVerifyingKey, FINGERPRINT_VERSION,
};

use crate::{fixed_neural_key, machine_keypair, IDENTITY};

#[test]
fn fingerprint_is_stable_across_derivation_and_signing() {
    let derive = || zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    let key = derive();
    let expected = derive().verifying_key().fingerprint();
    assert_eq!(expected.as_bytes()[0], FINGERPRINT_VERSION);
    assert_eq!(
        Fingerprint::from_bytes(expected.as_bytes()).unwrap(),
        key.fingerprint()
    );
    let ctx = zid::SigningContext::identity("x").unwrap();
    let _ = key.sign(&ctx, b"x").unwrap();
    assert_eq!(key.fingerprint(), expected);
    assert_ne!(
        IdentitySigningKey::from_seed(&[1; 32]).fingerprint(),
        expected
    );
}

#[test]
fn same_signature_key_has_role_specific_fingerprints() {
    let machine = machine_keypair(&fixed_neural_key(), 0).public_key();
    let tagged = [
        &[zid::SignatureAlgorithm::MlDsa87.id()][..],
        &machine.ml_dsa_bytes(),
    ]
    .concat();
    let identity = IdentityVerifyingKey::from_bytes(&tagged).unwrap();
    assert_ne!(machine.fingerprint(), identity.fingerprint());
}

/// A version 2 fingerprint (zid 0.4.0) was any 32 bytes. None decodes now,
/// so none can be passed where an expected identity is taken.
#[test]
fn version_2_fingerprints_do_not_decode() {
    for bytes in [[0u8; 32], [FINGERPRINT_VERSION; 32], [0xff; 32]] {
        assert!(matches!(
            Fingerprint::from_bytes(&bytes),
            Err(CryptoError::InvalidLength {
                expected: 49,
                got: 32,
                ..
            })
        ));
    }
}

#[test]
fn display_is_lowercase_hex_and_debug_wraps_it() {
    let key = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    let fingerprint = key.verifying_key().fingerprint();
    let hex: String = fingerprint
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(hex.len(), 2 * Fingerprint::LEN);
    assert!(hex.starts_with("03"));
    assert_eq!(fingerprint.to_string(), hex);
    assert_eq!(format!("{fingerprint:?}"), format!("Fingerprint({hex})"));
    assert!(!fingerprint.to_string().contains("did:zid:"));
    assert!(fingerprint
        .to_string()
        .chars()
        .all(|c| matches!(c, '0'..='9' | 'a'..='f')));
}

#[test]
fn malformed_fingerprint_bytes_are_rejected() {
    for len in [0, 31, 32, 33, 48, 50, 1_000_000] {
        assert!(
            matches!(Fingerprint::from_bytes(&vec![FINGERPRINT_VERSION; len]), Err(CryptoError::InvalidLength { got, .. }) if got == len)
        );
    }
    for version in [0, 1, 2, 4, 0xff] {
        assert!(
            matches!(Fingerprint::from_bytes(&[version; Fingerprint::LEN]), Err(CryptoError::UnknownAlgorithm { id, .. }) if id == version)
        );
    }
}
