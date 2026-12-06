use zid::{
    CryptoError, Fingerprint, FingerprintVersion, IdentitySigningKey, IdentityVerifyingKey,
    DID_PREFIX, FINGERPRINT_VERSION,
};

use crate::{fixed_neural_key, machine_keypair, IDENTITY};

/// Raw v3 fingerprint bytes: the version byte, then `fill`.
fn v3_bytes(fill: u8) -> [u8; Fingerprint::LEN] {
    let mut bytes = [fill; Fingerprint::LEN];
    bytes[0] = FINGERPRINT_VERSION;
    bytes
}

#[test]
fn fingerprint_did_round_trip() {
    let vk = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY)
        .unwrap()
        .verifying_key();
    let fp = vk.fingerprint();
    assert_eq!(fp.version(), FingerprintVersion::V3);
    assert_eq!(fp.as_bytes().len(), Fingerprint::LEN);
    assert_eq!(fp.as_bytes()[0], FINGERPRINT_VERSION);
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

/// The role is part of the DID: a machine's v3 DID is not the identity DID
/// of its ML-DSA key. Their v2 fingerprints (zid 0.4.0, no role) agree.
#[test]
fn machine_did_differs_from_identity_did_of_its_ml_dsa_key() {
    let pk = machine_keypair(&fixed_neural_key(), 0).public_key();
    let tagged = [
        &[zid::SignatureAlgorithm::MlDsa87.id()][..],
        &pk.ml_dsa_bytes(),
    ]
    .concat();
    let as_identity = IdentityVerifyingKey::from_bytes(&tagged).unwrap();
    assert_ne!(pk.did(), as_identity.did());
    assert_ne!(pk.fingerprint(), as_identity.fingerprint());
    assert!(matches!(
        pk.matches_did(&as_identity.did()),
        Err(CryptoError::FingerprintMismatch)
    ));
    assert!(matches!(
        as_identity.matches_did(&pk.did()),
        Err(CryptoError::FingerprintMismatch)
    ));
    assert_eq!(pk.fingerprint_v2(), as_identity.fingerprint_v2());
    assert_eq!(
        pk.fingerprint_v2().to_did(),
        as_identity.fingerprint_v2().to_did()
    );
    let identity = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    assert_ne!(pk.did(), identity.did());
}

/// A key's v2 DID (zid 0.4.0) still parses, as a v2 fingerprint, but
/// `matches_did` accepts only the v3 DID.
#[test]
fn v2_did_parses_but_does_not_match() {
    let sk = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    let vk = sk.verifying_key();
    let v2 = vk.fingerprint_v2();
    assert_eq!(v2.version(), FingerprintVersion::V2);
    assert_eq!(v2.as_bytes().len(), Fingerprint::V2_LEN);
    assert_eq!(sk.fingerprint_v2(), v2);

    let v2_did = v2.to_did();
    let parsed = Fingerprint::from_did(&v2_did).unwrap();
    assert_eq!(parsed.version(), FingerprintVersion::V2);
    assert_eq!(parsed, v2);
    assert!(parsed.matches_did(&v2_did).is_ok());
    assert_ne!(parsed, vk.fingerprint());
    assert_ne!(v2_did, vk.did());
    assert!(matches!(
        vk.matches_did(&v2_did),
        Err(CryptoError::FingerprintMismatch)
    ));
    assert!(matches!(
        vk.fingerprint().matches_did(&v2_did),
        Err(CryptoError::FingerprintMismatch)
    ));

    let pk = machine_keypair(&fixed_neural_key(), 0).public_key();
    let machine_v2 = Fingerprint::from_did(&pk.fingerprint_v2().to_did()).unwrap();
    assert_eq!(machine_v2.version(), FingerprintVersion::V2);
    assert_eq!(machine_v2, pk.fingerprint_v2());
    assert!(matches!(
        pk.matches_did(&pk.fingerprint_v2().to_did()),
        Err(CryptoError::FingerprintMismatch)
    ));
}

#[test]
fn from_bytes_tells_versions_apart() {
    let v3 = Fingerprint::from_bytes(&v3_bytes(0x5A)).unwrap();
    let v2 = Fingerprint::from_bytes(&[0x5A; Fingerprint::V2_LEN]).unwrap();
    assert_eq!(v3.version(), FingerprintVersion::V3);
    assert_eq!(v2.version(), FingerprintVersion::V2);
    assert_ne!(v3, v2);
    assert_eq!(v3.as_bytes(), &v3_bytes(0x5A)[..]);
    for len in [0, 31, 33, 48, 50] {
        assert!(matches!(
            Fingerprint::from_bytes(&vec![FINGERPRINT_VERSION; len]),
            Err(CryptoError::InvalidLength { .. })
        ));
    }
    let mut wrong_version = v3_bytes(0x5A);
    wrong_version[0] = 2;
    assert!(matches!(
        Fingerprint::from_bytes(&wrong_version),
        Err(CryptoError::UnknownAlgorithm { id: 2, .. })
    ));
}

#[test]
fn from_did_is_strict() {
    let v3_did = Fingerprint::from_bytes(&v3_bytes(0x5A)).unwrap().to_did();
    let v2_did = Fingerprint::from_bytes(&[0x5A; 32]).unwrap().to_did();
    let mut bad = vec![String::new(), DID_PREFIX.to_string()];
    for did in [&v3_did, &v2_did] {
        let suffix = &did[DID_PREFIX.len()..];
        bad.extend([
            format!("did:key:{suffix}"),
            format!("DID:ZID:{suffix}"),
            format!("did:zid:{suffix} "),
            format!(" {did}"),
            format!("{did}1"),
            format!("did:zid:0{suffix}"),
        ]);
    }
    for len in [31, 33, 48, 50] {
        bad.push(format!(
            "did:zid:{}",
            bs58::encode(vec![FINGERPRINT_VERSION; len]).into_string()
        ));
    }
    for version in [0, 1, 2, 4, 0xFF] {
        let mut wrong_version = v3_bytes(0x5A);
        wrong_version[0] = version;
        bad.push(format!(
            "did:zid:{}",
            bs58::encode(wrong_version).into_string()
        ));
    }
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
    let refused_by_bound = |did: &str| {
        matches!(
            Fingerprint::from_did(did),
            Err(CryptoError::InvalidDid(msg)) if msg.contains("longer than 67")
        )
    };
    let huge = format!("{DID_PREFIX}{}", "z".repeat(1_000_000));
    assert!(refused_by_bound(&huge));
    let just_over = format!("{DID_PREFIX}{}", "z".repeat(68));
    assert!(refused_by_bound(&just_over));
    // 67 characters reach the decoder (and are refused there).
    let at_bound = format!("{DID_PREFIX}{}", "z".repeat(67));
    assert!(matches!(
        Fingerprint::from_did(&at_bound),
        Err(CryptoError::InvalidDid(_))
    ));
    assert!(!refused_by_bound(&at_bound));

    let longest = Fingerprint::from_bytes(&v3_bytes(0xFF)).unwrap();
    assert!(longest.to_did().len() <= DID_PREFIX.len() + 67);
    assert_eq!(Fingerprint::from_did(&longest.to_did()).unwrap(), longest);
    let longest_v2 = Fingerprint::from_bytes(&[0xFF; 32]).unwrap().to_did();
    assert_eq!(longest_v2.len(), DID_PREFIX.len() + 44);
    assert!(Fingerprint::from_did(&longest_v2).is_ok());
}

#[test]
fn from_did_rejects_non_canonical_leading_zeros() {
    let v2_did = Fingerprint::from_bytes(&[0u8; 32]).unwrap().to_did();
    let v3_did = Fingerprint::from_bytes(&v3_bytes(0)).unwrap().to_did();
    for did in [v2_did, v3_did] {
        assert!(Fingerprint::from_did(&did).is_ok());
        let padded = did.replacen(DID_PREFIX, "did:zid:1", 1);
        assert!(Fingerprint::from_did(&padded).is_err());
    }
}
