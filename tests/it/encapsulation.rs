use zid::{
    CryptoError, EncapBundle, KemAlgorithm, MachineKeyCapabilities, MachineKeyPair,
    ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_ENCAPSULATION_KEY_LEN,
};

use crate::{fixed_neural_key, machine_keypair};

#[test]
fn encapsulate_decapsulate_round_trip() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let pk = kp.public_key();
    assert_eq!(pk.ml_kem_bytes().len(), ML_KEM_1024_ENCAPSULATION_KEY_LEN);

    let (sender_secret, bundle) = pk.encapsulate().unwrap();
    assert_eq!(bundle.algorithm(), KemAlgorithm::MlKem1024);
    assert_eq!(bundle.ciphertext().len(), ML_KEM_1024_CIPHERTEXT_LEN);

    let receiver_secret = kp.decapsulate(&bundle).unwrap();
    assert_eq!(sender_secret.expose_raw(), receiver_secret.expose_raw());
}

#[test]
fn round_trip_through_wire_encoding() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let (sender_secret, bundle) = kp.public_key().encapsulate().unwrap();
    let decoded = EncapBundle::from_bytes(&bundle.to_bytes()).unwrap();
    assert_eq!(decoded, bundle);
    let receiver_secret = kp.decapsulate(&decoded).unwrap();
    assert_eq!(sender_secret.expose_raw(), receiver_secret.expose_raw());
}

#[test]
fn encapsulation_is_randomized() {
    let pk = machine_keypair(&fixed_neural_key(), 0).public_key();
    let (s1, b1) = pk.encapsulate().unwrap();
    let (s2, b2) = pk.encapsulate().unwrap();
    assert_ne!(b1, b2);
    assert_ne!(s1.expose_raw(), s2.expose_raw());
}

#[test]
fn wrong_keypair_gives_different_secret() {
    let intended = machine_keypair(&fixed_neural_key(), 0);
    let other = machine_keypair(&fixed_neural_key(), 1);
    let unrelated =
        MachineKeyPair::from_seeds(&[5u8; 32], &[6u8; 64], MachineKeyCapabilities::ENCRYPT, 0);
    let (secret, bundle) = intended.public_key().encapsulate().unwrap();
    for kp in [&other, &unrelated] {
        let wrong = kp.decapsulate(&bundle).unwrap();
        assert_ne!(secret.expose_raw(), wrong.expose_raw());
    }
}

#[test]
fn encap_bundle_decoding_is_strict() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let (_, bundle) = kp.public_key().encapsulate().unwrap();
    let bytes = bundle.to_bytes();
    assert_eq!(bytes.len(), 1 + ML_KEM_1024_CIPHERTEXT_LEN);
    assert_eq!(bytes[0], KemAlgorithm::MlKem1024.id());

    let mut wrong_tag = bytes.clone();
    wrong_tag[0] = 9;
    assert!(matches!(
        EncapBundle::from_bytes(&wrong_tag),
        Err(CryptoError::UnknownAlgorithm { id: 9, .. })
    ));
    assert!(matches!(
        EncapBundle::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        EncapBundle::from_bytes(&long),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(EncapBundle::from_bytes(&[]).is_err());
    assert!(matches!(
        EncapBundle::new(KemAlgorithm::MlKem1024, vec![0u8; 32]),
        Err(CryptoError::InvalidLength { .. })
    ));
}

#[test]
fn decapsulation_needs_the_encrypt_capability() {
    let nk = fixed_neural_key();
    let caps = MachineKeyCapabilities::FULL_DEVICE - MachineKeyCapabilities::ENCRYPT;
    let kp = zid::derive_machine_keypair(&nk, crate::IDENTITY, crate::MACHINE, 0, caps).unwrap();
    let (_, bundle) = kp.public_key().encapsulate().unwrap();
    assert!(matches!(
        kp.decapsulate(&bundle),
        Err(CryptoError::CapabilityDenied {
            capability: "ENCRYPT"
        })
    ));
}

#[test]
fn derived_keys_agree_and_are_bound() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let pk = kp.public_key();
    let (sent, bundle) = pk.encapsulate().unwrap();
    let received = kp.decapsulate(&bundle).unwrap();

    let key = |secret: &zid::SharedSecret, purpose, recipient, bundle| {
        *secret.derive_key::<32>(purpose, recipient, bundle).unwrap()
    };
    let sender_key = key(&sent, "envelope", &pk, &bundle);
    assert_eq!(sender_key, key(&received, "envelope", &pk, &bundle));
    assert_ne!(&sender_key, sent.expose_raw());

    // Purpose.
    assert_ne!(sender_key, key(&sent, "envelope:v2", &pk, &bundle));
    // Recipient: another machine key (other epoch).
    let other = machine_keypair(&fixed_neural_key(), 1).public_key();
    assert_ne!(sender_key, key(&sent, "envelope", &other, &bundle));
    // Bundle: another ciphertext.
    let (_, other_bundle) = pk.encapsulate().unwrap();
    assert_ne!(sender_key, key(&sent, "envelope", &pk, &other_bundle));
    // Length: a 64-byte key does not start with the 32-byte key.
    let long = sent.derive_key::<64>("envelope", &pk, &bundle).unwrap();
    assert_ne!(&long[..32], &sender_key[..]);
}

#[test]
fn derived_key_ignores_capabilities_and_epoch_claims() {
    // The recipient is named by its keys only: the same keys with other
    // capability flags give the same derived key.
    let nk = fixed_neural_key();
    let a = zid::derive_machine_keypair(
        &nk,
        crate::IDENTITY,
        crate::MACHINE,
        0,
        MachineKeyCapabilities::ENCRYPT,
    )
    .unwrap()
    .public_key();
    let b = zid::derive_machine_keypair(
        &nk,
        crate::IDENTITY,
        crate::MACHINE,
        0,
        MachineKeyCapabilities::FULL_DEVICE,
    )
    .unwrap()
    .public_key();
    let (secret, bundle) = a.encapsulate().unwrap();
    assert_eq!(
        *secret.derive_key::<32>("envelope", &a, &bundle).unwrap(),
        *secret.derive_key::<32>("envelope", &b, &bundle).unwrap()
    );
}

#[test]
fn derive_key_validates_its_request() {
    let pk = machine_keypair(&fixed_neural_key(), 0).public_key();
    let (secret, bundle) = pk.encapsulate().unwrap();
    assert!(secret.derive_key::<32>("envelope", &pk, &bundle).is_ok());
    assert!(secret.derive_key::<64>("envelope", &pk, &bundle).is_ok());
    // Nothing shorter than 256 bits (16 was the minimum before 0.8.0).
    assert!(matches!(
        secret.derive_key::<16>("envelope", &pk, &bundle),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
    assert!(matches!(
        secret.derive_key::<31>("envelope", &pk, &bundle),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
    assert!(matches!(
        secret.derive_key::<65>("envelope", &pk, &bundle),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
    let too_long = "a".repeat(zid::MAX_DERIVE_KEY_PURPOSE_LEN + 1);
    for purpose in ["", "Envelope", "with space", too_long.as_str()] {
        assert!(matches!(
            secret.derive_key::<32>(purpose, &pk, &bundle),
            Err(CryptoError::InvalidKeyDerivation(_))
        ));
    }
    let longest = "a".repeat(zid::MAX_DERIVE_KEY_PURPOSE_LEN);
    assert!(secret.derive_key::<32>(&longest, &pk, &bundle).is_ok());
}
