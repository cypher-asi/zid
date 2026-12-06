use zid::testkit::derive_machine_keypair_from_seed;
use zid::{
    CryptoError, EncapBundle, IdentityId, MachineId, MachineKeyCapabilities, MachineKeyPair,
};

fn machine(seed: u8, id: u8) -> MachineKeyPair {
    derive_machine_keypair_from_seed(
        [seed; 32],
        IdentityId::new([id; 16]),
        MachineId::new([id; 16]),
        1,
        MachineKeyCapabilities::all(),
    )
    .unwrap()
}

#[test]
fn encap_decap_round_trip() {
    let (sender, recipient) = (machine(0xAA, 1), machine(0xBB, 2));
    let (ss_sender, bundle) = recipient.public_key().encapsulate(&sender).unwrap();
    let ss_recipient = recipient
        .decapsulate(&bundle, &sender.public_key())
        .unwrap();
    assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
}

#[test]
fn encapsulation_is_randomized() {
    let (sender, recipient) = (machine(0xAA, 1), machine(0xBB, 2));
    let pk = recipient.public_key();
    let (a, bundle_a) = pk.encapsulate(&sender).unwrap();
    let (b, bundle_b) = pk.encapsulate(&sender).unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
    assert_ne!(bundle_a.mlkem_ciphertext, bundle_b.mlkem_ciphertext);
}

#[test]
fn bundle_bytes_round_trip() {
    let (sender, recipient) = (machine(0xAA, 1), machine(0xBB, 2));
    let (ss, bundle) = recipient.public_key().encapsulate(&sender).unwrap();
    let bytes = bundle.to_bytes();
    assert_eq!(bytes.len(), EncapBundle::ENCODED_LEN);
    let decoded = EncapBundle::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, bundle);
    let recovered = recipient
        .decapsulate(&decoded, &sender.public_key())
        .unwrap();
    assert_eq!(recovered.as_bytes(), ss.as_bytes());
}

#[test]
fn wrong_sender_or_recipient_gives_different_secret() {
    let (sender, recipient, other) = (machine(0xAA, 1), machine(0xBB, 2), machine(0xCC, 3));
    let (ss, bundle) = recipient.public_key().encapsulate(&sender).unwrap();
    let wrong_sender = recipient.decapsulate(&bundle, &other.public_key()).unwrap();
    assert_ne!(wrong_sender.as_bytes(), ss.as_bytes());
    let wrong_recipient = other.decapsulate(&bundle, &sender.public_key()).unwrap();
    assert_ne!(wrong_recipient.as_bytes(), ss.as_bytes());
}

#[test]
fn tampered_ciphertext_gives_different_secret() {
    let (sender, recipient) = (machine(0xAA, 1), machine(0xBB, 2));
    let (ss, mut bundle) = recipient.public_key().encapsulate(&sender).unwrap();
    bundle.mlkem_ciphertext[0] ^= 0x01;
    let recovered = recipient
        .decapsulate(&bundle, &sender.public_key())
        .unwrap();
    assert_ne!(recovered.as_bytes(), ss.as_bytes());
}

#[test]
fn malformed_bundles_rejected() {
    let (sender, recipient) = (machine(0xAA, 1), machine(0xBB, 2));
    assert!(EncapBundle::from_bytes(&[0u8; 31]).is_err());
    let short = EncapBundle {
        x25519_public: [1; 32],
        mlkem_ciphertext: vec![0; 10],
    };
    assert!(matches!(
        recipient.decapsulate(&short, &sender.public_key()),
        Err(CryptoError::InvalidCiphertextLength { .. })
    ));
}
