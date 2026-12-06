//! Public key encodings let a receiver rebuild the sender's keys from bytes.

use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::{
    CryptoError, IdentityId, IdentityVerifyingKey, MachineId, MachinePublicKey,
    IDENTITY_VERIFYING_KEY_VERSION, MACHINE_PUBLIC_KEY_VERSION,
};

use crate::{sign_encrypt, IDENTITY, MACHINE};

#[test]
fn identity_key_from_bytes_verifies_signatures() {
    let isk = derive_identity_signing_key_from_seed([0x42; 32], IDENTITY).unwrap();
    let bytes = isk.verifying_key().to_bytes();
    assert_eq!(bytes[0], IDENTITY_VERIFYING_KEY_VERSION);
    assert_eq!(bytes.len(), IdentityVerifyingKey::ENCODED_LEN);
    let vk = IdentityVerifyingKey::from_bytes(&bytes).unwrap();
    let sig = isk.sign(b"over the wire").unwrap();
    assert!(vk.verify(b"over the wire", &sig).is_ok());
}

#[test]
fn machine_key_from_bytes_supports_encapsulation_across_processes() {
    let sender =
        derive_machine_keypair_from_seed([0xAA; 32], IDENTITY, MACHINE, 4, sign_encrypt()).unwrap();
    let recipient = derive_machine_keypair_from_seed(
        [0xBB; 32],
        IdentityId::new([2; 16]),
        MachineId::new([2; 16]),
        4,
        sign_encrypt(),
    )
    .unwrap();

    let recipient_pk = MachinePublicKey::from_bytes(&recipient.public_key().to_bytes()).unwrap();
    let (ss, bundle) = recipient_pk.encapsulate(&sender).unwrap();

    let sender_pk = MachinePublicKey::from_bytes(&sender.public_key().to_bytes()).unwrap();
    assert_eq!(sender_pk.epoch(), 4);
    let recovered = recipient.decapsulate(&bundle, &sender_pk).unwrap();
    assert_eq!(recovered.as_bytes(), ss.as_bytes());
}

#[test]
fn machine_key_encoding_layout() {
    let pk =
        derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 0x0102, sign_encrypt())
            .unwrap()
            .public_key();
    let bytes = pk.to_bytes();
    assert_eq!(bytes.len(), MachinePublicKey::ENCODED_LEN);
    assert_eq!(bytes[0], MACHINE_PUBLIC_KEY_VERSION);
    assert_eq!(&bytes[1..33], &pk.ed25519_bytes());
    assert_eq!(&bytes[33..65], &pk.x25519_bytes());
    assert_eq!(&bytes[65..2017], pk.ml_dsa_bytes().as_slice());
    assert_eq!(&bytes[2017..3201], pk.ml_kem_bytes().as_slice());
    assert_eq!(&bytes[3201..3205], &sign_encrypt().bits().to_le_bytes());
    assert_eq!(&bytes[3205..], &0x0102u64.to_le_bytes());
}

#[test]
fn every_truncation_is_rejected() {
    let bytes = derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 1, sign_encrypt())
        .unwrap()
        .public_key()
        .to_bytes();
    for len in [0, 1, 33, 65, 2017, 3201, 3205, bytes.len() - 1] {
        assert!(
            MachinePublicKey::from_bytes(&bytes[..len]).is_err(),
            "accepted {len} bytes"
        );
    }
}

#[test]
fn machine_key_with_small_order_ed25519_is_rejected() {
    let mut bytes =
        derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 1, sign_encrypt())
            .unwrap()
            .public_key()
            .to_bytes();
    // The identity point (y = 1) has small order.
    bytes[1..33].fill(0);
    bytes[1] = 1;
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes),
        Err(CryptoError::InvalidEncoding(_))
    ));
}

/// X25519 accepts any 32 bytes on decode; a low-order point is caught at key
/// agreement as an all-zero shared secret.
#[test]
fn low_order_x25519_key_fails_key_agreement() {
    let sender =
        derive_machine_keypair_from_seed([0xAA; 32], IDENTITY, MACHINE, 1, sign_encrypt()).unwrap();
    let recipient =
        derive_machine_keypair_from_seed([0xBB; 32], IDENTITY, MACHINE, 2, sign_encrypt()).unwrap();
    let mut bytes = recipient.public_key().to_bytes();
    bytes[33..65].fill(0);
    let low_order = MachinePublicKey::from_bytes(&bytes).unwrap();
    assert!(matches!(
        low_order.encapsulate(&sender),
        Err(CryptoError::X25519ZeroSharedSecret)
    ));
    let (_, bundle) = recipient.public_key().encapsulate(&sender).unwrap();
    assert!(matches!(
        recipient.decapsulate(&bundle, &low_order),
        Err(CryptoError::X25519ZeroSharedSecret)
    ));
}
