use super::*;

fn keypair() -> MachineKeyPair {
    MachineKeyPair::from_seeds(
        &[1u8; 32],
        &[2u8; 32],
        &[3u8; 32],
        &[4u8; 32],
        MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT,
        7,
    )
    .unwrap()
}

#[test]
fn encoded_len_is_3213() {
    assert_eq!(MachinePublicKey::ENCODED_LEN, 3213);
    assert_eq!(keypair().public_key().to_bytes().len(), 3213);
}

#[test]
fn public_key_round_trip() {
    let pk = keypair().public_key();
    let back = MachinePublicKey::from_bytes(&pk.to_bytes()).unwrap();
    assert_eq!(back, pk);
    assert_eq!(back.epoch(), 7);
    assert_eq!(
        back.capabilities(),
        MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT
    );
}

#[test]
fn decoded_key_verifies_signatures() {
    let kp = keypair();
    let sig = kp.sign(b"hello").unwrap();
    let pk = MachinePublicKey::from_bytes(&kp.public_key().to_bytes()).unwrap();
    assert!(pk.verify(b"hello", &sig).is_ok());
}

#[test]
fn rejects_wrong_version_and_length() {
    let bytes = keypair().public_key().to_bytes();
    assert!(MachinePublicKey::from_bytes(&[]).is_err());
    let mut wrong_version = bytes.clone();
    wrong_version[0] = 9;
    assert!(matches!(
        MachinePublicKey::from_bytes(&wrong_version),
        Err(CryptoError::UnknownVersion { version: 9, .. })
    ));
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidKeyLength { .. })
    ));
    let mut long = bytes;
    long.push(0);
    assert!(matches!(
        MachinePublicKey::from_bytes(&long),
        Err(CryptoError::InvalidKeyLength { .. })
    ));
}

#[test]
fn rejects_unknown_capability_bits() {
    let mut bytes = keypair().public_key().to_bytes();
    bytes[CAPS_START + 3] = 0x80;
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes),
        Err(CryptoError::InvalidEncoding(_))
    ));
}

#[test]
fn rejects_non_canonical_ml_kem_key() {
    // Coefficients are 12-bit and must be < q = 3329; 0xFFF is out of range.
    let mut bytes = keypair().public_key().to_bytes();
    bytes[KEM_START..KEM_START + 3].fill(0xFF);
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes),
        Err(CryptoError::InvalidEncoding(_))
    ));
}

#[test]
fn debug_is_redacted() {
    let dbg = format!("{:?}", keypair());
    assert!(dbg.contains("MachineKeyPair"));
    assert!(!dbg.contains("ml_dsa"));
    assert!(!dbg.contains("x25519"));
}
