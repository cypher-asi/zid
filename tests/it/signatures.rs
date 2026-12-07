use zid::{
    CryptoError, IdentitySigningKey, IdentityVerifyingKey, KemAlgorithm, MachineKeyCapabilities,
    MachinePublicKey, MachinePublicKeyV1, Signature, SignatureAlgorithm, SigningContext,
    SigningRole, MACHINE_PUBLIC_KEY_VERSION, ML_DSA_87_SIGNATURE_LEN, ML_DSA_87_VERIFYING_KEY_LEN,
    ML_KEM_1024_ENCAPSULATION_KEY_LEN,
};

use crate::{fixed_neural_key, machine_keypair, IDENTITY, MACHINE};

fn identity_key() -> IdentitySigningKey {
    zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap()
}

fn identity_ctx(purpose: &str) -> SigningContext {
    SigningContext::identity(purpose).unwrap()
}

fn machine_ctx(purpose: &str) -> SigningContext {
    SigningContext::machine(purpose).unwrap()
}

#[test]
fn identity_sign_verify_round_trip() {
    let sk = identity_key();
    let vk = sk.verifying_key();
    let ctx = identity_ctx("login");
    let sig = sk.sign(&ctx, b"hello grid").unwrap();
    assert_eq!(sig.algorithm(), SignatureAlgorithm::MlDsa87);
    assert_eq!(sig.as_bytes().len(), ML_DSA_87_SIGNATURE_LEN);
    assert!(vk.verify(&ctx, b"hello grid", &sig).is_ok());

    let decoded = Signature::from_bytes(&sig.to_bytes()).unwrap();
    assert_eq!(decoded, sig);
    assert!(vk.verify(&ctx, b"hello grid", &decoded).is_ok());
}

#[test]
fn machine_sign_verify_round_trip() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let pk = kp.public_key();
    let ctx = machine_ctx("sector-append");
    let sig = kp.sign(&ctx, b"machine msg").unwrap();
    assert!(pk.verify(&ctx, b"machine msg", &sig).is_ok());
}

#[test]
fn tampered_message_is_rejected() {
    let sk = identity_key();
    let ctx = identity_ctx("login");
    let sig = sk.sign(&ctx, b"original").unwrap();
    assert!(matches!(
        sk.verifying_key().verify(&ctx, b"originaL", &sig),
        Err(CryptoError::SignatureVerifyFailed)
    ));
}

#[test]
fn tampered_signature_is_rejected() {
    let sk = identity_key();
    let vk = sk.verifying_key();
    let ctx = identity_ctx("login");
    let sig = sk.sign(&ctx, b"msg").unwrap();
    for pos in [1, 100, ML_DSA_87_SIGNATURE_LEN] {
        let mut bytes = sig.to_bytes();
        bytes[pos] ^= 0x01;
        // Either the encoding is rejected outright or verification fails.
        if let Ok(bad) = Signature::from_bytes(&bytes) {
            assert!(
                vk.verify(&ctx, b"msg", &bad).is_err(),
                "tamper at {pos} accepted"
            );
        }
    }
}

#[test]
fn signature_from_other_key_is_rejected() {
    let ctx = identity_ctx("login");
    let sig = identity_key().sign(&ctx, b"msg").unwrap();
    let other = IdentitySigningKey::from_seed(&[0x77; 32]).verifying_key();
    assert!(other.verify(&ctx, b"msg", &sig).is_err());
    let machine = machine_keypair(&fixed_neural_key(), 0).public_key();
    assert!(machine.verify(&machine_ctx("login"), b"msg", &sig).is_err());
}

#[test]
fn signature_is_bound_to_its_purpose() {
    let sk = identity_key();
    let vk = sk.verifying_key();
    let sig = sk.sign(&identity_ctx("login"), b"msg").unwrap();
    for purpose in ["logout", "login:v2", "logi", "machine-cert"] {
        assert!(matches!(
            vk.verify(&identity_ctx(purpose), b"msg", &sig),
            Err(CryptoError::SignatureVerifyFailed)
        ));
    }
    assert!(vk.verify_legacy(b"msg", &sig).is_err());
}

/// Code M2: the same ML-DSA key used as a machine key and, re-encoded, as
/// an identity key. A machine signature must not verify through the
/// identity view, whatever context the verifier names.
#[test]
fn machine_signature_does_not_verify_as_identity() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let pk = kp.public_key();
    let identity_view = IdentityVerifyingKey::from_bytes(
        &[&[SignatureAlgorithm::MlDsa87.id()][..], &pk.ml_dsa_bytes()].concat(),
    )
    .unwrap();
    let sig = kp.sign(&machine_ctx("login"), b"msg").unwrap();
    assert!(pk.verify(&machine_ctx("login"), b"msg", &sig).is_ok());
    assert!(matches!(
        identity_view.verify(&machine_ctx("login"), b"msg", &sig),
        Err(CryptoError::InvalidSigningContext(_))
    ));
    assert!(matches!(
        identity_view.verify(&identity_ctx("login"), b"msg", &sig),
        Err(CryptoError::SignatureVerifyFailed)
    ));
    assert!(identity_view.verify_legacy(b"msg", &sig).is_err());
}

#[test]
fn keys_refuse_contexts_of_the_other_role() {
    let sk = identity_key();
    assert!(matches!(
        sk.sign(&machine_ctx("login"), b"msg"),
        Err(CryptoError::InvalidSigningContext(_))
    ));
    let kp = machine_keypair(&fixed_neural_key(), 0);
    assert!(matches!(
        kp.sign(&identity_ctx("login"), b"msg"),
        Err(CryptoError::InvalidSigningContext(_))
    ));
}

#[test]
fn signing_needs_the_sign_capability() {
    let nk = fixed_neural_key();
    let ctx = machine_ctx("login");
    let caps = MachineKeyCapabilities::FULL_DEVICE - MachineKeyCapabilities::SIGN;
    let kp = zid::derive_machine_keypair(&nk, IDENTITY, MACHINE, 0, caps).unwrap();
    assert!(matches!(
        kp.sign(&ctx, b"msg"),
        Err(CryptoError::CapabilityDenied { capability: "SIGN" })
    ));
}

#[test]
fn context_construction_is_validated() {
    let ctx = SigningContext::new(SigningRole::Machine, "sector-append").unwrap();
    assert_eq!(ctx.as_bytes(), b"zid:v3:machine:sector-append");
    assert_eq!(ctx.role(), SigningRole::Machine);
    assert_eq!(ctx.purpose(), "sector-append");
    for bad in ["", "Upper", "with space", "slash/", "\u{e9}"] {
        assert!(matches!(
            SigningContext::identity(bad),
            Err(CryptoError::InvalidSigningContext(_))
        ));
    }
    let too_long = "a".repeat(zid::MAX_SIGNING_CONTEXT_LEN);
    assert!(SigningContext::identity(&too_long).is_err());
}

#[test]
fn signature_decoding_is_strict() {
    let bytes = identity_key()
        .sign(&identity_ctx("login"), b"msg")
        .unwrap()
        .to_bytes();
    assert_eq!(bytes[0], SignatureAlgorithm::MlDsa87.id());

    let mut wrong_tag = bytes.clone();
    wrong_tag[0] = 0;
    assert!(matches!(
        Signature::from_bytes(&wrong_tag),
        Err(CryptoError::UnknownAlgorithm { id: 0, .. })
    ));
    assert!(matches!(
        Signature::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        Signature::from_bytes(&long),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(Signature::from_bytes(&[]).is_err());
    assert!(Signature::from_bytes(&bytes[..1]).is_err());
}

#[test]
fn identity_key_decoding_is_strict() {
    let vk = identity_key().verifying_key();
    let bytes = vk.to_bytes();
    assert_eq!(bytes.len(), IdentityVerifyingKey::ENCODED_LEN);
    assert_eq!(bytes.len(), 1 + ML_DSA_87_VERIFYING_KEY_LEN);
    assert_eq!(IdentityVerifyingKey::from_bytes(&bytes).unwrap(), vk);
    assert_eq!(&bytes[1..], vk.ml_dsa_bytes().as_slice());

    let mut wrong_tag = bytes.clone();
    wrong_tag[0] = 2;
    assert!(matches!(
        IdentityVerifyingKey::from_bytes(&wrong_tag),
        Err(CryptoError::UnknownAlgorithm { id: 2, .. })
    ));
    assert!(matches!(
        IdentityVerifyingKey::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        IdentityVerifyingKey::from_bytes(&long),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(IdentityVerifyingKey::from_bytes(&[]).is_err());
}

#[test]
fn machine_public_key_decoding_is_strict() {
    let pk = machine_keypair(&fixed_neural_key(), 3).public_key();
    let bytes = pk.to_bytes();
    assert_eq!(MACHINE_PUBLIC_KEY_VERSION, 2);
    assert_eq!(bytes.len(), MachinePublicKey::ENCODED_LEN);
    assert_eq!(bytes.len(), 4171);
    assert_eq!(bytes[0], MACHINE_PUBLIC_KEY_VERSION);
    assert_eq!(MachinePublicKey::from_bytes(&bytes).unwrap(), pk);

    // Layout: version, sig_alg, lp(vk), kem_alg, lp(ek).
    let kem_alg_at = 1 + 1 + 4 + ML_DSA_87_VERIFYING_KEY_LEN;
    let ek_at = kem_alg_at + 1 + 4;
    assert_eq!(bytes[1], SignatureAlgorithm::MlDsa87.id());
    assert_eq!(&bytes[2..6], &[0, 0, 0x0A, 0x20]);
    assert_eq!(&bytes[6..kem_alg_at], pk.ml_dsa_bytes().as_slice());
    assert_eq!(bytes[kem_alg_at], KemAlgorithm::MlKem1024.id());
    assert_eq!(&bytes[kem_alg_at + 1..ek_at], &[0, 0, 0x06, 0x20]);
    assert_eq!(&bytes[ek_at..], pk.ml_kem_bytes().as_slice());
    assert_eq!(bytes.len() - ek_at, ML_KEM_1024_ENCAPSULATION_KEY_LEN);

    // The version is checked first: version 1 (zid 0.4.0) and any other
    // version are refused whatever the length.
    for version in [0, 1, 3, 0xFF] {
        for len in [bytes.len(), MachinePublicKeyV1::ENCODED_LEN, 1] {
            let mut wrong_version = bytes.clone();
            wrong_version.resize(len, 0);
            wrong_version[0] = version;
            assert!(matches!(
                MachinePublicKey::from_bytes(&wrong_version),
                Err(CryptoError::UnknownAlgorithm { id, .. }) if id == version
            ));
        }
    }
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        MachinePublicKey::from_bytes(&long),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(matches!(
        MachinePublicKey::from_bytes(&[]),
        Err(CryptoError::InvalidLength { got: 0, .. })
    ));
    assert!(matches!(
        MachinePublicKey::from_bytes(&[MACHINE_PUBLIC_KEY_VERSION]),
        Err(CryptoError::InvalidLength { got: 1, .. })
    ));

    // Unknown algorithm ids.
    for at in [1, kem_alg_at] {
        let mut bad = bytes.clone();
        bad[at] = 9;
        assert!(matches!(
            MachinePublicKey::from_bytes(&bad),
            Err(CryptoError::UnknownAlgorithm { id: 9, .. })
        ));
    }
    // Length prefixes other than what the algorithms fix.
    for at in [2, 5, kem_alg_at + 1, kem_alg_at + 4] {
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        assert!(matches!(
            MachinePublicKey::from_bytes(&bad),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }
    // A non-canonical ML-KEM key: its first 12-bit coefficient is 4095,
    // not reduced modulo q = 3329.
    let mut non_canonical = bytes.clone();
    non_canonical[ek_at] = 0xFF;
    non_canonical[ek_at + 1] |= 0x0F;
    assert!(matches!(
        MachinePublicKey::from_bytes(&non_canonical),
        Err(CryptoError::InvalidEncoding(_))
    ));
}

/// The version 1 encoding of zid 0.4.0 is read by `MachinePublicKeyV1`
/// only, and holds the same keys.
#[test]
fn machine_public_key_v1_is_read_separately() {
    let pk = machine_keypair(&fixed_neural_key(), 3).public_key();
    let v1 = [
        &[MachinePublicKeyV1::VERSION][..],
        &pk.ml_dsa_bytes(),
        &pk.ml_kem_bytes(),
        &MachineKeyCapabilities::FULL_DEVICE.bits().to_le_bytes(),
        &3u64.to_le_bytes(),
    ]
    .concat();
    assert_eq!(v1.len(), MachinePublicKeyV1::ENCODED_LEN);
    assert!(matches!(
        MachinePublicKey::from_bytes(&v1),
        Err(CryptoError::UnknownAlgorithm { id: 1, .. })
    ));
    let read = MachinePublicKeyV1::from_bytes(&v1).unwrap();
    assert_eq!(read.key(), &pk);
    assert_eq!(
        read.claimed_capabilities(),
        MachineKeyCapabilities::FULL_DEVICE
    );
    assert_eq!(read.claimed_epoch(), 3);
    assert_eq!(read.into_key().fingerprint(), pk.fingerprint());
    assert!(matches!(
        MachinePublicKeyV1::from_bytes(&pk.to_bytes()),
        Err(CryptoError::UnknownAlgorithm { id: 2, .. })
    ));
}
