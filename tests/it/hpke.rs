//! HPKE (RFC 9180, ML-KEM-1024 / HKDF-SHA384 / AES-256-GCM) through the
//! public API, and the length-prefixed `Transcript`.
//!
//! The published vectors (draft-ietf-hpke-pq, Wycheproof) give HPKE's
//! `info` directly, which the public API no longer takes; they run in
//! `src/ops/hpke.rs` and `src/standard_vectors.rs`.

use zid::{
    CryptoError, EncapBundle, KemAlgorithm, MachineKeyCapabilities, MachineKeyPair, SealedEnvelope,
    Transcript, AES_256_GCM_TAG_LEN, ML_KEM_1024_CIPHERTEXT_LEN, SEALED_ENVELOPE_VERSION,
};

use crate::{fixed_neural_key, machine_keypair, IDENTITY};

/// Two contexts an application might use.
const CONTEXT: &[u8] = b"zid-test/v1:backup";
const OTHER_CONTEXT: &[u8] = b"zid-test/v1:restore";

fn decryption_failed<T>(result: Result<T, CryptoError>) -> bool {
    matches!(result, Err(CryptoError::DecryptionFailed))
}

fn empty_context<T>(result: Result<T, CryptoError>) -> bool {
    matches!(result, Err(CryptoError::InvalidKeyDerivation(_)))
}

#[test]
fn seal_open_round_trip() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let envelope = kp
        .public_key()
        .seal(CONTEXT, b"aad", b"secret payload")
        .unwrap();
    assert_eq!(
        envelope.enc().ciphertext().len(),
        ML_KEM_1024_CIPHERTEXT_LEN
    );
    assert_eq!(
        envelope.ciphertext().len(),
        b"secret payload".len() + AES_256_GCM_TAG_LEN
    );
    let plaintext = kp.open(CONTEXT, b"aad", &envelope).unwrap();
    assert_eq!(plaintext.as_slice(), b"secret payload");

    // `aad` and the plaintext may be empty; the context may not.
    let empty = kp.public_key().seal(CONTEXT, b"", b"").unwrap();
    assert!(kp.open(CONTEXT, b"", &empty).unwrap().is_empty());
}

/// The finding of the 0.7 review: `seal` and `open` worked with an empty
/// `info`, so an envelope could be bound to no protocol at all.
#[test]
fn an_empty_context_is_refused() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let pk = kp.public_key();
    assert!(empty_context(pk.seal(b"", b"aad", b"payload")));
    assert!(empty_context(pk.send_export::<32>(b"", b"session")));

    let envelope = pk.seal(CONTEXT, b"aad", b"payload").unwrap();
    assert!(empty_context(kp.open(b"", b"aad", &envelope)));
    assert!(empty_context(kp.receive_export::<32>(
        envelope.enc(),
        b"",
        b"session"
    )));
}

#[test]
fn sealing_is_randomized() {
    let pk = machine_keypair(&fixed_neural_key(), 0).public_key();
    let a = pk.seal(CONTEXT, b"", b"same").unwrap();
    let b = pk.seal(CONTEXT, b"", b"same").unwrap();
    assert_ne!(a.enc(), b.enc());
    assert_ne!(a.ciphertext(), b.ciphertext());
}

#[test]
fn open_fails_for_another_context_key_or_changed_bytes() {
    let nk = fixed_neural_key();
    let kp = machine_keypair(&nk, 0);
    let envelope = kp.public_key().seal(CONTEXT, b"aad", b"payload").unwrap();

    assert!(decryption_failed(kp.open(OTHER_CONTEXT, b"aad", &envelope)));
    assert!(decryption_failed(kp.open(CONTEXT, b"other", &envelope)));
    let other_epoch = machine_keypair(&nk, 1);
    assert!(decryption_failed(
        other_epoch.open(CONTEXT, b"aad", &envelope)
    ));

    let mut bytes = envelope.to_bytes();
    for index in [1, 1 + ML_KEM_1024_CIPHERTEXT_LEN, bytes.len() - 1] {
        bytes[index] ^= 0x01;
        let changed = SealedEnvelope::from_bytes(&bytes).unwrap();
        assert!(
            decryption_failed(kp.open(CONTEXT, b"aad", &changed)),
            "byte {index}"
        );
        bytes[index] ^= 0x01;
    }
    assert!(kp
        .open(
            CONTEXT,
            b"aad",
            &SealedEnvelope::from_bytes(&bytes).unwrap()
        )
        .is_ok());
}

/// An envelope is bound to the whole machine key, not only to its ML-KEM
/// key: a machine key with the same ML-KEM key and another signing key
/// cannot open it. Before 0.8.0 it could.
#[test]
fn an_envelope_opens_only_for_the_machine_key_it_was_sealed_to() {
    let kem_seed = [0x42u8; 64];
    let caps = MachineKeyCapabilities::FULL_DEVICE;
    let a = MachineKeyPair::from_seeds(&[1u8; 32], &kem_seed, caps, 0);
    let b = MachineKeyPair::from_seeds(&[2u8; 32], &kem_seed, caps, 0);
    assert_eq!(a.public_key().ml_kem_bytes(), b.public_key().ml_kem_bytes());
    assert_ne!(a.public_key().fingerprint(), b.public_key().fingerprint());

    let envelope = a.public_key().seal(CONTEXT, b"aad", b"payload").unwrap();
    assert_eq!(
        a.open(CONTEXT, b"aad", &envelope).unwrap().as_slice(),
        b"payload"
    );
    assert!(decryption_failed(b.open(CONTEXT, b"aad", &envelope)));

    // The same for an exported secret: the other key gets another one.
    let (enc, sent) = a
        .public_key()
        .send_export::<32>(CONTEXT, b"session")
        .unwrap();
    assert_eq!(
        *a.receive_export::<32>(&enc, CONTEXT, b"session").unwrap(),
        *sent
    );
    assert_ne!(
        *b.receive_export::<32>(&enc, CONTEXT, b"session").unwrap(),
        *sent
    );
}

#[test]
fn open_and_receive_export_need_encrypt() {
    let kp = zid::derive_machine_keypair(
        &fixed_neural_key(),
        IDENTITY,
        crate::MACHINE,
        0,
        MachineKeyCapabilities::SERVICE_MACHINE,
    )
    .unwrap();
    let envelope = kp.public_key().seal(CONTEXT, b"", b"x").unwrap();
    let denied = |e: Option<CryptoError>| {
        matches!(
            e,
            Some(CryptoError::CapabilityDenied {
                capability: "ENCRYPT"
            })
        )
    };
    assert!(denied(kp.open(CONTEXT, b"", &envelope).err()));
    assert!(denied(
        kp.receive_export::<32>(envelope.enc(), CONTEXT, b"").err()
    ));
    // The capability is checked first: an empty context does not hide it.
    assert!(denied(kp.open(b"", b"", &envelope).err()));
}

#[test]
fn send_and_receive_export_agree() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let (enc, sent) = kp
        .public_key()
        .send_export::<32>(CONTEXT, b"session key")
        .unwrap();
    let received = kp
        .receive_export::<32>(&enc, CONTEXT, b"session key")
        .unwrap();
    assert_eq!(*sent, *received);
    let other = kp.receive_export::<32>(&enc, CONTEXT, b"other").unwrap();
    assert_ne!(*sent, *other);
    let other = kp
        .receive_export::<32>(&enc, OTHER_CONTEXT, b"session key")
        .unwrap();
    assert_ne!(*sent, *other);
    // The exporter context may be empty.
    let (enc, sent) = kp.public_key().send_export::<32>(CONTEXT, b"").unwrap();
    assert_eq!(*kp.receive_export::<32>(&enc, CONTEXT, b"").unwrap(), *sent);
    // Nothing shorter than 256 bits (16 was the minimum before 0.8.0),
    // on either side.
    assert!(matches!(
        kp.public_key().send_export::<16>(CONTEXT, b""),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
    assert!(matches!(
        kp.public_key().send_export::<31>(CONTEXT, b""),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
    assert!(matches!(
        kp.receive_export::<16>(&enc, CONTEXT, b""),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
    assert!(kp.public_key().send_export::<64>(CONTEXT, b"").is_ok());
    assert!(matches!(
        kp.public_key().send_export::<65>(CONTEXT, b""),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
}

#[test]
fn envelope_encoding_is_strict() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let envelope = kp.public_key().seal(CONTEXT, b"", b"payload").unwrap();
    let bytes = envelope.to_bytes();
    assert_eq!(SEALED_ENVELOPE_VERSION, 2);
    assert_eq!(bytes[0], SEALED_ENVELOPE_VERSION);
    assert_eq!(
        bytes.len(),
        1 + ML_KEM_1024_CIPHERTEXT_LEN + b"payload".len() + AES_256_GCM_TAG_LEN
    );
    assert_eq!(SealedEnvelope::from_bytes(&bytes).unwrap(), envelope);
    assert_eq!(
        SealedEnvelope::from_parts(
            EncapBundle::new(
                KemAlgorithm::MlKem1024,
                envelope.enc().ciphertext().to_vec()
            )
            .unwrap(),
            envelope.ciphertext().to_vec()
        )
        .unwrap(),
        envelope
    );

    assert!(SealedEnvelope::from_bytes(&[]).is_err());
    // Version 1 (zid 0.7) included.
    for version in [0u8, 1, 3, 0xFF] {
        let mut other_version = bytes.clone();
        other_version[0] = version;
        assert!(matches!(
            SealedEnvelope::from_bytes(&other_version),
            Err(CryptoError::UnknownAlgorithm { id, .. }) if id == version
        ));
    }
    let shortest = SealedEnvelope::MIN_ENCODED_LEN;
    assert!(SealedEnvelope::from_bytes(&bytes[..shortest]).is_ok());
    assert!(matches!(
        SealedEnvelope::from_bytes(&bytes[..shortest - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(SealedEnvelope::from_bytes(&bytes[..100]).is_err());
    assert!(SealedEnvelope::from_parts(envelope.enc().clone(), vec![0u8; 15]).is_err());
}

/// The frame zauth#1 signs (`services/common/src/frame.rs`): the
/// protocol tag, audience and purpose, then the fields, each behind a u32
/// big-endian length. `Transcript` produces the same bytes.
#[test]
fn transcript_matches_a_hand_built_frame() {
    let challenge = [7u8; 32];
    let account = [9u8; 16];
    let fields: [&[u8]; 5] = [
        b"zero-auth/v1",
        b"https://auth.example.test",
        b"login",
        &challenge,
        &account,
    ];
    let mut expected = Vec::new();
    for field in fields {
        expected.extend_from_slice(&(field.len() as u32).to_be_bytes());
        expected.extend_from_slice(field);
    }
    assert_eq!(
        Transcript::from_fields(&fields).unwrap().into_bytes(),
        expected
    );
}
