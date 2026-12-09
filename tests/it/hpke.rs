//! HPKE (RFC 9180, ML-KEM-1024 / HKDF-SHA384 / AES-256-GCM) through the
//! public API, and the length-prefixed `Transcript`.

use zid::{
    CryptoError, EncapBundle, KemAlgorithm, MachineKeyCapabilities, MachineKeyPair, SealedEnvelope,
    Transcript, AES_256_GCM_TAG_LEN, ML_KEM_1024_CIPHERTEXT_LEN, SEALED_ENVELOPE_VERSION,
};

use crate::{fixed_neural_key, machine_keypair, IDENTITY};

/// draft-ietf-hpke-pq-05 appendix A.3 (ML-KEM-1024, HKDF-SHA384,
/// AES-256-GCM, base mode); the long values are in `tests/vectors/hpke_*.hex`.
mod vector {
    pub const INFO: &str =
        "34663634363532303666366532303631323034373732363536333639363136653230353537323665";
    pub const SK_R: &str = "73a9ffe155d39edcc023b11171ad6cf541ff85eff68c33b521ba25cbb1b7079bf848b63f5b8ca53f809255b51f1bef24b342d706a77cb460981e16b2ce737552";
    pub const PK_R: &str = include_str!("../vectors/hpke_pk_r.hex");
    pub const ENC: &str = include_str!("../vectors/hpke_enc.hex");
    pub const AAD_0: &str = "436f756e742d30";
    pub const PT: &str = "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739";
    pub const CT_0: &str = "9d16979cb9ac997886c0ec51ed2c049d7ec53b369467026157ef061af23695b996e1893afd2173c310546859e82eea9c16e0a1363bc994f2ff708e5d60089c1b233f38ce6a7fbd176744";
    /// `(exporter_context, exported_value)`, all with `L = 32`.
    pub const EXPORTS: [(&str, &str); 5] = [
        (
            "70736575646f72616e646f6d30",
            "5bfa8896ed24e61987426ef9c223994f5ea8088f25f6cd46bfed4418a358c352",
        ),
        (
            "70736575646f72616e646f6d31",
            "b9074bc3442b61a9d528f26685d741a37b7fae652c726a69f2f4a8d75c2dbfcb",
        ),
        (
            "70736575646f72616e646f6d32",
            "c324cc1566312c5ed6d24d96a6c318efcf735828dacd615a2bcfb1a287d4f6d2",
        ),
        (
            "70736575646f72616e646f6d33",
            "d5678af261a32206a4171563145aee2b1ff2265a4ca02c2d736c575872eaee64",
        ),
        (
            "70736575646f72616e646f6d34",
            "e73be02bb01d7c3ac63ef11e04bda6e3d6a7de507f89574f803236c8c954dc3f",
        ),
    ];
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .flat_map(str::bytes)
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The vector's recipient: its 64-byte ML-KEM seed `d ‖ z` as zid's KEM
/// seed. The ML-DSA seed is arbitrary; HPKE does not use it.
fn vector_recipient(capabilities: MachineKeyCapabilities) -> MachineKeyPair {
    let kem_seed: [u8; 64] = unhex(vector::SK_R).try_into().unwrap();
    MachineKeyPair::from_seeds(&[5u8; 32], &kem_seed, capabilities, 0)
}

fn vector_envelope() -> SealedEnvelope {
    let enc = EncapBundle::new(KemAlgorithm::MlKem1024, unhex(vector::ENC)).unwrap();
    SealedEnvelope::from_parts(enc, unhex(vector::CT_0)).unwrap()
}

#[test]
fn opens_the_hpke_pq_test_vector() {
    let recipient = vector_recipient(MachineKeyCapabilities::ENCRYPT);
    assert_eq!(recipient.public_key().ml_kem_bytes(), unhex(vector::PK_R));
    let plaintext = recipient
        .open(
            &unhex(vector::INFO),
            &unhex(vector::AAD_0),
            &vector_envelope(),
        )
        .unwrap();
    assert_eq!(*plaintext, unhex(vector::PT));
}

#[test]
fn receives_the_hpke_pq_exports() {
    let recipient = vector_recipient(MachineKeyCapabilities::ENCRYPT);
    let enc = vector_envelope().enc().clone();
    for (context, expected) in vector::EXPORTS {
        let secret = recipient
            .receive_export::<32>(&enc, &unhex(vector::INFO), &unhex(context))
            .unwrap();
        assert_eq!(secret.to_vec(), unhex(expected), "context {context}");
    }
}

#[test]
fn seal_open_round_trip() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let envelope = kp
        .public_key()
        .seal(b"zid-test:info", b"aad", b"secret payload")
        .unwrap();
    assert_eq!(
        envelope.enc().ciphertext().len(),
        ML_KEM_1024_CIPHERTEXT_LEN
    );
    assert_eq!(
        envelope.ciphertext().len(),
        b"secret payload".len() + AES_256_GCM_TAG_LEN
    );
    let plaintext = kp.open(b"zid-test:info", b"aad", &envelope).unwrap();
    assert_eq!(plaintext.as_slice(), b"secret payload");

    let empty = kp.public_key().seal(b"", b"", b"").unwrap();
    assert!(kp.open(b"", b"", &empty).unwrap().is_empty());
}

#[test]
fn sealing_is_randomized() {
    let pk = machine_keypair(&fixed_neural_key(), 0).public_key();
    let a = pk.seal(b"info", b"", b"same").unwrap();
    let b = pk.seal(b"info", b"", b"same").unwrap();
    assert_ne!(a.enc(), b.enc());
    assert_ne!(a.ciphertext(), b.ciphertext());
}

#[test]
fn open_fails_for_another_context_key_or_changed_bytes() {
    let nk = fixed_neural_key();
    let kp = machine_keypair(&nk, 0);
    let envelope = kp.public_key().seal(b"info", b"aad", b"payload").unwrap();
    let decryption_failed =
        |r: Result<_, CryptoError>| matches!(r, Err(CryptoError::DecryptionFailed));

    assert!(decryption_failed(kp.open(b"other", b"aad", &envelope)));
    assert!(decryption_failed(kp.open(b"info", b"other", &envelope)));
    let other_epoch = machine_keypair(&nk, 1);
    assert!(decryption_failed(
        other_epoch.open(b"info", b"aad", &envelope)
    ));

    let mut bytes = envelope.to_bytes();
    for index in [1, 1 + ML_KEM_1024_CIPHERTEXT_LEN, bytes.len() - 1] {
        bytes[index] ^= 0x01;
        let changed = SealedEnvelope::from_bytes(&bytes).unwrap();
        assert!(
            decryption_failed(kp.open(b"info", b"aad", &changed)),
            "byte {index}"
        );
        bytes[index] ^= 0x01;
    }
    assert!(kp
        .open(
            b"info",
            b"aad",
            &SealedEnvelope::from_bytes(&bytes).unwrap()
        )
        .is_ok());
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
    let envelope = kp.public_key().seal(b"", b"", b"x").unwrap();
    let denied = |e: Option<CryptoError>| {
        matches!(
            e,
            Some(CryptoError::CapabilityDenied {
                capability: "ENCRYPT"
            })
        )
    };
    assert!(denied(kp.open(b"", b"", &envelope).err()));
    assert!(denied(
        kp.receive_export::<32>(envelope.enc(), b"", b"").err()
    ));
}

#[test]
fn send_and_receive_export_agree() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let (enc, sent) = kp
        .public_key()
        .send_export::<32>(b"info", b"session key")
        .unwrap();
    let received = kp
        .receive_export::<32>(&enc, b"info", b"session key")
        .unwrap();
    assert_eq!(*sent, *received);
    let other = kp.receive_export::<32>(&enc, b"info", b"other").unwrap();
    assert_ne!(*sent, *other);
    assert!(matches!(
        kp.public_key().send_export::<8>(b"", b""),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
}

#[test]
fn envelope_encoding_is_strict() {
    let envelope = vector_envelope();
    let bytes = envelope.to_bytes();
    assert_eq!(bytes[0], SEALED_ENVELOPE_VERSION);
    assert_eq!(
        bytes.len(),
        1 + ML_KEM_1024_CIPHERTEXT_LEN + unhex(vector::CT_0).len()
    );
    assert_eq!(SealedEnvelope::from_bytes(&bytes).unwrap(), envelope);

    assert!(SealedEnvelope::from_bytes(&[]).is_err());
    let mut other_version = bytes.clone();
    other_version[0] = 2;
    assert!(matches!(
        SealedEnvelope::from_bytes(&other_version),
        Err(CryptoError::UnknownAlgorithm { id: 2, .. })
    ));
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
