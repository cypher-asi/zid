//! Signed HPKE envelopes through the public API: `seal_signed` and
//! `open_signed`.

use zid::{
    CryptoError, MachineId, MachineKeyCapabilities, MachineKeyPair, MachinePublicKey,
    OpenedEnvelope, SealedEnvelope, SignedEnvelope, SigningContext, Transcript,
    AES_256_GCM_TAG_LEN, MESSAGE_ID_LEN, ML_KEM_1024_CIPHERTEXT_LEN, SIGNED_ENVELOPE_PURPOSE,
    SIGNED_ENVELOPE_VERSION,
};

use crate::{fixed_neural_key, IDENTITY};

const CONTEXT: &[u8] = b"zid-test/v1:message";
const AAD: &[u8] = b"header";
const PLAINTEXT: &[u8] = b"secret payload";

// Byte ranges of the fixed fields of an encoded signed envelope.
const ID_AT: core::ops::Range<usize> = 1..17;
const ENC_AT: core::ops::Range<usize> = 17..1585;
const SIGNATURE_AT: core::ops::Range<usize> = 1585..6213;
const CIPHERTEXT_AT: usize = 6213;

/// A machine of the fixed identity: `tag` picks the machine id.
fn machine(tag: u8, capabilities: MachineKeyCapabilities) -> MachineKeyPair {
    zid::derive_machine_keypair(
        &fixed_neural_key(),
        IDENTITY,
        MachineId::new([tag; 16]),
        0,
        capabilities,
    )
    .unwrap()
}

fn alice() -> MachineKeyPair {
    machine(0xA1, MachineKeyCapabilities::FULL_DEVICE)
}

fn bob() -> MachineKeyPair {
    machine(0xB0, MachineKeyCapabilities::FULL_DEVICE)
}

fn mallory() -> MachineKeyPair {
    machine(0x66, MachineKeyCapabilities::FULL_DEVICE)
}

fn signature_failed(result: Result<OpenedEnvelope, CryptoError>) -> bool {
    matches!(result, Err(CryptoError::SignatureVerifyFailed))
}

fn decryption_failed(result: Result<OpenedEnvelope, CryptoError>) -> bool {
    matches!(result, Err(CryptoError::DecryptionFailed))
}

/// The bytes a sender signs, built from the documented layout with the
/// public `Transcript`.
fn signed_message(
    envelope: &[u8],
    sender: &MachinePublicKey,
    recipient: &MachinePublicKey,
    context: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    Transcript::from_fields(&[
        &[SIGNED_ENVELOPE_VERSION],
        &envelope[ID_AT],
        sender.fingerprint().as_bytes(),
        recipient.fingerprint().as_bytes(),
        context,
        aad,
        &envelope[ENC_AT],
        &envelope[CIPHERTEXT_AT..],
    ])
    .unwrap()
    .into_bytes()
}

#[test]
fn seal_signed_open_signed_round_trip() {
    let (alice, bob) = (alice(), bob());
    let envelope = alice
        .seal_signed(&bob.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap();
    let bytes = envelope.to_bytes();
    assert_eq!(
        bytes.len(),
        SignedEnvelope::MIN_ENCODED_LEN + PLAINTEXT.len()
    );
    assert_eq!(
        SignedEnvelope::MIN_ENCODED_LEN,
        1 + MESSAGE_ID_LEN + ML_KEM_1024_CIPHERTEXT_LEN + 4628 + AES_256_GCM_TAG_LEN
    );
    assert_eq!(bytes[0], SIGNED_ENVELOPE_VERSION);
    assert_eq!(&bytes[ID_AT], envelope.message_id());

    let received = SignedEnvelope::from_bytes(&bytes).unwrap();
    assert_eq!(received, envelope);
    let opened = bob
        .open_signed(&alice.public_key(), CONTEXT, AAD, &received)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), PLAINTEXT);
    assert_eq!(&opened.message_id, envelope.message_id());

    // `aad` and the plaintext may be empty. A machine can seal to itself.
    let empty = alice
        .seal_signed(&alice.public_key(), CONTEXT, b"", b"")
        .unwrap();
    let opened = alice
        .open_signed(&alice.public_key(), CONTEXT, b"", &empty)
        .unwrap();
    assert!(opened.plaintext.is_empty());
}

/// The signature is the sender's, under the machine context
/// `zid:v3:machine:hpke-envelope`, over the documented transcript.
#[test]
fn the_signature_covers_the_documented_transcript() {
    let (alice, bob) = (alice(), bob());
    let bytes = alice
        .seal_signed(&bob.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap()
        .to_bytes();
    let ctx = SigningContext::machine(SIGNED_ENVELOPE_PURPOSE).unwrap();
    assert_eq!(ctx.as_bytes(), b"zid:v3:machine:hpke-envelope");
    let signature = zid::Signature::from_bytes(&bytes[SIGNATURE_AT]).unwrap();
    let message = signed_message(&bytes, &alice.public_key(), &bob.public_key(), CONTEXT, AAD);
    assert!(alice
        .public_key()
        .verify(&ctx, &message, &signature)
        .is_ok());
}

#[test]
fn every_seal_has_a_new_message_id() {
    let (alice, bob) = (alice(), bob());
    let ids: Vec<[u8; MESSAGE_ID_LEN]> = (0..8)
        .map(|_| {
            *alice
                .seal_signed(&bob.public_key(), CONTEXT, AAD, PLAINTEXT)
                .unwrap()
                .message_id()
        })
        .collect();
    for (i, a) in ids.iter().enumerate() {
        assert_ne!(a, &[0u8; MESSAGE_ID_LEN]);
        for b in &ids[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

/// ZID does not refuse a replay: the same envelope opens twice, with the
/// same id, which is what the caller deduplicates on.
#[test]
fn a_replay_opens_with_the_same_message_id() {
    let (alice, bob) = (alice(), bob());
    let envelope = alice
        .seal_signed(&bob.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap();
    let first = bob
        .open_signed(&alice.public_key(), CONTEXT, AAD, &envelope)
        .unwrap();
    let second = bob
        .open_signed(&alice.public_key(), CONTEXT, AAD, &envelope)
        .unwrap();
    assert_eq!(first.message_id, second.message_id);
    assert_eq!(*first.plaintext, *second.plaintext);
}

#[test]
fn open_signed_fails_for_another_sender_recipient_context_or_aad() {
    let (alice, bob, mallory) = (alice(), bob(), mallory());
    let envelope = alice
        .seal_signed(&bob.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap();
    let from_alice = alice.public_key();

    // Not from the sender the recipient names.
    assert!(signature_failed(bob.open_signed(
        &mallory.public_key(),
        CONTEXT,
        AAD,
        &envelope
    )));
    assert!(signature_failed(bob.open_signed(
        &bob.public_key(),
        CONTEXT,
        AAD,
        &envelope
    )));
    // Not for this recipient.
    assert!(signature_failed(mallory.open_signed(
        &from_alice,
        CONTEXT,
        AAD,
        &envelope
    )));
    // Another context or aad.
    assert!(signature_failed(bob.open_signed(
        &from_alice,
        b"zid-test/v1:other",
        AAD,
        &envelope
    )));
    assert!(signature_failed(bob.open_signed(
        &from_alice,
        CONTEXT,
        b"other",
        &envelope
    )));
    assert!(bob
        .open_signed(&from_alice, CONTEXT, AAD, &envelope)
        .is_ok());
}

/// Sender and recipient are both bound to the whole machine key: a key
/// with the same ML-KEM key and another signing key is another machine.
#[test]
fn a_recipient_with_the_same_kem_key_and_another_signing_key_cannot_open() {
    let caps = MachineKeyCapabilities::FULL_DEVICE;
    let recipient = MachineKeyPair::from_seeds(&[1u8; 32], &[9u8; 64], caps, 0);
    let twin = MachineKeyPair::from_seeds(&[2u8; 32], &[9u8; 64], caps, 0);
    assert_eq!(
        recipient.public_key().ml_kem_bytes(),
        twin.public_key().ml_kem_bytes()
    );
    let alice = alice();
    let envelope = alice
        .seal_signed(&recipient.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap();
    assert!(recipient
        .open_signed(&alice.public_key(), CONTEXT, AAD, &envelope)
        .is_ok());
    assert!(signature_failed(twin.open_signed(
        &alice.public_key(),
        CONTEXT,
        AAD,
        &envelope
    )));
}

/// Every byte of an envelope is covered: change one anywhere and it is
/// refused, at decoding or by the signature.
#[test]
fn a_changed_envelope_is_refused() {
    let (alice, bob) = (alice(), bob());
    let bytes = alice
        .seal_signed(&bob.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap()
        .to_bytes();
    let last = bytes.len() - 1;
    for index in [
        ID_AT.start,
        ID_AT.end - 1,
        ENC_AT.start,
        ENC_AT.end - 1,
        SIGNATURE_AT.start + 1,
        SIGNATURE_AT.start + 2000,
        CIPHERTEXT_AT,
        last,
    ] {
        let mut changed = bytes.clone();
        changed[index] ^= 0x01;
        let result = SignedEnvelope::from_bytes(&changed)
            .and_then(|envelope| bob.open_signed(&alice.public_key(), CONTEXT, AAD, &envelope));
        match result {
            Err(CryptoError::SignatureVerifyFailed | CryptoError::InvalidEncoding(_)) => {}
            other => panic!("byte {index}: {other:?}"),
        }
    }
    // Truncated or extended ciphertext.
    for changed in [&bytes[..last], &[&bytes[..], &[0u8][..]].concat()[..]] {
        let envelope = SignedEnvelope::from_bytes(changed).unwrap();
        assert!(signature_failed(bob.open_signed(
            &alice.public_key(),
            CONTEXT,
            AAD,
            &envelope
        )));
    }
}

/// Mallory takes Alice's envelope, removes her signature and signs the
/// same message id, `enc` and ciphertext as his own. His signature is
/// valid, and the envelope still does not open as his: the keys of the
/// envelope were derived with Alice's fingerprint in HPKE's `info`.
#[test]
fn a_stripped_and_re_signed_envelope_does_not_open() {
    let (alice, bob, mallory) = (alice(), bob(), mallory());
    let bytes = alice
        .seal_signed(&bob.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap()
        .to_bytes();

    let ctx = SigningContext::machine(SIGNED_ENVELOPE_PURPOSE).unwrap();
    let message = signed_message(
        &bytes,
        &mallory.public_key(),
        &bob.public_key(),
        CONTEXT,
        AAD,
    );
    let signature = mallory.sign(&ctx, &message).unwrap();
    let mut stolen = bytes.clone();
    stolen[SIGNATURE_AT].copy_from_slice(&signature.to_bytes());
    let stolen = SignedEnvelope::from_bytes(&stolen).unwrap();

    // The signature is Mallory's and verifies; decryption is what fails.
    assert!(decryption_failed(bob.open_signed(
        &mallory.public_key(),
        CONTEXT,
        AAD,
        &stolen
    )));
    // And it is no longer Alice's.
    assert!(signature_failed(bob.open_signed(
        &alice.public_key(),
        CONTEXT,
        AAD,
        &stolen
    )));
}

/// The same with a new message id: Mallory cannot move Alice's ciphertext
/// under an id of his choosing either.
#[test]
fn a_re_signed_envelope_with_another_message_id_does_not_open() {
    let (alice, bob, mallory) = (alice(), bob(), mallory());
    let mut bytes = alice
        .seal_signed(&bob.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap()
        .to_bytes();
    bytes[ID_AT].copy_from_slice(&[0x77; MESSAGE_ID_LEN]);
    let ctx = SigningContext::machine(SIGNED_ENVELOPE_PURPOSE).unwrap();
    for signer in [&alice, &mallory] {
        let message = signed_message(
            &bytes,
            &signer.public_key(),
            &bob.public_key(),
            CONTEXT,
            AAD,
        );
        let mut forged = bytes.clone();
        forged[SIGNATURE_AT].copy_from_slice(&signer.sign(&ctx, &message).unwrap().to_bytes());
        let forged = SignedEnvelope::from_bytes(&forged).unwrap();
        // Even signed by Alice herself, the id is part of the keys.
        assert!(decryption_failed(bob.open_signed(
            &signer.public_key(),
            CONTEXT,
            AAD,
            &forged
        )));
    }
}

#[test]
fn seal_signed_needs_sign_and_open_signed_needs_encrypt() {
    let full = alice();
    let no_sign = machine(0x01, MachineKeyCapabilities::ENCRYPT);
    let no_encrypt = machine(0x02, MachineKeyCapabilities::SIGN);
    let denied = |result: Option<CryptoError>, name: &str| matches!(result, Some(CryptoError::CapabilityDenied { capability }) if capability == name);

    assert!(denied(
        no_sign
            .seal_signed(&full.public_key(), CONTEXT, AAD, PLAINTEXT)
            .err(),
        "SIGN"
    ));
    // A machine without ENCRYPT can still send.
    let envelope = no_encrypt
        .seal_signed(&no_encrypt.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap();
    assert!(denied(
        no_encrypt
            .open_signed(&no_encrypt.public_key(), CONTEXT, AAD, &envelope)
            .err(),
        "ENCRYPT"
    ));
    // The capability is checked first.
    assert!(denied(
        no_sign
            .seal_signed(&full.public_key(), b"", AAD, PLAINTEXT)
            .err(),
        "SIGN"
    ));
}

#[test]
fn an_empty_context_is_refused() {
    let (alice, bob) = (alice(), bob());
    assert!(matches!(
        alice.seal_signed(&bob.public_key(), b"", AAD, PLAINTEXT),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
    let envelope = alice
        .seal_signed(&bob.public_key(), CONTEXT, AAD, PLAINTEXT)
        .unwrap();
    assert!(matches!(
        bob.open_signed(&alice.public_key(), b"", AAD, &envelope),
        Err(CryptoError::InvalidKeyDerivation(_))
    ));
}

#[test]
fn signed_envelope_encoding_is_strict() {
    let (alice, bob) = (alice(), bob());
    let bytes = alice
        .seal_signed(&bob.public_key(), CONTEXT, AAD, b"")
        .unwrap()
        .to_bytes();
    assert_eq!(bytes.len(), SignedEnvelope::MIN_ENCODED_LEN);
    assert_eq!(SIGNED_ENVELOPE_VERSION, 1);

    assert!(matches!(
        SignedEnvelope::from_bytes(&[]),
        Err(CryptoError::InvalidLength { got: 0, .. })
    ));
    for version in [0u8, 2, 0xFF] {
        let mut other = bytes.clone();
        other[0] = version;
        assert!(matches!(
            SignedEnvelope::from_bytes(&other),
            Err(CryptoError::UnknownAlgorithm { id, .. }) if id == version
        ));
    }
    for len in [1, 17, 1585, 6213, bytes.len() - 1] {
        assert!(
            matches!(
                SignedEnvelope::from_bytes(&bytes[..len]),
                Err(CryptoError::InvalidLength { got, .. }) if got == len
            ),
            "length {len}"
        );
    }
    // The signature's algorithm byte.
    let mut algorithm = bytes.clone();
    algorithm[SIGNATURE_AT.start] = 0;
    assert!(matches!(
        SignedEnvelope::from_bytes(&algorithm),
        Err(CryptoError::UnknownAlgorithm { id: 0, .. })
    ));

    // A plain envelope is not a signed one, whatever its length.
    let plain = bob
        .public_key()
        .seal(CONTEXT, AAD, &vec![0u8; 6000])
        .unwrap()
        .to_bytes();
    assert!(SignedEnvelope::from_bytes(&plain).is_err());
    assert!(SealedEnvelope::from_bytes(&bytes).is_err());
}
