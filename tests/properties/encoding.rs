//! Encode/decode round trips and strict decoding for every public encoded
//! type: fingerprints, verifying keys, machine public keys, signatures,
//! encapsulation bundles, Shamir shares, and the serde implementations.

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::TestCaseError;
#[cfg(feature = "serde")]
use serde_test::{assert_de_tokens_error, assert_tokens, Token};
#[cfg(feature = "shamir")]
use zid::ShamirShare;
use zid::{
    CryptoError, EncapBundle, Fingerprint, FingerprintVersion, IdentitySigningKey,
    IdentityVerifyingKey, KemAlgorithm, MachineKeyCapabilities, MachineKeyPair, MachinePublicKey,
    MachinePublicKeyV1, Signature, SignatureAlgorithm, SigningContext, FINGERPRINT_VERSION,
    MACHINE_PUBLIC_KEY_VERSION, ML_DSA_87_SIGNATURE_LEN, ML_DSA_87_VERIFYING_KEY_LEN,
    ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_ENCAPSULATION_KEY_LEN,
};
#[cfg(feature = "serde")]
use zid::{IdentityId, MachineId};

#[cfg(feature = "serde")]
use crate::id_bytes;
use crate::{capabilities, config, distinct_pair, epoch, fail, message, Tier};

/// ML-KEM-1024 modulus.
const KEM_Q: u16 = 3329;

fn machine_key_pair() -> impl Strategy<Value = MachineKeyPair> {
    (
        any::<[u8; 32]>(),
        any::<[u8; 64]>(),
        capabilities(),
        epoch(),
    )
        .prop_map(|(sign_seed, kem_seed, caps, epoch)| {
            MachineKeyPair::from_seeds(&sign_seed, &kem_seed, caps, epoch)
        })
}

/// The v3 fingerprint with the given 48 hash bytes.
fn v3_fingerprint(hash: &[u8; 48]) -> Result<Fingerprint, TestCaseError> {
    let mut bytes = vec![FINGERPRINT_VERSION];
    bytes.extend_from_slice(hash);
    Fingerprint::from_bytes(&bytes).map_err(fail)
}

/// Bytes in the place of an ML-KEM-1024 encapsulation key, and whether
/// they are canonical: either any 1568 bytes (almost never canonical), or
/// 1024 coefficients below q packed 12 bits each, then a 32-byte seed.
fn kem_key_bytes() -> impl Strategy<Value = (Vec<u8>, bool)> {
    prop_oneof![
        vec(any::<u8>(), ML_KEM_1024_ENCAPSULATION_KEY_LEN).prop_map(|bytes| (bytes, false)),
        (vec(0..KEM_Q, 1024), any::<[u8; 32]>()).prop_map(|(coefficients, rho)| {
            let mut bytes = Vec::with_capacity(ML_KEM_1024_ENCAPSULATION_KEY_LEN);
            for pair in coefficients.chunks_exact(2) {
                let (a, b) = (pair[0], pair[1]);
                bytes.push((a & 0xFF) as u8);
                bytes.push(((a >> 8) | ((b & 0x0F) << 4)) as u8);
                bytes.push((b >> 4) as u8);
            }
            bytes.extend_from_slice(&rho);
            (bytes, true)
        }),
    ]
}

/// The version 2 encoding of a machine public key, built by hand:
/// `2 ‖ sig_alg ‖ lp(vk) ‖ kem_alg ‖ lp(ek)`.
fn machine_public_key_v2(sig_alg: u8, vk: &[u8], kem_alg: u8, ek: &[u8]) -> Vec<u8> {
    let lp = |len: usize| u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
    [
        &[MACHINE_PUBLIC_KEY_VERSION, sig_alg][..],
        &lp(vk.len()),
        vk,
        &[kem_alg],
        &lp(ek.len()),
        ek,
    ]
    .concat()
}

/// The version 1 encoding of zid 0.4.0, built by hand (zid no longer
/// writes it): `1 ‖ vk ‖ ek ‖ caps (u32 LE) ‖ epoch (u64 LE)`.
fn machine_public_key_v1(pk: &MachinePublicKey, caps: u32, epoch: u64) -> Vec<u8> {
    [
        &[MachinePublicKeyV1::VERSION][..],
        &pk.ml_dsa_bytes(),
        &pk.ml_kem_bytes(),
        &caps.to_le_bytes(),
        &epoch.to_le_bytes(),
    ]
    .concat()
}

/// Re-encode a decoded version 1 key with what it claims.
fn reencode_v1(key: &MachinePublicKeyV1) -> Vec<u8> {
    machine_public_key_v1(
        key.key(),
        key.claimed_capabilities().bits(),
        key.claimed_epoch(),
    )
}

/// The error of a decoder that met an unknown tag or version byte.
fn is_unknown_algorithm<T>(result: &Result<T, CryptoError>) -> bool {
    matches!(result, Err(CryptoError::UnknownAlgorithm { .. }))
}

/// A decoder is canonical when every input it accepts re-encodes to
/// exactly the same bytes.
fn assert_canonical<T>(
    input: &[u8],
    decoded: Result<T, CryptoError>,
    encode: impl Fn(&T) -> Vec<u8>,
) -> Result<(), TestCaseError> {
    if let Ok(value) = decoded {
        prop_assert_eq!(encode(&value), input.to_vec());
    }
    Ok(())
}

/// Every proper prefix and a few extensions of `encoded` are rejected.
fn assert_wrong_lengths_rejected<T>(
    encoded: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, CryptoError>,
    extra: &[u8],
) -> Result<(), TestCaseError> {
    for len in 0..encoded.len() {
        prop_assert!(
            decode(&encoded[..len]).is_err(),
            "prefix of {len} bytes accepted"
        );
    }
    for len in 1..=extra.len() {
        let mut longer = encoded.to_vec();
        longer.extend_from_slice(&extra[..len]);
        prop_assert!(decode(&longer).is_err(), "{len} extra bytes accepted");
    }
    Ok(())
}

proptest! {
    #![proptest_config(config(Tier::Bytes))]

    #[test]
    fn v2_fingerprint_round_trips(bytes in any::<[u8; 32]>()) {
        let fp = Fingerprint::from_bytes(&bytes).map_err(fail)?;
        prop_assert_eq!(fp.version(), FingerprintVersion::V2);
        prop_assert_eq!(fp.as_bytes(), &bytes[..]);
    }

    #[test]
    fn distinct_v3_hashes_have_distinct_fingerprints((a, b) in distinct_pair(any::<[u8; 48]>())) {
        let fp = v3_fingerprint(&a)?;
        prop_assert_eq!(fp.version(), FingerprintVersion::V3);
        prop_assert_eq!(fp.as_bytes()[0], FINGERPRINT_VERSION);
        prop_assert_eq!(&fp.as_bytes()[1..], &a[..]);
        prop_assert_ne!(fp, v3_fingerprint(&b)?);
        prop_assert_ne!(fp, Fingerprint::from_bytes(&a[..32]).map_err(fail)?);
    }

    #[test]
    fn fingerprint_decoder_is_strict(bytes in vec(any::<u8>(), 0..70)) {
        let result = Fingerprint::from_bytes(&bytes);
        match bytes.len() {
            32 => prop_assert_eq!(result.as_ref().map_err(fail)?.as_bytes(), bytes.as_slice()),
            49 if bytes[0] == FINGERPRINT_VERSION => prop_assert_eq!(result.as_ref().map_err(fail)?.as_bytes(), bytes.as_slice()),
            49 => prop_assert!(is_unknown_algorithm(&result)),
            _ => prop_assert!(result.is_err()),
        }
    }

    #[test]
    fn identity_verifying_key_decoder_is_canonical(
        body in vec(any::<u8>(), IdentityVerifyingKey::ENCODED_LEN - 1),
    ) {
        let mut input = vec![SignatureAlgorithm::MlDsa87.id()];
        input.extend_from_slice(&body);
        assert_canonical(&input, IdentityVerifyingKey::from_bytes(&input), |k| k.to_bytes())?;
    }

    /// Random bytes behind the version byte: almost never well-formed (the
    /// length prefixes are fixed), and never accepted unless canonical.
    #[test]
    fn machine_public_key_decoder_is_canonical(
        body in vec(any::<u8>(), MachinePublicKey::ENCODED_LEN - 1),
    ) {
        let mut input = vec![MACHINE_PUBLIC_KEY_VERSION];
        input.extend_from_slice(&body);
        assert_canonical(&input, MachinePublicKey::from_bytes(&input), |k| k.to_bytes())?;
    }

    /// A well-formed version 2 layout around random keys: accepted exactly
    /// when the ML-KEM key is canonical (every ML-DSA-87 verifying key
    /// encoding is), and then re-encoded unchanged.
    #[test]
    fn machine_public_key_decoder_is_canonical_on_well_formed_layout(
        vk in vec(any::<u8>(), ML_DSA_87_VERIFYING_KEY_LEN),
        (ek, ek_canonical) in kem_key_bytes(),
    ) {
        let input = machine_public_key_v2(1, &vk, 1, &ek);
        prop_assert_eq!(input.len(), MachinePublicKey::ENCODED_LEN);
        prop_assert_eq!(&input[..6], &[2, 1, 0, 0, 0x0A, 0x20][..]);
        prop_assert_eq!(
            &input[6 + vk.len()..11 + vk.len()],
            &[1, 0, 0, 0x06, 0x20][..]
        );
        let decoded = MachinePublicKey::from_bytes(&input);
        if ek_canonical {
            prop_assert!(decoded.is_ok(), "{:?}", decoded.err());
        }
        if let Ok(key) = &decoded {
            prop_assert_eq!(key.ml_dsa_bytes(), vk.clone());
            prop_assert_eq!(key.ml_kem_bytes(), ek.clone());
        }
        assert_canonical(&input, decoded, |k| k.to_bytes())?;
    }

    /// `MachinePublicKeyV1` has no encoder: whatever it accepts must rebuild,
    /// from its keys and claims, to exactly the same bytes.
    #[test]
    fn machine_public_key_v1_decoder_is_canonical(
        vk in vec(any::<u8>(), ML_DSA_87_VERIFYING_KEY_LEN),
        (ek, ek_canonical) in kem_key_bytes(),
        caps in prop_oneof![any::<u32>(), capabilities().prop_map(|c| c.bits())],
        epoch in epoch(),
    ) {
        let input = [
            &[MachinePublicKeyV1::VERSION][..],
            &vk,
            &ek,
            &caps.to_le_bytes(),
            &epoch.to_le_bytes(),
        ]
        .concat();
        prop_assert_eq!(input.len(), MachinePublicKeyV1::ENCODED_LEN);
        let decoded = MachinePublicKeyV1::from_bytes(&input);
        prop_assert_eq!(
            decoded.is_ok(),
            ek_canonical && MachineKeyCapabilities::from_bits(caps).is_some()
        );
        assert_canonical(&input, decoded, reencode_v1)?;
    }

    #[test]
    fn machine_public_key_v1_decoder_is_canonical_on_random_bytes(
        body in vec(any::<u8>(), MachinePublicKeyV1::ENCODED_LEN - 1),
    ) {
        let mut input = vec![MachinePublicKeyV1::VERSION];
        input.extend_from_slice(&body);
        assert_canonical(&input, MachinePublicKeyV1::from_bytes(&input), reencode_v1)?;
    }

    #[test]
    fn signature_decoder_is_canonical(body in vec(any::<u8>(), ML_DSA_87_SIGNATURE_LEN)) {
        let mut input = vec![SignatureAlgorithm::MlDsa87.id()];
        input.extend_from_slice(&body);
        assert_canonical(&input, Signature::from_bytes(&input), |s| s.to_bytes())?;
    }

    #[test]
    fn encap_bundle_round_trips(ciphertext in vec(any::<u8>(), ML_KEM_1024_CIPHERTEXT_LEN)) {
        let bundle = EncapBundle::new(KemAlgorithm::MlKem1024, ciphertext.clone())
            .map_err(fail)?;
        prop_assert_eq!(bundle.algorithm(), KemAlgorithm::MlKem1024);
        prop_assert_eq!(bundle.ciphertext(), ciphertext.as_slice());
        let bytes = bundle.to_bytes();
        prop_assert_eq!(bytes.len(), 1 + ML_KEM_1024_CIPHERTEXT_LEN);
        prop_assert_eq!(bytes[0], KemAlgorithm::MlKem1024.id());
        prop_assert_eq!(EncapBundle::from_bytes(&bytes).map_err(fail)?, bundle);
    }

    #[test]
    fn encap_bundle_rejects_wrong_length(
        ciphertext in vec(any::<u8>(), 0..2 * ML_KEM_1024_CIPHERTEXT_LEN)
            .prop_filter("length must be wrong", |c| c.len() != ML_KEM_1024_CIPHERTEXT_LEN),
    ) {
        prop_assert!(EncapBundle::new(KemAlgorithm::MlKem1024, ciphertext.clone()).is_err());
        let mut bytes = vec![KemAlgorithm::MlKem1024.id()];
        bytes.extend_from_slice(&ciphertext);
        prop_assert!(EncapBundle::from_bytes(&bytes).is_err());
    }

    #[test]
    fn encoded_types_reject_unknown_tags(
        tag in any::<u8>().prop_filter("tag must be unknown", |t| *t != 1),
        ciphertext in vec(any::<u8>(), ML_KEM_1024_CIPHERTEXT_LEN),
    ) {
        // Tag 1 is the only known value of every algorithm tag and of the
        // version 1 machine key; the machine key zid writes is version 2.
        prop_assert_eq!(SignatureAlgorithm::MlDsa87.id(), 1);
        prop_assert_eq!(KemAlgorithm::MlKem1024.id(), 1);
        prop_assert_eq!(MachinePublicKeyV1::VERSION, 1);
        prop_assert_eq!(MACHINE_PUBLIC_KEY_VERSION, 2);
        prop_assert!(SignatureAlgorithm::from_id(tag).is_err());
        prop_assert!(KemAlgorithm::from_id(tag).is_err());

        let mut bundle = vec![tag];
        bundle.extend_from_slice(&ciphertext);
        prop_assert!(is_unknown_algorithm(&EncapBundle::from_bytes(&bundle)));
        let mut vk = vec![tag];
        vk.resize(IdentityVerifyingKey::ENCODED_LEN, 0);
        prop_assert!(is_unknown_algorithm(&IdentityVerifyingKey::from_bytes(&vk)));
        let mut v1 = vec![tag];
        v1.resize(MachinePublicKeyV1::ENCODED_LEN, 0);
        prop_assert!(is_unknown_algorithm(&MachinePublicKeyV1::from_bytes(&v1)));
        if tag != MACHINE_PUBLIC_KEY_VERSION {
            let mut mpk = vec![tag];
            mpk.resize(MachinePublicKey::ENCODED_LEN, 0);
            prop_assert!(is_unknown_algorithm(&MachinePublicKey::from_bytes(&mpk)));
        }
        // Inside a version 2 machine key, both algorithm ids are checked.
        let zeros_vk = [0u8; ML_DSA_87_VERIFYING_KEY_LEN];
        let zeros_ek = [0u8; ML_KEM_1024_ENCAPSULATION_KEY_LEN];
        prop_assert!(is_unknown_algorithm(&MachinePublicKey::from_bytes(
            &machine_public_key_v2(tag, &zeros_vk, 1, &zeros_ek)
        )));
        prop_assert!(is_unknown_algorithm(&MachinePublicKey::from_bytes(
            &machine_public_key_v2(1, &zeros_vk, tag, &zeros_ek)
        )));
        let mut sig = vec![tag];
        sig.resize(1 + ML_DSA_87_SIGNATURE_LEN, 0);
        prop_assert!(is_unknown_algorithm(&Signature::from_bytes(&sig)));
    }

    /// A zid 0.4.0 share, `index ‖ 32 bytes ‖ x` with index and x non-zero,
    /// decodes and re-encodes unchanged.
    #[cfg(feature = "shamir")]
    #[test]
    fn shamir_share_round_trips(
        index in 1u8..=u8::MAX,
        data in any::<[u8; 32]>(),
        x in 1u8..=u8::MAX,
    ) {
        let mut raw = vec![index];
        raw.extend_from_slice(&data);
        raw.push(x);
        let share = ShamirShare::from_bytes(&raw).map_err(fail)?;
        prop_assert_eq!(share.index(), index);
        prop_assert_eq!(share.to_bytes().to_vec(), raw.clone());

        let hex = share.to_hex();
        prop_assert_eq!(hex.len(), 2 * raw.len());
        prop_assert!(hex.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        let from_hex = ShamirShare::from_hex(&hex).map_err(fail)?;
        prop_assert_eq!(from_hex.index(), index);
        prop_assert_eq!(from_hex.to_bytes().to_vec(), raw);
    }

    /// Only 34 bytes (zid 0.4.0, index and x non-zero) and 38 bytes
    /// (version 1, whose checksum the unit tests cover) can decode.
    #[cfg(feature = "shamir")]
    #[test]
    fn shamir_share_rejects_wrong_length_zero_index_or_zero_x(
        index in any::<u8>(),
        data in vec(any::<u8>(), 0..64),
    ) {
        let mut raw = vec![index];
        raw.extend_from_slice(&data);
        let accepted = ShamirShare::from_bytes(&raw).is_ok();
        match raw.len() {
            34 => prop_assert_eq!(accepted, index != 0 && raw.last() != Some(&0)),
            38 => prop_assert!(!accepted || index == 1),
            _ => prop_assert!(!accepted, "{} bytes accepted", raw.len()),
        }
        prop_assert!(ShamirShare::from_bytes(&[]).is_err());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn ids_round_trip_through_serde(identity in id_bytes(), machine in id_bytes()) {
        assert_tokens(&IdentityId::new(identity), &id_tokens("IdentityId", &identity));
        assert_tokens(&MachineId::new(machine), &id_tokens("MachineId", &machine));
        prop_assert_eq!(*IdentityId::from(identity).as_bytes(), identity);
        prop_assert_eq!(*MachineId::from(machine).as_bytes(), machine);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn capabilities_round_trip_through_serde(caps in capabilities()) {
        assert_tokens(&caps, &[Token::U32(caps.bits())]);
    }

    #[test]
    fn unknown_capability_bits_are_rejected(bits in any::<u32>().prop_filter(
        "must set a bit above 0xFF",
        |b| *b > 0xFF,
    )) {
        prop_assert!(MachineKeyCapabilities::from_bits(bits).is_none());
        #[cfg(feature = "serde")]
        assert_de_tokens_error::<MachineKeyCapabilities>(
            &[Token::U32(bits)],
            &format!("unknown machine capability bits {bits:#x}"),
        );
    }
}

/// serde tokens of an id: a newtype struct around a 16-byte array.
#[cfg(feature = "serde")]
fn id_tokens(name: &'static str, bytes: &[u8; 16]) -> Vec<Token> {
    let mut tokens = vec![Token::NewtypeStruct { name }, Token::Tuple { len: 16 }];
    tokens.extend(bytes.iter().map(|&b| Token::U8(b)));
    tokens.push(Token::TupleEnd);
    tokens
}

proptest! {
    #![proptest_config(config(Tier::Keys))]

    #[test]
    fn identity_verifying_key_round_trips(seed in any::<[u8; 32]>(), extra in any::<[u8; 4]>()) {
        let vk = IdentitySigningKey::from_seed(&seed).verifying_key();
        let bytes = vk.to_bytes();
        prop_assert_eq!(bytes.len(), IdentityVerifyingKey::ENCODED_LEN);
        prop_assert_eq!(bytes[0], SignatureAlgorithm::MlDsa87.id());
        prop_assert_eq!(bytes[1..].to_vec(), vk.ml_dsa_bytes());
        let decoded = IdentityVerifyingKey::from_bytes(&bytes).map_err(fail)?;
        prop_assert_eq!(&decoded, &vk);
        prop_assert_eq!(decoded.fingerprint(), vk.fingerprint());
        assert_wrong_lengths_rejected(&bytes, IdentityVerifyingKey::from_bytes, &extra)?;
    }

    /// The public key holds only the two keys: capabilities and epoch stay
    /// with the key pair, and change neither the encoding nor the fingerprint.
    #[test]
    fn machine_public_key_round_trips(
        pair in machine_key_pair(),
        other_caps in capabilities(),
        other_epoch in epoch(),
        extra in any::<[u8; 4]>(),
    ) {
        let pk = pair.public_key();
        let bytes = pk.to_bytes();
        prop_assert_eq!(bytes.len(), MachinePublicKey::ENCODED_LEN);
        prop_assert_eq!(bytes[0], MACHINE_PUBLIC_KEY_VERSION);
        let decoded = MachinePublicKey::from_bytes(&bytes).map_err(fail)?;
        prop_assert_eq!(&decoded, &pk);
        prop_assert_eq!(decoded.fingerprint(), pk.fingerprint());
        assert_wrong_lengths_rejected(&bytes, MachinePublicKey::from_bytes, &extra)?;

        // The 0.4.0 encoding of the same keys, with any claims, reads back
        // as the same key.
        let v1 = machine_public_key_v1(&pk, other_caps.bits(), other_epoch);
        let read = MachinePublicKeyV1::from_bytes(&v1).map_err(fail)?;
        prop_assert_eq!(read.key(), &pk);
        prop_assert_eq!(read.claimed_capabilities(), other_caps);
        prop_assert_eq!(read.claimed_epoch(), other_epoch);
    }

    /// In the version 1 encoding the capabilities are the `u32`
    /// (little-endian) before the 8-byte epoch at the end; any bit above the
    /// eight defined flags is refused.
    #[test]
    fn machine_public_key_v1_rejects_unknown_capability_bits(
        pair in machine_key_pair(),
        bits in any::<u32>().prop_filter("must set a bit above 0xFF", |b| *b > 0xFF),
    ) {
        let bytes = machine_public_key_v1(&pair.public_key(), bits, pair.epoch());
        prop_assert!(matches!(
            MachinePublicKeyV1::from_bytes(&bytes),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }

    #[test]
    fn encapsulation_round_trips_through_bundle_bytes(pair in machine_key_pair()) {
        let pk = pair.public_key();
        let (sent, bundle) = pk.encapsulate().map_err(fail)?;
        let received_bundle = EncapBundle::from_bytes(&bundle.to_bytes()).map_err(fail)?;
        match pair.decapsulate(&received_bundle) {
            Ok(received) => {
                prop_assert!(pair.capabilities().contains(MachineKeyCapabilities::ENCRYPT));
                prop_assert_eq!(sent.expose_raw(), received.expose_raw());
                let sent_key = sent.derive_key::<32>("property", &pk, &bundle).map_err(fail)?;
                let received_key = received
                    .derive_key::<32>("property", &pk, &received_bundle)
                    .map_err(fail)?;
                prop_assert_eq!(*sent_key, *received_key);
            }
            Err(CryptoError::CapabilityDenied { .. }) => {
                prop_assert!(!pair.capabilities().contains(MachineKeyCapabilities::ENCRYPT));
            }
            Err(e) => return Err(fail(e)),
        }
    }
}

proptest! {
    #![proptest_config(config(Tier::Signing))]

    #[test]
    fn signature_round_trips_through_bytes_and_serde(
        seed in any::<[u8; 32]>(),
        (msg, other) in distinct_pair(message()),
        (purpose, other_purpose) in distinct_pair("[a-z0-9._:-]{1,40}"),
        cut in any::<Index>(),
        extra in any::<[u8; 4]>(),
    ) {
        let sk = IdentitySigningKey::from_seed(&seed);
        let vk = sk.verifying_key();
        let ctx = SigningContext::identity(&purpose).map_err(fail)?;
        let sig = sk.sign(&ctx, &msg).map_err(fail)?;
        prop_assert_eq!(sig.algorithm(), SignatureAlgorithm::MlDsa87);
        prop_assert_eq!(sig.as_bytes().len(), ML_DSA_87_SIGNATURE_LEN);

        let bytes = sig.to_bytes();
        prop_assert_eq!(bytes.len(), 1 + ML_DSA_87_SIGNATURE_LEN);
        prop_assert_eq!(bytes[0], SignatureAlgorithm::MlDsa87.id());
        let decoded = Signature::from_bytes(&bytes).map_err(fail)?;
        prop_assert_eq!(&decoded, &sig);
        prop_assert!(vk.verify(&ctx, &msg, &decoded).is_ok());
        prop_assert!(vk.verify(&ctx, &other, &decoded).is_err());
        let other_ctx = SigningContext::identity(&other_purpose).map_err(fail)?;
        prop_assert!(vk.verify(&other_ctx, &msg, &decoded).is_err());
        prop_assert!(vk.verify_legacy(&msg, &decoded).is_err());

        // Decoding fails on length before it looks at the signature, so one
        // random truncation per case covers the length check.
        let short = &bytes[..cut.index(bytes.len())];
        prop_assert!(Signature::from_bytes(short).is_err());
        let mut long = bytes.clone();
        long.extend_from_slice(&extra);
        prop_assert!(Signature::from_bytes(&long).is_err());

        // `Token::Bytes` needs a `'static` slice; leaking a few kilobytes in
        // a test is fine.
        #[cfg(feature = "serde")]
        {
            let leaked: &'static [u8] = Box::leak(bytes.into_boxed_slice());
            assert_tokens(&sig, &[Token::Bytes(leaked)]);
        }
    }
}
