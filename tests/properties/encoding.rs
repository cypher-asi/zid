//! Encode/decode round trips and strict decoding for every public encoded
//! type: DIDs, verifying keys, machine public keys, signatures,
//! encapsulation bundles, Shamir shares, and the serde implementations.

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::TestCaseError;
use serde_test::{assert_de_tokens_error, assert_tokens, Token};
use zid::{
    CryptoError, EncapBundle, Fingerprint, FingerprintVersion, IdentityId, IdentitySigningKey,
    IdentityVerifyingKey, KemAlgorithm, MachineId, MachineKeyCapabilities, MachineKeyPair,
    MachinePublicKey, MachinePublicKeyV1, ShamirShare, Signature, SignatureAlgorithm,
    SigningContext, DID_PREFIX, FINGERPRINT_VERSION, MACHINE_PUBLIC_KEY_VERSION,
    ML_DSA_87_SIGNATURE_LEN, ML_DSA_87_VERIFYING_KEY_LEN, ML_KEM_1024_CIPHERTEXT_LEN,
    ML_KEM_1024_ENCAPSULATION_KEY_LEN,
};

use crate::{capabilities, config, distinct_pair, epoch, fail, id_bytes, message, Tier};

/// Base58 of 49 bytes (a v3 fingerprint) is at most 67 characters.
const MAX_DID_LEN: usize = DID_PREFIX.len() + 67;
/// Base58 of 32 bytes (a v2 fingerprint) is at most 44 characters.
const MAX_V2_DID_LEN: usize = DID_PREFIX.len() + 44;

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

/// The patterns below use the base58 alphabet of `did:zid:`,
/// `[1-9A-HJ-NP-Za-km-z]`; suffixes reach 68 characters, one past the 67
/// that `from_did` decodes.
///
/// Strings worth parsing as DIDs, all short: base58 suffixes around the
/// 32-byte (v2, 44 characters) and 49-byte (v3, 66 to 67 characters)
/// lengths, leading `1`s, arbitrary text, and wrong prefixes.
fn did_like() -> impl Strategy<Value = String> {
    prop_oneof![
        "[1-9A-HJ-NP-Za-km-z]{42,45}".prop_map(|s| format!("{DID_PREFIX}{s}")),
        "[1-9A-HJ-NP-Za-km-z]{64,68}".prop_map(|s| format!("{DID_PREFIX}{s}")),
        "1{1,3}[1-9A-HJ-NP-Za-km-z]{40,44}".prop_map(|s| format!("{DID_PREFIX}{s}")),
        "1{1,3}[1-9A-HJ-NP-Za-km-z]{62,65}".prop_map(|s| format!("{DID_PREFIX}{s}")),
        "[1-9A-HJ-NP-Za-km-z]{0,68}".prop_map(|s| format!("{DID_PREFIX}{s}")),
        "\\PC{0,68}".prop_map(|s| format!("{DID_PREFIX}{s}")),
        "[a-z:]{0,12}[1-9A-HJ-NP-Za-km-z]{0,68}",
    ]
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

    /// A v2 fingerprint (zid 0.4.0): any 32 bytes.
    #[test]
    fn fingerprint_v2_did_round_trips(bytes in any::<[u8; 32]>()) {
        let fp = Fingerprint::from_bytes(&bytes).map_err(fail)?;
        prop_assert_eq!(fp.version(), FingerprintVersion::V2);
        let did = fp.to_did();
        prop_assert!(did.starts_with(DID_PREFIX));
        prop_assert!(did.len() <= MAX_V2_DID_LEN, "{} characters", did.len());
        let parsed = Fingerprint::from_did(&did).map_err(fail)?;
        prop_assert_eq!(parsed, fp);
        prop_assert_eq!(parsed.version(), FingerprintVersion::V2);
        prop_assert_eq!(fp.to_string(), did.clone());
        prop_assert!(fp.matches_did(&did).is_ok());
        prop_assert_eq!(fp.as_bytes(), &bytes[..]);
    }

    /// A v3 fingerprint: the version byte, then any 48 bytes. It is never
    /// equal to a v2 fingerprint.
    #[test]
    fn fingerprint_v3_did_round_trips(hash in any::<[u8; 48]>()) {
        let fp = v3_fingerprint(&hash)?;
        prop_assert_eq!(fp.version(), FingerprintVersion::V3);
        prop_assert_eq!(fp.as_bytes().len(), Fingerprint::LEN);
        prop_assert_eq!(fp.as_bytes()[0], FINGERPRINT_VERSION);
        prop_assert_eq!(&fp.as_bytes()[1..], &hash[..]);
        let did = fp.to_did();
        prop_assert!(did.starts_with(DID_PREFIX));
        prop_assert!(did.len() <= MAX_DID_LEN, "{} characters", did.len());
        let parsed = Fingerprint::from_did(&did).map_err(fail)?;
        prop_assert_eq!(parsed, fp);
        prop_assert_eq!(parsed.version(), FingerprintVersion::V3);
        prop_assert_eq!(fp.to_string(), did.clone());
        prop_assert!(fp.matches_did(&did).is_ok());

        let v2 = Fingerprint::from_bytes(&hash[..Fingerprint::V2_LEN]).map_err(fail)?;
        prop_assert_ne!(fp, v2);
        prop_assert!(matches!(
            fp.matches_did(&v2.to_did()),
            Err(CryptoError::FingerprintMismatch)
        ));
        prop_assert!(matches!(
            v2.matches_did(&did),
            Err(CryptoError::FingerprintMismatch)
        ));
    }

    /// Code L6: a suffix over 67 characters is refused whatever it holds,
    /// before base58 decoding (which is quadratic in its input).
    #[test]
    fn from_did_refuses_long_suffixes(suffix in "[1-9A-HJ-NP-Za-km-z]{68,2000}") {
        let did = format!("{DID_PREFIX}{suffix}");
        let refused = matches!(
            Fingerprint::from_did(&did),
            Err(CryptoError::InvalidDid(msg)) if msg.contains("longer than 67")
        );
        prop_assert!(refused);
    }

    #[test]
    fn distinct_fingerprints_have_distinct_dids(
        (a, b) in distinct_pair(any::<[u8; 48]>()),
    ) {
        let (a, b) = (v3_fingerprint(&a)?, v3_fingerprint(&b)?);
        prop_assert_ne!(a.to_did(), b.to_did());
        prop_assert!(matches!(
            a.matches_did(&b.to_did()),
            Err(CryptoError::FingerprintMismatch)
        ));
    }

    /// Only canonical DIDs parse: whatever `from_did` accepts, `to_did`
    /// gives back exactly.
    #[test]
    fn from_did_accepts_only_canonical_dids(did in did_like()) {
        if let Ok(fp) = Fingerprint::from_did(&did) {
            prop_assert_eq!(fp.to_did(), did);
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

    #[test]
    fn ids_round_trip_through_serde(identity in id_bytes(), machine in id_bytes()) {
        assert_tokens(&IdentityId::new(identity), &id_tokens("IdentityId", &identity));
        assert_tokens(&MachineId::new(machine), &id_tokens("MachineId", &machine));
        prop_assert_eq!(*IdentityId::from(identity).as_bytes(), identity);
        prop_assert_eq!(*MachineId::from(machine).as_bytes(), machine);
    }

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
        assert_de_tokens_error::<MachineKeyCapabilities>(
            &[Token::U32(bits)],
            &format!("unknown machine capability bits {bits:#x}"),
        );
    }
}

/// serde tokens of an id: a newtype struct around a 16-byte array.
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
        prop_assert_eq!(decoded.did(), vk.did());
        prop_assert!(decoded.matches_did(&vk.did()).is_ok());
        assert_wrong_lengths_rejected(&bytes, IdentityVerifyingKey::from_bytes, &extra)?;
    }

    /// The public key holds only the two keys: capabilities and epoch stay
    /// with the key pair, and change neither the encoding nor the DID.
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
        prop_assert_eq!(decoded.did(), pk.did());
        prop_assert!(decoded.matches_did(&pk.did()).is_ok());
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
        let leaked: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        assert_tokens(&sig, &[Token::Bytes(leaked)]);
    }
}
