use core::ops::Range;

use zid::{
    CertificateClaims, CertificateExpectations, CertificateRejection, CryptoError,
    FingerprintVersion, IdentityId, IdentitySigningKey, IdentityVerifyingKey, MachineCertificate,
    MachineId, MachineKeyCapabilities, MachineKeyPair, MachinePublicKey, Signature, SigningContext,
    VerifiedCertificate, MACHINE_CERTIFICATE_PURPOSE, MACHINE_CERTIFICATE_VERSION,
};

use crate::{fixed_neural_key, machine_keypair, IDENTITY, MACHINE};

// Byte ranges of the fields of an encoded certificate (version 2).
const IDENTITY_FP_LEN: Range<usize> = 1..5;
const IDENTITY_FP: Range<usize> = 5..54;
const IDENTITY_ID: Range<usize> = 54..70;
const MACHINE_ID: Range<usize> = 70..86;
const EPOCH: Range<usize> = 86..94;
const CAPABILITIES: Range<usize> = 94..98;
const SERIAL: Range<usize> = 98..106;
const NOT_BEFORE: Range<usize> = 106..114;
const NOT_AFTER: Range<usize> = 114..122;
const MACHINE_FP_LEN: Range<usize> = 122..126;
const MACHINE_FP: Range<usize> = 126..175;
const SIGNATURE_LEN: Range<usize> = 175..179;
const SIGNATURE: Range<usize> = 179..4807;
/// The bytes the identity signs.
const SIGNED: Range<usize> = 0..175;

const EPOCH_VALUE: u64 = 3;
const SERIAL_VALUE: u64 = 41;
/// 2026-12-01T00:00:00Z and one year later.
const NOT_BEFORE_VALUE: u64 = 1_796_083_200;
const NOT_AFTER_VALUE: u64 = NOT_BEFORE_VALUE + 365 * 86_400;
/// A moment inside the validity.
const NOW: u64 = NOT_BEFORE_VALUE + 86_400;

struct Fixture {
    identity: IdentitySigningKey,
    vk: IdentityVerifyingKey,
    pair: MachineKeyPair,
    machine: MachinePublicKey,
    cert: MachineCertificate,
}

fn claims(pair: &MachineKeyPair) -> CertificateClaims {
    CertificateClaims {
        identity_id: IDENTITY,
        machine_id: MACHINE,
        epoch: pair.epoch(),
        capabilities: pair.capabilities(),
        serial: SERIAL_VALUE,
        not_before: NOT_BEFORE_VALUE,
        not_after: NOT_AFTER_VALUE,
    }
}

/// A certificate issued by a derived identity key for a derived machine
/// key, with the key pair's epoch and capabilities.
fn fixture() -> Fixture {
    let nk = fixed_neural_key();
    let identity = zid::derive_identity_signing_key(&nk, IDENTITY).unwrap();
    let pair = machine_keypair(&nk, EPOCH_VALUE);
    let machine = pair.public_key();
    let cert = MachineCertificate::issue(&identity, &machine, &claims(&pair)).unwrap();
    Fixture {
        vk: identity.verifying_key(),
        identity,
        pair,
        machine,
        cert,
    }
}

impl Fixture {
    /// What a verifier that knows this machine expects, with nothing
    /// tightened: the certificate's own epoch and serial as the minimum.
    fn expectations(&self) -> CertificateExpectations<'_> {
        CertificateExpectations {
            identity_key: &self.vk,
            machine_key: &self.machine,
            identity_id: IDENTITY,
            machine_id: MACHINE,
            min_epoch: EPOCH_VALUE,
            min_serial: SERIAL_VALUE,
            now: NOW,
            required_capabilities: MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT,
        }
    }
}

/// `bytes` with `range` replaced by `value`.
fn with(bytes: &[u8], range: Range<usize>, value: &[u8]) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[range].copy_from_slice(value);
    changed
}

fn rejected(result: Result<VerifiedCertificate, CryptoError>) -> CertificateRejection {
    match result {
        Err(CryptoError::CertificateRejected(reason)) => reason,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[test]
fn issued_certificate_verifies() {
    let f = fixture();
    let verified = f.cert.verify(&f.expectations()).unwrap();

    assert_eq!(verified.identity_fingerprint(), &f.vk.fingerprint());
    assert_eq!(
        verified.identity_fingerprint().version(),
        FingerprintVersion::V3
    );
    assert_eq!(verified.identity_id(), IDENTITY);
    assert_eq!(verified.machine_id(), MACHINE);
    assert_eq!(verified.epoch(), f.pair.epoch());
    assert_eq!(verified.epoch(), EPOCH_VALUE);
    assert_eq!(verified.capabilities(), f.pair.capabilities());
    assert_eq!(verified.capabilities(), MachineKeyCapabilities::FULL_DEVICE);
    assert_eq!(verified.serial(), SERIAL_VALUE);
    assert_eq!(verified.not_before(), NOT_BEFORE_VALUE);
    assert_eq!(verified.not_after(), NOT_AFTER_VALUE);
    assert_eq!(verified.claims(), &claims(&f.pair));
    assert_eq!(verified.machine_fingerprint(), &f.machine.fingerprint());

    // Before verification a certificate says only which keys it claims to
    // be about.
    assert_eq!(f.cert.claimed_identity_fingerprint(), &f.vk.fingerprint());
    assert_eq!(
        f.cert.claimed_machine_fingerprint(),
        &f.machine.fingerprint()
    );

    // The signature is the identity key's, under its machine-cert context,
    // over the encoding up to the signature field.
    let ctx = SigningContext::identity(MACHINE_CERTIFICATE_PURPOSE).unwrap();
    assert_eq!(ctx.as_bytes(), b"zid:v3:identity:machine-cert");
    let bytes = f.cert.to_bytes();
    let signature = Signature::from_bytes(&bytes[SIGNATURE]).unwrap();
    assert!(f.vk.verify(&ctx, &bytes[SIGNED], &signature).is_ok());
}

#[test]
fn certificate_round_trips_through_bytes() {
    let f = fixture();
    let bytes = f.cert.to_bytes();
    assert_eq!(bytes.len(), MachineCertificate::ENCODED_LEN);
    assert_eq!(bytes.len(), 4807);
    assert_eq!(MACHINE_CERTIFICATE_VERSION, 2);
    assert_eq!(bytes[0], MACHINE_CERTIFICATE_VERSION);
    assert_eq!(&bytes[IDENTITY_FP_LEN], &49u32.to_be_bytes());
    assert_eq!(&bytes[IDENTITY_FP], f.identity.fingerprint().as_bytes());
    assert_eq!(&bytes[IDENTITY_ID], IDENTITY.as_bytes());
    assert_eq!(&bytes[MACHINE_ID], MACHINE.as_bytes());
    assert_eq!(&bytes[EPOCH], &EPOCH_VALUE.to_be_bytes());
    assert_eq!(
        &bytes[CAPABILITIES],
        &MachineKeyCapabilities::FULL_DEVICE.bits().to_be_bytes()
    );
    assert_eq!(&bytes[SERIAL], &SERIAL_VALUE.to_be_bytes());
    assert_eq!(&bytes[NOT_BEFORE], &NOT_BEFORE_VALUE.to_be_bytes());
    assert_eq!(&bytes[NOT_AFTER], &NOT_AFTER_VALUE.to_be_bytes());
    assert_eq!(&bytes[MACHINE_FP_LEN], &49u32.to_be_bytes());
    assert_eq!(&bytes[MACHINE_FP], f.machine.fingerprint().as_bytes());
    assert_eq!(&bytes[SIGNATURE_LEN], &4628u32.to_be_bytes());
    assert_eq!(SIGNATURE.end, bytes.len());

    let decoded = MachineCertificate::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, f.cert);
    assert_eq!(decoded.to_bytes(), bytes);
    let verified = decoded.verify(&f.expectations()).unwrap();
    assert_eq!(verified.claims(), &claims(&f.pair));
}

/// Every signed field is covered: change one in the encoding and the
/// certificate still decodes but no longer verifies.
#[test]
fn changed_fields_fail_verification() {
    let f = fixture();
    let bytes = f.cert.to_bytes();
    let changes = [
        (
            CAPABILITIES,
            MachineKeyCapabilities::SIGN.bits().to_be_bytes().to_vec(),
        ),
        (
            CAPABILITIES,
            MachineKeyCapabilities::empty()
                .bits()
                .to_be_bytes()
                .to_vec(),
        ),
        (EPOCH, (EPOCH_VALUE + 1).to_be_bytes().to_vec()),
        (EPOCH, 0u64.to_be_bytes().to_vec()),
        (IDENTITY_ID, vec![0x99; 16]),
        (MACHINE_ID, vec![0x99; 16]),
        (SERIAL, (SERIAL_VALUE + 1).to_be_bytes().to_vec()),
        (SERIAL, u64::MAX.to_be_bytes().to_vec()),
        (NOT_BEFORE, 0u64.to_be_bytes().to_vec()),
        (NOT_AFTER, u64::MAX.to_be_bytes().to_vec()),
        (NOT_AFTER, (NOT_AFTER_VALUE + 1).to_be_bytes().to_vec()),
    ];
    for (range, value) in changes {
        let changed = with(&bytes, range.clone(), &value);
        let decoded = MachineCertificate::from_bytes(&changed).unwrap();
        assert_ne!(decoded, f.cert, "change at {range:?} had no effect");
        // Whatever the verifier would accept: the signature fails first.
        let mut lenient = f.expectations();
        lenient.min_epoch = 0;
        lenient.min_serial = 0;
        lenient.required_capabilities = MachineKeyCapabilities::empty();
        assert!(
            matches!(
                decoded.verify(&lenient),
                Err(CryptoError::SignatureVerifyFailed)
            ),
            "change at {range:?} verified"
        );
    }
}

/// A certificate names its identity and machine keys by v3 fingerprint;
/// any other key is a fingerprint mismatch.
#[test]
fn other_keys_are_a_fingerprint_mismatch() {
    let f = fixture();
    let nk = fixed_neural_key();
    let mismatch = |cert: &MachineCertificate, vk: &IdentityVerifyingKey, pk: &MachinePublicKey| {
        let mut expected = f.expectations();
        expected.identity_key = vk;
        expected.machine_key = pk;
        matches!(
            cert.verify(&expected),
            Err(CryptoError::FingerprintMismatch)
        )
    };

    let other_identity = zid::derive_identity_signing_key(&nk, IdentityId::new([0x12; 16]))
        .unwrap()
        .verifying_key();
    assert!(mismatch(&f.cert, &other_identity, &f.machine));

    let other_machine = machine_keypair(&nk, EPOCH_VALUE + 1).public_key();
    assert!(mismatch(&f.cert, &f.vk, &other_machine));
    let other_machine_id = zid::derive_machine_keypair(
        &nk,
        IDENTITY,
        MachineId::new([0x23; 16]),
        EPOCH_VALUE,
        MachineKeyCapabilities::FULL_DEVICE,
    )
    .unwrap()
    .public_key();
    assert!(mismatch(&f.cert, &f.vk, &other_machine_id));

    // The certified ML-DSA key with another machine's ML-KEM key.
    let mut swapped = f.machine.to_bytes();
    let ek = other_machine.ml_kem_bytes();
    let ek_at = swapped.len() - ek.len();
    assert_eq!(&swapped[ek_at..], f.machine.ml_kem_bytes().as_slice());
    swapped[ek_at..].copy_from_slice(&ek);
    let swapped = MachinePublicKey::from_bytes(&swapped).unwrap();
    assert_eq!(swapped.ml_dsa_bytes(), f.machine.ml_dsa_bytes());
    assert!(mismatch(&f.cert, &f.vk, &swapped));

    // A certificate the other identity issued for the same machine does
    // not verify against the first identity.
    let other_sk = zid::derive_identity_signing_key(&nk, IdentityId::new([0x12; 16])).unwrap();
    let other_cert = MachineCertificate::issue(&other_sk, &f.machine, &claims(&f.pair)).unwrap();
    let mut expected = f.expectations();
    expected.identity_key = &other_identity;
    assert!(other_cert.verify(&expected).is_ok());
    assert!(mismatch(&other_cert, &f.vk, &f.machine));
}

/// An authentic certificate that is not the one the verifier needs is
/// refused, with the reason. In version 1 each of these verified.
#[test]
fn authentic_certificates_that_miss_an_expectation_are_rejected() {
    let f = fixture();
    let ok = f.expectations();
    assert!(f.cert.verify(&ok).is_ok());

    let mut e = ok;
    e.identity_id = IdentityId::new([0x12; 16]);
    assert_eq!(
        rejected(f.cert.verify(&e)),
        CertificateRejection::IdentityId
    );

    let mut e = ok;
    e.machine_id = MachineId::new([0x23; 16]);
    assert_eq!(rejected(f.cert.verify(&e)), CertificateRejection::MachineId);

    // Epoch: the verifier has seen a rotation to a later epoch.
    let mut e = ok;
    e.min_epoch = EPOCH_VALUE + 1;
    assert_eq!(rejected(f.cert.verify(&e)), CertificateRejection::Epoch);
    e.min_epoch = 0;
    assert!(f.cert.verify(&e).is_ok());

    // Serial: a later certificate replaced this one.
    let mut e = ok;
    e.min_serial = SERIAL_VALUE + 1;
    assert_eq!(rejected(f.cert.verify(&e)), CertificateRejection::Serial);
    e.min_serial = 0;
    assert!(f.cert.verify(&e).is_ok());

    // Time: both ends of the validity are inside it.
    for (now, expected) in [
        (
            NOT_BEFORE_VALUE - 1,
            Some(CertificateRejection::NotYetValid),
        ),
        (0, Some(CertificateRejection::NotYetValid)),
        (NOT_BEFORE_VALUE, None),
        (NOT_AFTER_VALUE, None),
        (NOT_AFTER_VALUE + 1, Some(CertificateRejection::Expired)),
        (u64::MAX, Some(CertificateRejection::Expired)),
    ] {
        let mut e = ok;
        e.now = now;
        match expected {
            Some(reason) => assert_eq!(rejected(f.cert.verify(&e)), reason, "now = {now}"),
            None => assert!(f.cert.verify(&e).is_ok(), "now = {now}"),
        }
    }

    // Capabilities: every required one must be granted; fewer is fine.
    let sign_only = MachineCertificate::issue(
        &f.identity,
        &f.machine,
        &CertificateClaims {
            capabilities: MachineKeyCapabilities::SIGN,
            ..claims(&f.pair)
        },
    )
    .unwrap();
    assert_eq!(
        rejected(sign_only.verify(&ok)),
        CertificateRejection::Capabilities
    );
    let mut e = ok;
    e.required_capabilities = MachineKeyCapabilities::SIGN;
    assert!(sign_only.verify(&e).is_ok());
    e.required_capabilities = MachineKeyCapabilities::empty();
    assert!(sign_only.verify(&e).is_ok());
    e.required_capabilities = MachineKeyCapabilities::ENCRYPT;
    assert_eq!(
        rejected(sign_only.verify(&e)),
        CertificateRejection::Capabilities
    );
}

/// The two certificates of the version 1 finding: for one machine key,
/// an identity once issued a certificate with wide capabilities and later
/// one with narrow capabilities (or the same at an older epoch). Version 1
/// verified both. Now the verifier's minimum serial retires the old one.
#[test]
fn an_older_wider_certificate_no_longer_passes() {
    let f = fixture();
    let wide = MachineCertificate::issue(
        &f.identity,
        &f.machine,
        &CertificateClaims {
            capabilities: MachineKeyCapabilities::FULL_DEVICE,
            serial: 7,
            ..claims(&f.pair)
        },
    )
    .unwrap();
    let narrow = MachineCertificate::issue(
        &f.identity,
        &f.machine,
        &CertificateClaims {
            capabilities: MachineKeyCapabilities::SIGN,
            serial: 8,
            ..claims(&f.pair)
        },
    )
    .unwrap();

    let mut verifier = f.expectations();
    verifier.required_capabilities = MachineKeyCapabilities::SIGN;
    verifier.min_serial = 8;
    assert_eq!(
        narrow.verify(&verifier).unwrap().capabilities(),
        MachineKeyCapabilities::SIGN
    );
    assert_eq!(
        rejected(wide.verify(&verifier)),
        CertificateRejection::Serial
    );
}

/// A rejection is reported only for an authentic certificate: a forged one
/// that would also miss an expectation fails on its signature.
#[test]
fn a_forged_certificate_fails_on_the_signature_not_on_the_reason() {
    let f = fixture();
    let bytes = f.cert.to_bytes();
    let expired = with(&bytes, NOT_AFTER, &NOT_BEFORE_VALUE.to_be_bytes());
    let forged = MachineCertificate::from_bytes(&expired).unwrap();
    assert!(matches!(
        forged.verify(&f.expectations()),
        Err(CryptoError::SignatureVerifyFailed)
    ));
}

#[test]
fn issue_refuses_a_validity_that_ends_before_it_begins() {
    let f = fixture();
    let backwards = CertificateClaims {
        not_before: NOT_AFTER_VALUE,
        not_after: NOT_BEFORE_VALUE,
        ..claims(&f.pair)
    };
    assert!(matches!(
        MachineCertificate::issue(&f.identity, &f.machine, &backwards),
        Err(CryptoError::InvalidEncoding(_))
    ));
    // One second is a validity.
    let instant = CertificateClaims {
        not_before: NOW,
        not_after: NOW,
        ..claims(&f.pair)
    };
    let cert = MachineCertificate::issue(&f.identity, &f.machine, &instant).unwrap();
    assert!(cert.verify(&f.expectations()).is_ok());
}

#[test]
fn certificate_decoding_is_strict() {
    let f = fixture();
    let bytes = f.cert.to_bytes();
    let decode = MachineCertificate::from_bytes;

    assert!(matches!(
        decode(&[]),
        Err(CryptoError::InvalidLength { got: 0, .. })
    ));
    assert!(matches!(
        decode(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(matches!(
        decode(&bytes[..1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        decode(&long),
        Err(CryptoError::InvalidLength { .. })
    ));

    for version in [0, 1, 3, 0xFF] {
        assert!(matches!(
            decode(&with(&bytes, 0..1, &[version])),
            Err(CryptoError::UnknownAlgorithm { id, .. }) if id == version
        ));
    }

    // Only v3 fingerprints: a v2-length length prefix or another
    // fingerprint version byte is refused.
    for range in [IDENTITY_FP_LEN, MACHINE_FP_LEN] {
        assert!(matches!(
            decode(&with(&bytes, range, &32u32.to_be_bytes())),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }
    for at in [IDENTITY_FP.start, MACHINE_FP.start] {
        assert!(matches!(
            decode(&with(&bytes, at..at + 1, &[2])),
            Err(CryptoError::UnknownAlgorithm { id: 2, .. })
        ));
    }

    // Wrong signature length prefix and unknown signature algorithm.
    assert!(matches!(
        decode(&with(&bytes, SIGNATURE_LEN, &4627u32.to_be_bytes())),
        Err(CryptoError::InvalidEncoding(_))
    ));
    assert!(decode(&with(&bytes, SIGNATURE.start..SIGNATURE.start + 1, &[0])).is_err());

    // Capability bits above the eight defined flags.
    for bits in [0x100u32, 0x8000_0000, u32::MAX] {
        assert!(matches!(
            decode(&with(&bytes, CAPABILITIES, &bits.to_be_bytes())),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }

    // A validity that ends before it begins.
    assert!(matches!(
        decode(&with(
            &bytes,
            NOT_AFTER,
            &(NOT_BEFORE_VALUE - 1).to_be_bytes()
        )),
        Err(CryptoError::InvalidEncoding(_))
    ));
}

/// A version 1 certificate (zid 0.5.0 to 0.7.1: no serial, no validity,
/// 4783 bytes) is refused by its version byte.
#[test]
fn version_1_certificates_are_refused() {
    let f = fixture();
    let v2 = f.cert.to_bytes();
    let v1 = [&[1u8][..], &v2[1..SERIAL.start], &v2[NOT_AFTER.end..]].concat();
    assert_eq!(v1.len(), 4783);
    assert!(matches!(
        MachineCertificate::from_bytes(&v1),
        Err(CryptoError::UnknownAlgorithm {
            kind: "machine certificate version",
            id: 1
        })
    ));
}
