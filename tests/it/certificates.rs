use core::ops::Range;

use zid::{
    CryptoError, FingerprintVersion, IdentityId, IdentitySigningKey, MachineCertificate, MachineId,
    MachineKeyCapabilities, MachineKeyPair, MachinePublicKey, SignatureAlgorithm, SigningContext,
    MACHINE_CERTIFICATE_PURPOSE, MACHINE_CERTIFICATE_VERSION,
};

use crate::{fixed_neural_key, machine_keypair, IDENTITY, MACHINE};

// Byte ranges of the fields of an encoded certificate (version 1).
const IDENTITY_FP_LEN: Range<usize> = 1..5;
const IDENTITY_FP: Range<usize> = 5..54;
const IDENTITY_ID: Range<usize> = 54..70;
const MACHINE_ID: Range<usize> = 70..86;
const EPOCH: Range<usize> = 86..94;
const CAPABILITIES: Range<usize> = 94..98;
const MACHINE_FP_LEN: Range<usize> = 98..102;
const MACHINE_FP: Range<usize> = 102..151;
const SIGNATURE_LEN: Range<usize> = 151..155;
const SIGNATURE: Range<usize> = 155..4783;
/// The bytes the identity signs.
const SIGNED: Range<usize> = 0..151;

const EPOCH_VALUE: u64 = 3;

struct Fixture {
    identity: IdentitySigningKey,
    pair: MachineKeyPair,
    machine: MachinePublicKey,
    cert: MachineCertificate,
}

/// A certificate issued by a derived identity key for a derived machine
/// key, with the key pair's epoch and capabilities.
fn fixture() -> Fixture {
    let nk = fixed_neural_key();
    let identity = zid::derive_identity_signing_key(&nk, IDENTITY).unwrap();
    let pair = machine_keypair(&nk, EPOCH_VALUE);
    let machine = pair.public_key();
    let cert = MachineCertificate::issue(
        &identity,
        IDENTITY,
        &machine,
        MACHINE,
        pair.epoch(),
        pair.capabilities(),
    )
    .unwrap();
    Fixture {
        identity,
        pair,
        machine,
        cert,
    }
}

/// `bytes` with `range` replaced by `value`.
fn with(bytes: &[u8], range: Range<usize>, value: &[u8]) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[range].copy_from_slice(value);
    changed
}

#[test]
fn issued_certificate_verifies() {
    let f = fixture();
    let vk = f.identity.verifying_key();
    assert!(f.cert.verify(&vk, &f.machine).is_ok());

    assert_eq!(f.cert.identity_fingerprint(), &vk.fingerprint());
    assert_eq!(
        f.cert.identity_fingerprint().version(),
        FingerprintVersion::V3
    );
    assert_eq!(f.cert.identity_id(), IDENTITY);
    assert_eq!(f.cert.machine_id(), MACHINE);
    assert_eq!(f.cert.epoch(), f.pair.epoch());
    assert_eq!(f.cert.epoch(), EPOCH_VALUE);
    assert_eq!(f.cert.capabilities(), f.pair.capabilities());
    assert_eq!(f.cert.capabilities(), MachineKeyCapabilities::FULL_DEVICE);
    assert_eq!(f.cert.machine_fingerprint(), &f.machine.fingerprint());
    assert_eq!(
        f.cert.machine_fingerprint().version(),
        FingerprintVersion::V3
    );
    assert_eq!(f.cert.signature().algorithm(), SignatureAlgorithm::MlDsa87);

    // The signature is the identity key's, under its machine-cert context,
    // over the encoding up to the signature field.
    let ctx = SigningContext::identity(MACHINE_CERTIFICATE_PURPOSE).unwrap();
    assert_eq!(ctx.as_bytes(), b"zid:v3:identity:machine-cert");
    let bytes = f.cert.to_bytes();
    assert!(vk.verify(&ctx, &bytes[SIGNED], f.cert.signature()).is_ok());
}

#[test]
fn certificate_round_trips_through_bytes() {
    let f = fixture();
    let bytes = f.cert.to_bytes();
    assert_eq!(bytes.len(), MachineCertificate::ENCODED_LEN);
    assert_eq!(bytes.len(), 4783);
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
    assert_eq!(&bytes[MACHINE_FP_LEN], &49u32.to_be_bytes());
    assert_eq!(&bytes[MACHINE_FP], f.machine.fingerprint().as_bytes());
    assert_eq!(&bytes[SIGNATURE_LEN], &4628u32.to_be_bytes());
    assert_eq!(&bytes[SIGNATURE], f.cert.signature().to_bytes().as_slice());

    let decoded = MachineCertificate::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, f.cert);
    assert_eq!(decoded.to_bytes(), bytes);
    assert_eq!(decoded.identity_id(), IDENTITY);
    assert_eq!(decoded.machine_id(), MACHINE);
    assert_eq!(decoded.epoch(), EPOCH_VALUE);
    assert_eq!(decoded.capabilities(), MachineKeyCapabilities::FULL_DEVICE);
    assert!(decoded
        .verify(&f.identity.verifying_key(), &f.machine)
        .is_ok());
}

/// Every signed field is covered: change one in the encoding and the
/// certificate still decodes but no longer verifies.
#[test]
fn changed_fields_fail_verification() {
    let f = fixture();
    let vk = f.identity.verifying_key();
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
    ];
    for (range, value) in changes {
        let changed = with(&bytes, range.clone(), &value);
        let decoded = MachineCertificate::from_bytes(&changed).unwrap();
        assert_ne!(decoded, f.cert, "change at {range:?} had no effect");
        assert!(
            matches!(
                decoded.verify(&vk, &f.machine),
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
    let vk = f.identity.verifying_key();
    let mismatch =
        |result: Result<(), CryptoError>| matches!(result, Err(CryptoError::FingerprintMismatch));

    let other_identity = zid::derive_identity_signing_key(&nk, IdentityId::new([0x12; 16]))
        .unwrap()
        .verifying_key();
    assert!(mismatch(f.cert.verify(&other_identity, &f.machine)));

    let other_machine = machine_keypair(&nk, EPOCH_VALUE + 1).public_key();
    assert!(mismatch(f.cert.verify(&vk, &other_machine)));
    let other_machine_id = zid::derive_machine_keypair(
        &nk,
        IDENTITY,
        MachineId::new([0x23; 16]),
        EPOCH_VALUE,
        MachineKeyCapabilities::FULL_DEVICE,
    )
    .unwrap()
    .public_key();
    assert!(mismatch(f.cert.verify(&vk, &other_machine_id)));

    // The certified ML-DSA key with another machine's ML-KEM key.
    let mut swapped = f.machine.to_bytes();
    let ek = other_machine.ml_kem_bytes();
    let ek_at = swapped.len() - ek.len();
    assert_eq!(&swapped[ek_at..], f.machine.ml_kem_bytes().as_slice());
    swapped[ek_at..].copy_from_slice(&ek);
    let swapped = MachinePublicKey::from_bytes(&swapped).unwrap();
    assert_eq!(swapped.ml_dsa_bytes(), f.machine.ml_dsa_bytes());
    assert!(mismatch(f.cert.verify(&vk, &swapped)));

    // A certificate the other identity issued for the same machine does
    // not verify against the first identity.
    let other_sk = zid::derive_identity_signing_key(&nk, IdentityId::new([0x12; 16])).unwrap();
    let other_cert = MachineCertificate::issue(
        &other_sk,
        IDENTITY,
        &f.machine,
        MACHINE,
        EPOCH_VALUE,
        MachineKeyCapabilities::FULL_DEVICE,
    )
    .unwrap();
    assert!(other_cert.verify(&other_identity, &f.machine).is_ok());
    assert!(mismatch(other_cert.verify(&vk, &f.machine)));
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

    for version in [0, 2, 0xFF] {
        assert!(matches!(
            decode(&with(&bytes, 0..1, &[version])),
            Err(CryptoError::UnknownAlgorithm { id, .. }) if id == version
        ));
    }

    // Only v3 fingerprints: a v2-length length prefix, another fingerprint
    // version byte, or a certificate holding v2 fingerprints is refused.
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
    let v2_fingerprints = [
        &bytes[..IDENTITY_FP_LEN.start],
        &32u32.to_be_bytes(),
        f.identity.fingerprint_v2().as_bytes(),
        &bytes[IDENTITY_FP.end..MACHINE_FP_LEN.start],
        &32u32.to_be_bytes(),
        f.machine.fingerprint_v2().as_bytes(),
        &bytes[MACHINE_FP.end..],
    ]
    .concat();
    assert!(decode(&v2_fingerprints).is_err());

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
}
