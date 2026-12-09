use zid::{
    derive_machine_keypair_from_shares, generate_identity, identity_from_shares,
    issue_machine_certificate_with_shares, shamir_combine, shamir_split, sign_with_shares,
    verify_shares, CertificateClaims, CertificateExpectations, CertificateRejection, CryptoError,
    Fingerprint, IdentityBundle, MachineKeyCapabilities, NeuralKey, ShamirShare,
};

use crate::{IDENTITY, MACHINE};

/// The expected identity the way a caller holds it: parsed from the raw bytes
/// stored with the shares.
fn expected(bundle: &IdentityBundle) -> Fingerprint {
    Fingerprint::from_bytes(bundle.fingerprint.as_bytes()).unwrap()
}

#[test]
fn split_and_combine_round_trip() {
    let nk = NeuralKey::generate().unwrap();
    let secret = nk.to_bytes();
    let shares = shamir_split(&secret, 5, 3).unwrap();
    assert_eq!(shares.len(), 5);
    for window in shares.windows(3) {
        assert_eq!(*shamir_combine(window).unwrap(), *secret);
    }
    assert_eq!(*shamir_combine(&shares).unwrap(), *secret);
}

#[test]
fn below_threshold_does_not_recover_secret() {
    let nk = NeuralKey::generate().unwrap();
    let secret = nk.to_bytes();
    let shares = shamir_split(&secret, 5, 3).unwrap();
    if let Ok(recovered) = shamir_combine(&shares[..2]) {
        assert_ne!(*recovered, *secret);
    }
}

#[test]
fn shares_survive_hex_transport() {
    let nk = NeuralKey::generate().unwrap();
    let secret = nk.to_bytes();
    let shares = shamir_split(&secret, 3, 2).unwrap();
    let decoded: Vec<ShamirShare> = shares
        .iter()
        .map(|s| ShamirShare::from_hex(&s.to_hex()).unwrap())
        .collect();
    assert_eq!(*shamir_combine(&decoded[1..]).unwrap(), *secret);
}

#[test]
fn derive_machine_keypair_from_shares_round_trip() {
    let nk = NeuralKey::generate().unwrap();
    let secret = nk.to_bytes();
    let shares = shamir_split(&secret, 5, 3).unwrap();
    let caps = MachineKeyCapabilities::FULL_DEVICE;
    let identity = zid::derive_identity_signing_key(&nk, IDENTITY)
        .unwrap()
        .fingerprint();

    let direct = zid::derive_machine_keypair(&nk, IDENTITY, MACHINE, 4, caps).unwrap();
    let from_shares =
        derive_machine_keypair_from_shares(&shares[1..4], IDENTITY, &identity, MACHINE, 4, caps)
            .unwrap();
    assert_eq!(direct.public_key(), from_shares.public_key());

    let (secret_a, bundle) = direct.public_key().encapsulate().unwrap();
    let secret_b = from_shares.decapsulate(&bundle).unwrap();
    assert_eq!(secret_a.expose_raw(), secret_b.expose_raw());
}

#[test]
fn generate_identity_end_to_end() {
    let bundle = generate_identity(3, 5, IDENTITY).unwrap();
    let identity = expected(&bundle);
    assert_eq!(bundle.shares.len(), 5);
    assert_eq!(bundle.threshold, 3);
    assert_eq!(bundle.fingerprint, bundle.verifying_key.fingerprint());
    assert_eq!(bundle.fingerprint.as_bytes()[0], zid::FINGERPRINT_VERSION);

    let info = verify_shares(&bundle.shares[2..], IDENTITY, &identity).unwrap();
    assert_eq!(info.verifying_key, bundle.verifying_key);
    assert_eq!(info.fingerprint, bundle.fingerprint);

    let ctx = zid::SigningContext::identity("threshold").unwrap();
    let sig =
        sign_with_shares(&bundle.shares[..3], IDENTITY, &identity, &ctx, b"threshold").unwrap();
    assert!(bundle
        .verifying_key
        .verify(&ctx, b"threshold", &sig)
        .is_ok());
    assert!(bundle.verifying_key.verify(&ctx, b"other", &sig).is_err());
}

#[test]
fn shares_for_other_identity_id_give_other_key() {
    let bundle = generate_identity(2, 3, IDENTITY).unwrap();
    let other_id = zid::IdentityId::new([0x33; 16]);
    let other = identity_from_shares(&bundle.shares, other_id).unwrap();
    assert_ne!(other.fingerprint, bundle.fingerprint);
    assert!(matches!(
        verify_shares(&bundle.shares, other_id, &expected(&bundle)),
        Err(CryptoError::FingerprintMismatch)
    ));
}

/// Shares of one identity never act for another: every checking function
/// refuses them with `FingerprintMismatch`, before signing or deriving.
#[test]
fn shares_of_another_identity_are_refused() {
    let bundle = generate_identity(2, 3, IDENTITY).unwrap();
    let other = generate_identity(2, 3, IDENTITY).unwrap();
    let wrong = expected(&other);
    let caps = MachineKeyCapabilities::SIGN;
    let ctx = zid::SigningContext::identity("threshold").unwrap();
    let machine_key =
        zid::derive_machine_keypair(&NeuralKey::generate().unwrap(), IDENTITY, MACHINE, 0, caps)
            .unwrap()
            .public_key();

    let shares = &bundle.shares[..2];
    let results = [
        verify_shares(shares, IDENTITY, &wrong).map(drop),
        sign_with_shares(shares, IDENTITY, &wrong, &ctx, b"m").map(drop),
        derive_machine_keypair_from_shares(shares, IDENTITY, &wrong, MACHINE, 0, caps).map(drop),
        issue_machine_certificate_with_shares(shares, &wrong, &machine_key, &claims(0, caps))
            .map(drop),
    ];
    for result in results {
        assert!(matches!(result, Err(CryptoError::FingerprintMismatch)));
    }
}

#[test]
fn certificate_issued_from_shares_verifies() {
    let bundle = generate_identity(3, 5, IDENTITY).unwrap();
    let identity = expected(&bundle);
    let caps = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT;
    let machine = derive_machine_keypair_from_shares(
        &bundle.shares[2..],
        IDENTITY,
        &identity,
        MACHINE,
        9,
        caps,
    )
    .unwrap();
    let machine_key = machine.public_key();
    let cert = issue_machine_certificate_with_shares(
        &bundle.shares[..3],
        &identity,
        &machine_key,
        &claims(machine.epoch(), machine.capabilities()),
    )
    .unwrap();
    let cert = zid::MachineCertificate::from_bytes(&cert.to_bytes()).unwrap();
    let expectations = CertificateExpectations {
        identity_key: &bundle.verifying_key,
        machine_key: &machine_key,
        identity_id: IDENTITY,
        machine_id: MACHINE,
        min_epoch: 9,
        min_serial: 5,
        now: 1_500,
        required_capabilities: caps,
    };
    let verified = cert.verify(&expectations).unwrap();
    assert_eq!(verified.identity_id(), IDENTITY);
    assert_eq!(verified.machine_id(), MACHINE);
    assert_eq!(verified.epoch(), 9);
    assert_eq!(verified.capabilities(), caps);
    assert_eq!(verified.serial(), 5);

    // Issued from shares or from the key, the same expectations apply.
    assert!(matches!(
        cert.verify(&CertificateExpectations {
            now: 2_001,
            ..expectations
        }),
        Err(CryptoError::CertificateRejected(
            CertificateRejection::Expired
        ))
    ));
}

fn claims(epoch: u64, capabilities: MachineKeyCapabilities) -> CertificateClaims {
    CertificateClaims {
        identity_id: IDENTITY,
        machine_id: MACHINE,
        epoch,
        capabilities,
        serial: 5,
        not_before: 1_000,
        not_after: 2_000,
    }
}

/// A seeded split (testkit) is reproducible and recovers the secret.
#[test]
fn seeded_split_is_reproducible() {
    let secret = [0x5au8; 32];
    let a = zid::testkit::shamir_split_from_seed(&secret, 4, 3, &[1; 32]).unwrap();
    let b = zid::testkit::shamir_split_from_seed(&secret, 4, 3, &[1; 32]).unwrap();
    let c = zid::testkit::shamir_split_from_seed(&secret, 4, 3, &[2; 32]).unwrap();
    for ((a, b), c) in a.iter().zip(&b).zip(&c) {
        assert_eq!(*a.to_bytes(), *b.to_bytes());
        assert_ne!(*a.to_bytes(), *c.to_bytes());
    }
    assert_eq!(*shamir_combine(&a[1..]).unwrap(), secret);
}
