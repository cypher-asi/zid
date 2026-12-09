//! Invariants that zid 0.4.0 breaks, written the way they should pass.
//!
//! Each test names the Part 2 finding of
//! `docs/security-review-post-quantum.md` that it checks and the proposal in
//! `docs/upstream-proposals.md` that fixes it. A test whose fix has not
//! landed yet is `#[ignore]`d and fails today; run those with
//! `cargo test --test properties -- --ignored`. When a fix lands, remove the
//! `#[ignore]` of its test. Never change a test so that it passes against
//! the broken behaviour (review decision 21: no test pins weak behaviour).
//!
//! On since zid 0.5.0 (proposal 11, version 3 identifiers):
//! `machine_fingerprint_covers_kem_key` (the fingerprint part of code H1),
//! `machine_fingerprint_differs_from_identity_fingerprint_of_same_key` (the fingerprint half of
//! code M2) and `certificate_authenticates_capabilities_and_epoch` (the rest
//! of code H1: capabilities and epoch stay out of the fingerprint and are
//! authenticated by the identity-signed machine certificate).
//!
//! On since the shares API change (proposals 7 and 12, code H2):
//! `share_with_x_zero_is_refused`,
//! `corrupted_share_never_recovers_other_secret` and
//! `recovery_never_yields_other_identity`, which passes the expected
//! identity to every function that recovers from shares. No test in this
//! file is ignored any more.
//!
//! Code L8 is intended behaviour under proposal 7.

use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::TestCaseError;
use zid::{
    derive_identity_signing_key, derive_machine_keypair, derive_machine_keypair_from_shares,
    issue_machine_certificate_with_shares, shamir_combine, sign_with_shares, verify_shares,
    CertificateClaims, CertificateExpectations, CertificateRejection, CryptoError, IdentityId,
    IdentitySigningKey, IdentityVerifyingKey, MachineCertificate, MachineId,
    MachineKeyCapabilities, MachineKeyPair, MachinePublicKey, NeuralKey, ShamirShare,
    SigningContext,
};

use crate::shamir::{copy, layout, split, split_seed, Layout};
use crate::{capabilities, config, distinct_pair, epoch, fail, id_bytes, root_key, validity, Tier};

/// What a verifier expects when it wants exactly the certificate that was
/// issued with `claims`, at the start of its validity.
fn expectations<'a>(
    identity_key: &'a IdentityVerifyingKey,
    machine_key: &'a MachinePublicKey,
    claims: &CertificateClaims,
) -> CertificateExpectations<'a> {
    CertificateExpectations {
        identity_key,
        machine_key,
        identity_id: claims.identity_id,
        machine_id: claims.machine_id,
        min_epoch: claims.epoch,
        min_serial: claims.serial,
        now: claims.not_before,
        required_capabilities: claims.capabilities,
    }
}

/// Flip one bit of one share's encoding. `None` when the damaged bytes no
/// longer decode as a share, which already counts as refusing them.
fn flip_bit(
    shares: &[ShamirShare],
    share: Index,
    byte: Index,
    bit: u8,
) -> Result<Option<Vec<ShamirShare>>, TestCaseError> {
    let target = share.index(shares.len());
    let mut damaged = Vec::with_capacity(shares.len());
    for (i, original) in shares.iter().enumerate() {
        if i != target {
            damaged.push(copy(original).ok_or_else(|| TestCaseError::fail("share did not copy"))?);
            continue;
        }
        let mut raw = original.to_bytes().to_vec();
        let at = byte.index(raw.len());
        let flipped = raw
            .get_mut(at)
            .ok_or_else(|| TestCaseError::fail("byte index out of range"))?;
        *flipped ^= 1 << (bit % 8);
        match ShamirShare::from_bytes(&raw) {
            Ok(share) => damaged.push(share),
            Err(_) => return Ok(None),
        }
    }
    Ok(Some(damaged))
}

/// How a set of shares handed to recovery is damaged.
#[derive(Clone, Debug)]
enum Damage {
    /// One bit of one of `threshold` shares is flipped.
    FlipBit { share: Index, byte: Index, bit: u8 },
    /// Only `threshold - 1` shares are given.
    TooFew,
}

fn damage() -> impl Strategy<Value = Damage> {
    prop_oneof![
        (any::<Index>(), any::<Index>(), 0u8..8).prop_map(|(share, byte, bit)| Damage::FlipBit {
            share,
            byte,
            bit
        }),
        Just(Damage::TooFew),
    ]
}

/// The shares recovery receives after `damage`, or `None` when the damage
/// already made a share undecodable.
fn damaged_shares(
    shares: &[ShamirShare],
    layout: &Layout,
    damage: &Damage,
) -> Result<Option<Vec<ShamirShare>>, TestCaseError> {
    match damage {
        Damage::FlipBit { share, byte, bit } => {
            flip_bit(&layout.pick(shares, layout.threshold), *share, *byte, *bit)
        }
        Damage::TooFew => Ok(Some(layout.pick(shares, layout.threshold - 1))),
    }
}

fn machine_key_pair(sign_seed: [u8; 32], kem_seed: [u8; 64]) -> MachineKeyPair {
    MachineKeyPair::from_seeds(&sign_seed, &kem_seed, MachineKeyCapabilities::SIGN, 7)
}

/// Where `needle` starts in `haystack`.
fn position(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

proptest! {
    #![proptest_config(config(Tier::Keys))]

    /// A machine's fingerprint must cover its ML-KEM key: put another machine's
    /// ML-KEM key into a machine's encoding, and the result either fails to
    /// decode or has a different fingerprint. The key is found by searching for its
    /// bytes, so the test keeps working when the encoding changes. Fixed by
    /// proposal 11 (code H1).
    #[test]
    fn machine_fingerprint_covers_kem_key(
        sign_seed in any::<[u8; 32]>(),
        (kem_seed, other_kem_seed) in distinct_pair(any::<[u8; 64]>()),
    ) {
        let victim = machine_key_pair(sign_seed, kem_seed).public_key();
        let other = machine_key_pair(sign_seed, other_kem_seed).public_key();
        let mut forged = victim.to_bytes();
        let kem = victim.ml_kem_bytes();
        let at = position(&forged, &kem)
            .ok_or_else(|| TestCaseError::fail("ML-KEM key not found in the encoding"))?;
        forged[at..at + kem.len()].copy_from_slice(&other.ml_kem_bytes());
        if let Ok(decoded) = MachinePublicKey::from_bytes(&forged) {
            prop_assert_ne!(decoded.fingerprint(), victim.fingerprint());
        }
    }

    /// A share whose x-coordinate (its last byte) is 0 must be refused: with
    /// it, interpolation at 0 returns the forged share's bytes, so one
    /// tampered share would choose the root key.
    #[test]
    fn share_with_x_zero_is_refused(
        secret in root_key(),
        chosen in root_key(),
        index in 1u8..=u8::MAX,
        seed in split_seed(),
    ) {
        let layout = Layout { threshold: 2, total: 3, order: vec![0, 1, 2] };
        let honest = layout.pick(&split(&secret, &layout, &seed)?, 1);
        let mut raw = vec![index];
        raw.extend_from_slice(&chosen);
        raw.push(0);
        if let Ok(forged) = ShamirShare::from_bytes(&raw) {
            let mut shares = honest;
            shares.push(forged);
            prop_assert!(
                shamir_combine(&shares).is_err(),
                "a share with x = 0 was accepted"
            );
        }
    }

    /// A share with one flipped bit is refused or still gives the original
    /// secret; it never gives a different secret.
    #[test]
    fn corrupted_share_never_recovers_other_secret(
        secret in root_key(),
        layout in layout(2, 5, 8),
        seed in split_seed(),
        share in any::<Index>(),
        byte in any::<Index>(),
        bit in 0u8..8,
    ) {
        let shares = split(&secret, &layout, &seed)?;
        let picked = layout.pick(&shares, layout.threshold);
        if let Some(damaged) = flip_bit(&picked, share, byte, bit)? {
            if let Ok(recovered) = shamir_combine(&damaged) {
                prop_assert_eq!(*recovered, secret, "a corrupted share gave another secret");
            }
        }
    }

    /// The same ML-DSA key used as an identity key and as a machine key must
    /// have two different fingerprints: the role is part of what a fingerprint names.
    ///
    /// The signature half of code M2 is fixed by proposal 13 (signing
    /// contexts, `tests/it/signatures.rs`); the fingerprint half by the role byte in
    /// the v3 fingerprint of proposal 11.
    #[test]
    fn machine_fingerprint_differs_from_identity_fingerprint_of_same_key(
        sign_seed in any::<[u8; 32]>(),
        kem_seed in any::<[u8; 64]>(),
        caps in capabilities(),
        epoch in epoch(),
    ) {
        let machine = MachineKeyPair::from_seeds(&sign_seed, &kem_seed, caps, epoch).public_key();
        let identity = IdentitySigningKey::from_seed(&sign_seed).verifying_key();
        // Precondition: both hold the same ML-DSA-87 key.
        prop_assert_eq!(machine.ml_dsa_bytes(), identity.ml_dsa_bytes());
        prop_assert_ne!(machine.fingerprint(), identity.fingerprint());
    }

    /// Capabilities and epoch are not in the machine's fingerprint; a certificate
    /// signed by the identity key authenticates them, with a serial and a
    /// validity. A certificate with any of them changed in the encoding
    /// never verifies, and one for another machine key never verifies for
    /// this one.
    #[test]
    fn certificate_authenticates_its_claims(
        identity_seed in any::<[u8; 32]>(),
        (sign_seed, other_sign_seed) in distinct_pair(any::<[u8; 32]>()),
        kem_seed in any::<[u8; 64]>(),
        (caps, other_caps) in distinct_pair(capabilities()),
        (epoch, other_epoch) in distinct_pair(epoch()),
        (serial, other_serial) in distinct_pair(any::<u64>()),
        (validity, other_validity) in distinct_pair(validity()),
        (identity, machine) in (id_bytes(), id_bytes()),
    ) {
        let identity_key = IdentitySigningKey::from_seed(&identity_seed);
        let vk = identity_key.verifying_key();
        let pair = MachineKeyPair::from_seeds(&sign_seed, &kem_seed, caps, epoch);
        let pk = pair.public_key();
        let claims = CertificateClaims {
            identity_id: IdentityId::new(identity),
            machine_id: MachineId::new(machine),
            epoch: pair.epoch(),
            capabilities: pair.capabilities(),
            serial,
            not_before: validity.0,
            not_after: validity.1,
        };
        let cert = MachineCertificate::issue(&identity_key, &pk, &claims).map_err(fail)?;
        let expected = expectations(&vk, &pk, &claims);
        prop_assert!(cert.verify(&expected).is_ok());
        let bytes = cert.to_bytes();
        let decoded = MachineCertificate::from_bytes(&bytes).map_err(fail)?;
        let verified = decoded.verify(&expected).map_err(fail)?;
        prop_assert_eq!(verified.claims(), &claims);

        // Where the claims sit in the encoding: found by searching for the
        // signed identity and machine ids before them.
        let ids = [&identity[..], &machine[..]].concat();
        let at = position(&bytes, &ids)
            .ok_or_else(|| TestCaseError::fail("ids not found in the certificate"))?
            + ids.len();
        let change = |offset: usize, value: &[u8]| {
            let mut changed = bytes.clone();
            changed[at + offset..at + offset + value.len()].copy_from_slice(value);
            changed
        };
        let changes = [
            change(0, &other_epoch.to_be_bytes()),
            change(8, &other_caps.bits().to_be_bytes()),
            change(12, &other_serial.to_be_bytes()),
            change(
                20,
                &[other_validity.0.to_be_bytes(), other_validity.1.to_be_bytes()].concat(),
            ),
        ];
        // A verifier that would accept any claims: only the signature is
        // left to refuse the change.
        let lenient = CertificateExpectations {
            min_epoch: 0,
            min_serial: 0,
            required_capabilities: MachineKeyCapabilities::empty(),
            ..expected
        };
        for changed in changes {
            prop_assert_ne!(&changed, &bytes);
            if let Ok(forged) = MachineCertificate::from_bytes(&changed) {
                for now in [validity.0, other_validity.0] {
                    let result = forged.verify(&CertificateExpectations { now, ..lenient });
                    prop_assert!(
                        matches!(result, Err(CryptoError::SignatureVerifyFailed)),
                        "a changed certificate verified"
                    );
                }
            }
        }

        let other = MachineKeyPair::from_seeds(&other_sign_seed, &kem_seed, caps, epoch).public_key();
        let for_other = cert.verify(&CertificateExpectations { machine_key: &other, ..expected });
        prop_assert!(
            matches!(for_other, Err(CryptoError::FingerprintMismatch)),
            "a certificate verified for another machine key"
        );
    }

    /// The fix for the finding that version 1 accepted any authentic
    /// certificate: one whose claims fall short of what the verifier
    /// expects is rejected, and never for a reason other than the one
    /// that applies.
    #[test]
    fn certificate_is_checked_against_expectations(
        identity_seed in any::<[u8; 32]>(),
        sign_seed in any::<[u8; 32]>(),
        kem_seed in any::<[u8; 64]>(),
        caps in capabilities(),
        required in capabilities(),
        (epoch, min_epoch) in (epoch(), epoch()),
        (serial, min_serial) in (any::<u64>(), any::<u64>()),
        validity in validity(),
        now in any::<u64>(),
        (identity, machine) in (id_bytes(), id_bytes()),
        (expected_identity, expected_machine) in (id_bytes(), id_bytes()),
        same_ids in any::<bool>(),
    ) {
        let identity_key = IdentitySigningKey::from_seed(&identity_seed);
        let vk = identity_key.verifying_key();
        let pk = MachineKeyPair::from_seeds(&sign_seed, &kem_seed, caps, epoch).public_key();
        let claims = CertificateClaims {
            identity_id: IdentityId::new(identity),
            machine_id: MachineId::new(machine),
            epoch,
            capabilities: caps,
            serial,
            not_before: validity.0,
            not_after: validity.1,
        };
        let cert = MachineCertificate::issue(&identity_key, &pk, &claims).map_err(fail)?;
        let (expected_identity, expected_machine) =
            if same_ids { (identity, machine) } else { (expected_identity, expected_machine) };
        let expected = CertificateExpectations {
            identity_key: &vk,
            machine_key: &pk,
            identity_id: IdentityId::new(expected_identity),
            machine_id: MachineId::new(expected_machine),
            min_epoch,
            min_serial,
            now,
            required_capabilities: required,
        };
        // The model: the first of these that holds, in the documented order.
        let model = if expected_identity != identity {
            Some(CertificateRejection::IdentityId)
        } else if expected_machine != machine {
            Some(CertificateRejection::MachineId)
        } else if epoch < min_epoch {
            Some(CertificateRejection::Epoch)
        } else if serial < min_serial {
            Some(CertificateRejection::Serial)
        } else if now < validity.0 {
            Some(CertificateRejection::NotYetValid)
        } else if now > validity.1 {
            Some(CertificateRejection::Expired)
        } else if !caps.contains(required) {
            Some(CertificateRejection::Capabilities)
        } else {
            None
        };
        match (cert.verify(&expected), model) {
            (Ok(verified), None) => prop_assert_eq!(verified.claims(), &claims),
            (Err(CryptoError::CertificateRejected(got)), Some(want)) => prop_assert_eq!(got, want),
            (got, want) => prop_assert!(false, "verify gave {:?}, the model {:?}", got, want),
        }
    }
}

proptest! {
    #![proptest_config(config(Tier::Signing))]

    /// Recovery from damaged shares (one flipped bit, or one share too few)
    /// returns an error or the true identity, signature, machine key and
    /// certificate; never those of another root key. Fixed by proposal 12:
    /// every call is given the expected identity.
    #[test]
    fn recovery_never_yields_other_identity(
        root in root_key(),
        layout in layout(2, 4, 5),
        seed in split_seed(),
        damage in damage(),
        identity in id_bytes(),
        machine in id_bytes(),
    ) {
        let shares = split(&root, &layout, &seed)?;
        let Some(damaged) = damaged_shares(&shares, &layout, &damage)? else {
            return Ok(());
        };
        let nk = NeuralKey::from_bytes(&root);
        let identity = IdentityId::new(identity);
        let machine = MachineId::new(machine);
        let caps = MachineKeyCapabilities::FULL_DEVICE;
        let expected = derive_identity_signing_key(&nk, identity).map_err(fail)?.verifying_key();
        let fingerprint = expected.fingerprint();

        if let Ok(info) = verify_shares(&damaged, identity, &fingerprint) {
            prop_assert_eq!(info.fingerprint, expected.fingerprint(), "verify_shares gave another identity");
        }
        let ctx = SigningContext::identity("recovery").map_err(fail)?;
        if let Ok(sig) = sign_with_shares(&damaged, identity, &fingerprint, &ctx, b"recovery") {
            prop_assert!(
                expected.verify(&ctx, b"recovery", &sig).is_ok(),
                "sign_with_shares signed with another key"
            );
        }
        let direct = derive_machine_keypair(&nk, identity, machine, 0, caps).map_err(fail)?;
        if let Ok(pair) =
            derive_machine_keypair_from_shares(&damaged, identity, &fingerprint, machine, 0, caps)
        {
            prop_assert_eq!(
                pair.public_key(),
                direct.public_key(),
                "derive_machine_keypair_from_shares gave another key"
            );
        }
        let machine_key = direct.public_key();
        let claims = CertificateClaims {
            identity_id: identity,
            machine_id: machine,
            epoch: 0,
            capabilities: caps,
            serial: 0,
            not_before: 0,
            not_after: u64::MAX,
        };
        if let Ok(cert) =
            issue_machine_certificate_with_shares(&damaged, &fingerprint, &machine_key, &claims)
        {
            prop_assert!(
                cert.verify(&expectations(&expected, &machine_key, &claims)).is_ok(),
                "issue_machine_certificate_with_shares signed with another key"
            );
        }
    }
}
