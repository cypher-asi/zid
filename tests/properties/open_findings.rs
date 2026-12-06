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
//! `machine_did_covers_kem_key` (the DID part of code H1),
//! `machine_did_differs_from_identity_did_of_same_key` (the DID half of
//! code M2) and `certificate_authenticates_capabilities_and_epoch` (the rest
//! of code H1: capabilities and epoch stay out of the DID and are
//! authenticated by the identity-signed machine certificate).
//!
//! Not covered yet:
//! - Proposal 12 adds the expected identity to `verify_shares`,
//!   `sign_with_shares` and `derive_machine_keypair_from_shares`. Switching
//!   on `recovery_never_yields_other_identity` means passing it there.
//! - Code L6 (`from_did` is quadratic) is about time, which a deterministic
//!   test cannot measure, and code L8 is intended behaviour under proposal 7.

use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::TestCaseError;
use zid::{
    derive_identity_signing_key, derive_machine_keypair, derive_machine_keypair_from_shares,
    shamir_combine, sign_with_shares, verify_shares, IdentityId, IdentitySigningKey,
    MachineCertificate, MachineId, MachineKeyCapabilities, MachineKeyPair, MachinePublicKey,
    NeuralKey, ShamirShare, SigningContext,
};

use crate::shamir::{layout, split, Layout};
use crate::{capabilities, config, distinct_pair, epoch, fail, id_bytes, root_key, Tier};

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
            damaged.push(original.clone());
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

    /// A machine's DID must cover its ML-KEM key: put another machine's
    /// ML-KEM key into a machine's encoding, and the result either fails to
    /// decode or has a different DID. The key is found by searching for its
    /// bytes, so the test keeps working when the encoding changes. Fixed by
    /// proposal 11 (code H1).
    #[test]
    fn machine_did_covers_kem_key(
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
            prop_assert_ne!(decoded.did(), victim.did());
        }
    }

    /// A share whose x-coordinate (its last byte) is 0 must be refused: with
    /// it, interpolation at 0 returns the forged share's bytes, so one
    /// tampered share would choose the root key.
    #[test]
    #[ignore = "code H2 (docs/security-review-post-quantum.md, Part 2): a share with x = 0 \
                chooses the recovered secret; fixed by proposal 7 (docs/upstream-proposals.md)"]
    fn share_with_x_zero_is_refused(
        secret in root_key(),
        chosen in root_key(),
        index in 1u8..=u8::MAX,
        rng_seed in any::<u64>(),
    ) {
        let layout = Layout { threshold: 2, total: 3, order: vec![0, 1, 2] };
        let honest = layout.pick(&split(&secret, &layout, rng_seed)?, 1);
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
    #[ignore = "code H2 (docs/security-review-post-quantum.md, Part 2): shares have no \
                integrity; fixed by the share checksum of proposal 7 (docs/upstream-proposals.md)"]
    fn corrupted_share_never_recovers_other_secret(
        secret in root_key(),
        layout in layout(2, 5, 8),
        rng_seed in any::<u64>(),
        share in any::<Index>(),
        byte in any::<Index>(),
        bit in 0u8..8,
    ) {
        let shares = split(&secret, &layout, rng_seed)?;
        let picked = layout.pick(&shares, layout.threshold);
        if let Some(damaged) = flip_bit(&picked, share, byte, bit)? {
            if let Ok(recovered) = shamir_combine(&damaged) {
                prop_assert_eq!(*recovered, secret, "a corrupted share gave another secret");
            }
        }
    }

    /// The same ML-DSA key used as an identity key and as a machine key must
    /// have two different DIDs: the role is part of what a DID names.
    ///
    /// The signature half of code M2 is fixed by proposal 13 (signing
    /// contexts, `tests/it/signatures.rs`); the DID half by the role byte in
    /// the v3 fingerprint of proposal 11.
    #[test]
    fn machine_did_differs_from_identity_did_of_same_key(
        sign_seed in any::<[u8; 32]>(),
        kem_seed in any::<[u8; 64]>(),
        caps in capabilities(),
        epoch in epoch(),
    ) {
        let machine = MachineKeyPair::from_seeds(&sign_seed, &kem_seed, caps, epoch).public_key();
        let identity = IdentitySigningKey::from_seed(&sign_seed).verifying_key();
        // Precondition: both hold the same ML-DSA-87 key.
        prop_assert_eq!(machine.ml_dsa_bytes(), identity.ml_dsa_bytes());
        prop_assert_ne!(machine.did(), identity.did());
    }

    /// Capabilities and epoch are not in the machine's DID; a certificate
    /// signed by the identity key authenticates them. A certificate whose
    /// encoded capabilities or epoch were changed never verifies, and one
    /// for another machine key never verifies for this one.
    #[test]
    fn certificate_authenticates_capabilities_and_epoch(
        identity_seed in any::<[u8; 32]>(),
        (sign_seed, other_sign_seed) in distinct_pair(any::<[u8; 32]>()),
        kem_seed in any::<[u8; 64]>(),
        (caps, other_caps) in distinct_pair(capabilities()),
        (epoch, other_epoch) in distinct_pair(epoch()),
        (identity, machine) in (id_bytes(), id_bytes()),
    ) {
        let identity_key = IdentitySigningKey::from_seed(&identity_seed);
        let vk = identity_key.verifying_key();
        let pair = MachineKeyPair::from_seeds(&sign_seed, &kem_seed, caps, epoch);
        let pk = pair.public_key();
        let cert = MachineCertificate::issue(
            &identity_key,
            IdentityId::new(identity),
            &pk,
            MachineId::new(machine),
            pair.epoch(),
            pair.capabilities(),
        )
        .map_err(fail)?;
        prop_assert!(cert.verify(&vk, &pk).is_ok());
        let bytes = cert.to_bytes();
        let decoded = MachineCertificate::from_bytes(&bytes).map_err(fail)?;
        prop_assert!(decoded.verify(&vk, &pk).is_ok());
        prop_assert_eq!(decoded.capabilities(), caps);
        prop_assert_eq!(decoded.epoch(), epoch);

        // Where the epoch and capabilities sit in the encoding: found by
        // searching for the signed identity and machine ids before them.
        let ids = [&identity[..], &machine[..]].concat();
        let at = position(&bytes, &ids)
            .ok_or_else(|| TestCaseError::fail("ids not found in the certificate"))?
            + ids.len();
        let mut changed_epoch = bytes.clone();
        changed_epoch[at..at + 8].copy_from_slice(&other_epoch.to_be_bytes());
        let mut changed_caps = bytes.clone();
        changed_caps[at + 8..at + 12].copy_from_slice(&other_caps.bits().to_be_bytes());
        for changed in [changed_epoch, changed_caps] {
            if let Ok(forged) = MachineCertificate::from_bytes(&changed) {
                prop_assert!(forged.verify(&vk, &pk).is_err(), "a changed certificate verified");
            }
        }

        let other = MachineKeyPair::from_seeds(&other_sign_seed, &kem_seed, caps, epoch);
        prop_assert!(cert.verify(&vk, &other.public_key()).is_err());
    }
}

proptest! {
    #![proptest_config(config(Tier::Signing))]

    /// Recovery from damaged shares (one flipped bit, or one share too few)
    /// returns an error or the true identity, signature and machine key;
    /// never those of another root key.
    #[test]
    #[ignore = "code H2 (docs/security-review-post-quantum.md, Part 2): recovery never checks \
                the identity; fixed by proposal 12 (docs/upstream-proposals.md)"]
    fn recovery_never_yields_other_identity(
        root in root_key(),
        layout in layout(2, 4, 5),
        rng_seed in any::<u64>(),
        damage in damage(),
        identity in id_bytes(),
        machine in id_bytes(),
    ) {
        let shares = split(&root, &layout, rng_seed)?;
        let Some(damaged) = damaged_shares(&shares, &layout, &damage)? else {
            return Ok(());
        };
        let nk = NeuralKey::from_bytes(&root);
        let identity = IdentityId::new(identity);
        let machine = MachineId::new(machine);
        let caps = MachineKeyCapabilities::FULL_DEVICE;
        let expected = derive_identity_signing_key(&nk, identity).map_err(fail)?.verifying_key();

        if let Ok(info) = verify_shares(&damaged, identity) {
            prop_assert_eq!(info.did, expected.did(), "verify_shares gave another identity");
        }
        let ctx = SigningContext::identity("recovery").map_err(fail)?;
        if let Ok(sig) = sign_with_shares(&damaged, identity, &ctx, b"recovery") {
            prop_assert!(
                expected.verify(&ctx, b"recovery", &sig).is_ok(),
                "sign_with_shares signed with another key"
            );
        }
        if let Ok(pair) = derive_machine_keypair_from_shares(&damaged, identity, machine, 0, caps) {
            let direct = derive_machine_keypair(&nk, identity, machine, 0, caps).map_err(fail)?;
            prop_assert_eq!(
                pair.public_key(),
                direct.public_key(),
                "derive_machine_keypair_from_shares gave another key"
            );
        }
    }
}
