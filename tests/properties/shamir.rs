//! Shamir split and combine: any threshold-sized subset of shares, in any
//! order, recovers the secret, directly and through the shares API.
//!
//! Share coefficients come from `testkit::shamir_split_from_seed` with a
//! seed drawn by proptest, so each case is reproducible. `shamir_split`
//! itself draws them from the OS RNG (proposal 8) and is checked for its
//! parameters here.

use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use zid::{
    derive_identity_signing_key, derive_machine_keypair, derive_machine_keypair_from_shares,
    identity_from_shares, issue_machine_certificate_with_shares, shamir_combine, shamir_split,
    sign_with_shares, verify_shares, CertificateClaims, CertificateExpectations, IdentityId,
    MachineId, NeuralKey, ShamirShare, SigningContext,
};

use crate::{capabilities, config, epoch, fail, id_bytes, message, root_key, validity, Tier};

/// A split: the threshold, the total and an order to visit the shares in.
#[derive(Clone, Debug)]
pub(crate) struct Layout {
    pub(crate) threshold: usize,
    pub(crate) total: usize,
    /// A permutation of `0..total`.
    pub(crate) order: Vec<usize>,
}

impl Layout {
    /// Copies of the first `count` shares in this layout's order.
    pub(crate) fn pick(&self, shares: &[ShamirShare], count: usize) -> Vec<ShamirShare> {
        self.order
            .iter()
            .take(count)
            .filter_map(|&i| shares.get(i).and_then(copy))
            .collect()
    }
}

/// Thresholds `min_threshold..=max_threshold`, totals from the threshold to
/// `max_total`, and a random order.
pub(crate) fn layout(
    min_threshold: usize,
    max_threshold: usize,
    max_total: usize,
) -> impl Strategy<Value = Layout> {
    (min_threshold..=max_threshold)
        .prop_flat_map(move |threshold| (Just(threshold), threshold..=max_total))
        .prop_flat_map(|(threshold, total)| {
            let order = Just((0..total).collect::<Vec<_>>()).prop_shuffle();
            (Just(threshold), Just(total), order)
        })
        .prop_map(|(threshold, total, order)| Layout {
            threshold,
            total,
            order,
        })
}

/// A copy of a share, made the only way there is: through its encoding
/// (`ShamirShare` is not `Clone`).
pub(crate) fn copy(share: &ShamirShare) -> Option<ShamirShare> {
    ShamirShare::from_bytes(&share.to_bytes()).ok()
}

/// A seed for the coefficients of a reproducible split.
pub(crate) fn split_seed() -> impl Strategy<Value = [u8; 32]> + Clone {
    any::<[u8; 32]>()
}

/// Split `secret` with coefficients from `seed`.
pub(crate) fn split(
    secret: &[u8; 32],
    layout: &Layout,
    seed: &[u8; 32],
) -> Result<Vec<ShamirShare>, TestCaseError> {
    zid::testkit::shamir_split_from_seed(secret, layout.total, layout.threshold, seed).map_err(fail)
}

proptest! {
    #![proptest_config(config(Tier::Bytes))]

    /// Every subset of at least `threshold` shares recovers the secret,
    /// taken in the order the layout gives.
    #[test]
    fn every_threshold_subset_recovers_the_secret(
        secret in root_key(),
        layout in layout(2, 5, 8),
        seed in split_seed(),
    ) {
        let shares = split(&secret, &layout, &seed)?;
        prop_assert_eq!(shares.len(), layout.total);
        for mask in 0u32..(1 << layout.total) {
            if (mask.count_ones() as usize) < layout.threshold {
                continue;
            }
            let subset: Vec<ShamirShare> = layout
                .order
                .iter()
                .filter(|&&i| mask & (1 << i) != 0)
                .filter_map(|&i| shares.get(i).and_then(copy))
                .collect();
            let recovered = shamir_combine(&subset).map_err(fail)?;
            prop_assert_eq!(*recovered, secret, "subset mask {:#b}", mask);
        }
    }

    #[test]
    fn shares_recover_the_secret_after_hex_transport(
        secret in root_key(),
        layout in layout(2, 5, 8),
        seed in split_seed(),
    ) {
        let shares = split(&secret, &layout, &seed)?;
        let decoded = layout
            .pick(&shares, layout.threshold)
            .iter()
            .map(|share| ShamirShare::from_hex(&share.to_hex()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        prop_assert_eq!(*shamir_combine(&decoded).map_err(fail)?, secret);
    }

    /// `shamir_split` (OS randomness) succeeds exactly when
    /// 2 <= threshold <= total <= 255, and numbers the shares 1 to total.
    #[test]
    fn split_accepts_exactly_the_valid_parameters(
        secret in root_key(),
        threshold in 0usize..=8,
        total in prop_oneof![0usize..=10, 250usize..=260],
    ) {
        let result = shamir_split(&secret, total, threshold);
        let valid = 2 <= threshold && threshold <= total && total <= 255;
        prop_assert_eq!(result.is_ok(), valid, "threshold {} total {}", threshold, total);
        if let Ok(shares) = result {
            let indices: Vec<usize> = shares.iter().map(|s| usize::from(s.index())).collect();
            prop_assert_eq!(indices, (1..=total).collect::<Vec<_>>());
        }
    }
}

proptest! {
    #![proptest_config(config(Tier::Bytes))]

    /// The seeded split is reproducible: the same secret, layout and seed
    /// give the same shares, and they recover the secret.
    #[test]
    fn seeded_split_is_reproducible(
        secret in root_key(),
        layout in layout(2, 5, 8),
        seed in split_seed(),
    ) {
        let a = split(&secret, &layout, &seed)?;
        let b = split(&secret, &layout, &seed)?;
        for (a, b) in a.iter().zip(&b) {
            prop_assert_eq!(a.to_bytes().to_vec(), b.to_bytes().to_vec());
        }
        prop_assert_eq!(*shamir_combine(&layout.pick(&a, layout.threshold)).map_err(fail)?, secret);
    }
}

proptest! {
    #![proptest_config(config(Tier::Keys))]

    /// Recovery through the shares API, checked against the expected
    /// identity in v3 and v2 form, gives the same identity and machine keys
    /// as deriving them from the root key directly, and so does the
    /// unchecked `identity_from_shares`.
    #[test]
    fn shares_api_matches_direct_derivation(
        root in root_key(),
        layout in layout(2, 4, 5),
        seed in split_seed(),
        identity in id_bytes(),
        machine in id_bytes(),
        epoch in epoch(),
        caps in capabilities(),
    ) {
        let shares = layout.pick(&split(&root, &layout, &seed)?, layout.threshold);
        let nk = NeuralKey::from_bytes(&root);
        let identity = IdentityId::new(identity);
        let machine = MachineId::new(machine);

        let expected = derive_identity_signing_key(&nk, identity).map_err(fail)?.verifying_key();
        for fingerprint in [expected.fingerprint(), expected.fingerprint_v2()] {
            let info = verify_shares(&shares, identity, &fingerprint).map_err(fail)?;
            prop_assert_eq!(&info.verifying_key, &expected);
            prop_assert_eq!(info.fingerprint, expected.fingerprint());
        }
        let unchecked = identity_from_shares(&shares, identity).map_err(fail)?;
        prop_assert_eq!(&unchecked.verifying_key, &expected);

        let direct = derive_machine_keypair(&nk, identity, machine, epoch, caps)
            .map_err(fail)?
            .public_key();
        let from_shares = derive_machine_keypair_from_shares(
            &shares,
            identity,
            &expected.fingerprint(),
            machine,
            epoch,
            caps,
        )
        .map_err(fail)?
        .public_key();
        prop_assert_eq!(from_shares, direct);
    }
}

proptest! {
    #![proptest_config(config(Tier::Signing))]

    #[test]
    fn signature_from_shares_verifies_under_identity_key(
        root in root_key(),
        layout in layout(2, 4, 5),
        seed in split_seed(),
        identity in id_bytes(),
        msg in message(),
    ) {
        let shares = layout.pick(&split(&root, &layout, &seed)?, layout.threshold);
        let identity = IdentityId::new(identity);
        let vk = derive_identity_signing_key(&NeuralKey::from_bytes(&root), identity)
            .map_err(fail)?
            .verifying_key();
        let ctx = SigningContext::identity("property").map_err(fail)?;
        let sig = sign_with_shares(&shares, identity, &vk.fingerprint(), &ctx, &msg).map_err(fail)?;
        prop_assert!(vk.verify(&ctx, &msg, &sig).is_ok());
    }

    /// A certificate issued from shares verifies under the identity key
    /// and the machine key it names.
    #[test]
    fn certificate_from_shares_verifies(
        root in root_key(),
        layout in layout(2, 4, 5),
        seed in split_seed(),
        (identity, machine) in (id_bytes(), id_bytes()),
        epoch in epoch(),
        caps in capabilities(),
        serial in any::<u64>(),
        validity in validity(),
    ) {
        let shares = layout.pick(&split(&root, &layout, &seed)?, layout.threshold);
        let nk = NeuralKey::from_bytes(&root);
        let identity = IdentityId::new(identity);
        let machine = MachineId::new(machine);
        let vk = derive_identity_signing_key(&nk, identity).map_err(fail)?.verifying_key();
        let pk = derive_machine_keypair(&nk, identity, machine, epoch, caps)
            .map_err(fail)?
            .public_key();
        let claims = CertificateClaims {
            identity_id: identity,
            machine_id: machine,
            epoch,
            capabilities: caps,
            serial,
            not_before: validity.0,
            not_after: validity.1,
        };
        let cert = issue_machine_certificate_with_shares(&shares, &vk.fingerprint(), &pk, &claims)
            .map_err(fail)?;
        let verified = cert
            .verify(&CertificateExpectations {
                identity_key: &vk,
                machine_key: &pk,
                identity_id: identity,
                machine_id: machine,
                min_epoch: epoch,
                min_serial: serial,
                now: validity.0,
                required_capabilities: caps,
            })
            .map_err(fail)?;
        prop_assert_eq!(verified.claims(), &claims);
    }
}
