//! Shamir split and combine: any threshold-sized subset of shares, in any
//! order, recovers the secret, directly and through the shares API.
//!
//! Share coefficients come from a `StdRng` seeded by proptest, so each case
//! is reproducible. That is fine for a test and wrong for real use (code
//! M3, proposal 8: `shamir_split` should not take a caller RNG at all).

use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use rand::rngs::StdRng;
use rand::SeedableRng;
use zid::{
    derive_identity_signing_key, derive_machine_keypair, derive_machine_keypair_from_shares,
    shamir_combine, shamir_split, sign_with_shares, verify_shares, IdentityId, MachineId,
    NeuralKey, ShamirShare, SigningContext,
};

use crate::{capabilities, config, epoch, fail, id_bytes, message, root_key, Tier};

/// A split: the threshold, the total and an order to visit the shares in.
#[derive(Clone, Debug)]
pub(crate) struct Layout {
    pub(crate) threshold: usize,
    pub(crate) total: usize,
    /// A permutation of `0..total`.
    pub(crate) order: Vec<usize>,
}

impl Layout {
    /// The first `count` shares in this layout's order.
    pub(crate) fn pick(&self, shares: &[ShamirShare], count: usize) -> Vec<ShamirShare> {
        self.order
            .iter()
            .take(count)
            .filter_map(|&i| shares.get(i).cloned())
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

/// Split `secret` with coefficients from a seeded RNG.
pub(crate) fn split(
    secret: &[u8; 32],
    layout: &Layout,
    rng_seed: u64,
) -> Result<Vec<ShamirShare>, TestCaseError> {
    let mut rng = StdRng::seed_from_u64(rng_seed);
    shamir_split(secret, layout.total, layout.threshold, &mut rng).map_err(fail)
}

proptest! {
    #![proptest_config(config(Tier::Bytes))]

    /// Every subset of at least `threshold` shares recovers the secret,
    /// taken in the order the layout gives.
    #[test]
    fn every_threshold_subset_recovers_the_secret(
        secret in root_key(),
        layout in layout(2, 5, 8),
        rng_seed in any::<u64>(),
    ) {
        let shares = split(&secret, &layout, rng_seed)?;
        prop_assert_eq!(shares.len(), layout.total);
        for mask in 0u32..(1 << layout.total) {
            if (mask.count_ones() as usize) < layout.threshold {
                continue;
            }
            let subset: Vec<ShamirShare> = layout
                .order
                .iter()
                .filter(|&&i| mask & (1 << i) != 0)
                .filter_map(|&i| shares.get(i).cloned())
                .collect();
            let recovered = shamir_combine(&subset).map_err(fail)?;
            prop_assert_eq!(*recovered, secret, "subset mask {:#b}", mask);
        }
    }

    #[test]
    fn shares_recover_the_secret_after_hex_transport(
        secret in root_key(),
        layout in layout(2, 5, 8),
        rng_seed in any::<u64>(),
    ) {
        let shares = split(&secret, &layout, rng_seed)?;
        let decoded = layout
            .pick(&shares, layout.threshold)
            .iter()
            .map(|share| ShamirShare::from_hex(&share.to_hex()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        prop_assert_eq!(*shamir_combine(&decoded).map_err(fail)?, secret);
    }

    /// `split` succeeds exactly when 2 <= threshold <= total <= 255, and
    /// numbers the shares 1 to total.
    #[test]
    fn split_accepts_exactly_the_valid_parameters(
        secret in root_key(),
        threshold in 0usize..=8,
        total in prop_oneof![0usize..=10, 250usize..=260],
        rng_seed in any::<u64>(),
    ) {
        let mut rng = StdRng::seed_from_u64(rng_seed);
        let result = shamir_split(&secret, total, threshold, &mut rng);
        let valid = 2 <= threshold && threshold <= total && total <= 255;
        prop_assert_eq!(result.is_ok(), valid, "threshold {} total {}", threshold, total);
        if let Ok(shares) = result {
            let indices: Vec<usize> = shares.iter().map(|s| usize::from(s.index())).collect();
            prop_assert_eq!(indices, (1..=total).collect::<Vec<_>>());
        }
    }
}

proptest! {
    #![proptest_config(config(Tier::Keys))]

    /// Recovery through the shares API gives the same identity and machine
    /// keys as deriving them from the root key directly.
    #[test]
    fn shares_api_matches_direct_derivation(
        root in root_key(),
        layout in layout(2, 4, 5),
        rng_seed in any::<u64>(),
        identity in id_bytes(),
        machine in id_bytes(),
        epoch in epoch(),
        caps in capabilities(),
    ) {
        let shares = layout.pick(&split(&root, &layout, rng_seed)?, layout.threshold);
        let nk = NeuralKey::from_bytes(&root);
        let identity = IdentityId::new(identity);
        let machine = MachineId::new(machine);

        let expected = derive_identity_signing_key(&nk, identity).map_err(fail)?.verifying_key();
        let info = verify_shares(&shares, identity).map_err(fail)?;
        prop_assert_eq!(&info.verifying_key, &expected);
        prop_assert_eq!(info.did, expected.did());

        let direct = derive_machine_keypair(&nk, identity, machine, epoch, caps)
            .map_err(fail)?
            .public_key();
        let from_shares =
            derive_machine_keypair_from_shares(&shares, identity, machine, epoch, caps)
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
        rng_seed in any::<u64>(),
        identity in id_bytes(),
        msg in message(),
    ) {
        let shares = layout.pick(&split(&root, &layout, rng_seed)?, layout.threshold);
        let identity = IdentityId::new(identity);
        let vk = derive_identity_signing_key(&NeuralKey::from_bytes(&root), identity)
            .map_err(fail)?
            .verifying_key();
        let ctx = SigningContext::identity("property").map_err(fail)?;
        let sig = sign_with_shares(&shares, identity, &ctx, &msg).map_err(fail)?;
        prop_assert!(vk.verify(&ctx, &msg, &sig).is_ok());
    }
}
