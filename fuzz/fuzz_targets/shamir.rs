//! Shamir split and combine against a second implementation.
//!
//! The first byte picks one of two cases.
//!
//! **Combine.** The rest is cut into 34-byte shares (`index ‖ y ‖ x`, the
//! encoding without a checksum, so every `y` is reachable). `combine`
//! must succeed exactly when there are 2 to 255 shares with distinct x,
//! and then return what `zid_fuzz::reference_combine` computes from the
//! same points.
//!
//! **Split.** A secret, a seed, a share count and a threshold. The split
//! must succeed exactly when `2 <= threshold <= total`, number the shares
//! 1 to `total`, and any `threshold` or more of them, in any order, must
//! combine to the secret (and to the reference's result).

#![no_main]

use libfuzzer_sys::fuzz_target;
use zid::testkit::shamir_split_from_seed;
use zid::{shamir_combine, ShamirShare};
use zid_fuzz::{reference_combine, Input};

const LEGACY_LEN: usize = 34;

/// `(x, y)` of a share, read from its encoding.
fn point(share: &ShamirShare) -> (u8, [u8; 32]) {
    let bytes = share.to_bytes();
    let (x, y) = match bytes.len() {
        // `index ‖ y ‖ x`
        LEGACY_LEN => (bytes[33], &bytes[1..33]),
        // `0x01 ‖ x ‖ y ‖ checksum`
        38 => (bytes[1], &bytes[2..34]),
        other => panic!("a share of {other} bytes"),
    };
    (x, y.try_into().expect("32 bytes"))
}

fn combine_case(mut input: Input<'_>) {
    let shares: Vec<ShamirShare> = input
        .rest()
        .as_chunks::<LEGACY_LEN>()
        .0
        .iter()
        .filter_map(|chunk| ShamirShare::from_bytes(chunk).ok())
        .collect();
    let points: Vec<_> = shares.iter().map(point).collect();
    assert!(
        points.iter().all(|(x, _)| *x != 0),
        "a share at x = 0 decoded"
    );

    let mut xs: Vec<u8> = points.iter().map(|(x, _)| *x).collect();
    xs.sort_unstable();
    xs.dedup();
    let combinable = (2..=255).contains(&shares.len()) && xs.len() == shares.len();

    match shamir_combine(&shares) {
        Ok(secret) => {
            assert!(
                combinable,
                "combined {} shares, {} distinct x",
                shares.len(),
                xs.len()
            );
            assert_eq!(*secret, reference_combine(&points));
        }
        Err(error) => assert!(!combinable, "refused combinable shares: {error}"),
    }
}

fn split_case(mut input: Input<'_>) {
    let secret: [u8; 32] = input.array();
    let seed: [u8; 32] = input.array();
    let total = usize::from(input.byte());
    let threshold = usize::from(input.byte());
    let extra = usize::from(input.byte());

    let valid = 2 <= threshold && threshold <= total;
    let mut shares = match shamir_split_from_seed(&secret, total, threshold, &seed) {
        Ok(shares) => {
            assert!(valid, "split {threshold} of {total}");
            shares
        }
        Err(error) => {
            assert!(!valid, "refused to split {threshold} of {total}: {error}");
            return;
        }
    };
    assert_eq!(shares.len(), total);
    for (position, share) in shares.iter().enumerate() {
        assert_eq!(usize::from(share.index()), position + 1);
        assert_eq!(usize::from(point(share).0), position + 1);
    }

    // Shuffle with the rest of the input, then take `threshold` shares or
    // a few more from the front.
    for position in (1..shares.len()).rev() {
        let other = usize::from(input.byte()) % (position + 1);
        shares.swap(position, other);
    }
    let count = threshold + extra % (total - threshold + 1);
    let chosen = &shares[..count];
    let recovered = shamir_combine(chosen).expect("threshold shares combine");
    assert_eq!(*recovered, secret);
    let points: Vec<_> = chosen.iter().map(point).collect();
    assert_eq!(reference_combine(&points), secret);
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    if input.byte() & 1 == 0 {
        combine_case(input);
    } else {
        split_case(input);
    }
});
