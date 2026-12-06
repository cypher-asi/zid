//! Property tests for zid's invariants.
//!
//! This target belongs to this repo, not to the-grid. (In 0.4.0, `src/` and
//! `tests/it/` were copies of the grid's `crates/zid`; from 0.5.0 they
//! diverge and the review's fixes land here.)
//!
//! - `derivation`: distinct root keys, identity ids, machine ids, epochs and
//!   roles give distinct keys and DIDs; capabilities never change key
//!   material.
//! - `encoding`: every public encoded type, DIDs included, round-trips
//!   through its encoding and is decoded strictly.
//! - `shamir`: any threshold-sized subset of shares, in any order, recovers
//!   the secret, directly and through the shares API.
//! - `open_findings`: invariants that zid 0.4.0 breaks, each written the way
//!   it should pass and naming the finding in
//!   `docs/security-review-post-quantum.md` (Part 2) and the proposal in
//!   `docs/upstream-proposals.md` that fixes it. A test whose fix has not
//!   shipped is `#[ignore]`d; switch it on when the fix ships, and never
//!   rewrite it to pass against the broken behaviour.
//!
//! **Determinism.** Every property runs from the fixed seed [`SEED`] and
//! writes no regression files, so CI runs the same cases every time. Set
//! `PROPTEST_RNG_SEED` or `PROPTEST_CASES` to explore other cases locally;
//! either one replaces the fixed value. Signing and encapsulation still draw
//! OS randomness inside zid, but every property checked on them holds for
//! any randomness.
//!
//! **Case counts** come in three tiers ([`Tier`]) so the target stays fast in
//! a debug build: byte-level properties run many cases, properties that
//! derive ML-DSA-87 or ML-KEM-1024 keys run few, and properties that also
//! sign run fewer.
//!
//! **DID length.** Most strings parsed as DIDs are short. `from_did`
//! refuses a suffix over 67 characters (the longest base58 of a 49-byte v3
//! fingerprint) before decoding it (code L6, proposal 16), so long ones are
//! cheap too; `from_did_refuses_long_suffixes` checks that.

mod derivation;
mod encoding;
mod open_findings;
mod shamir;

use core::fmt::Display;

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestCaseError};
use zid::MachineKeyCapabilities;

/// Fixed proptest seed: the ASCII bytes of `zid-prop`.
pub(crate) const SEED: u64 = 0x7a69_642d_7072_6f70;

/// How expensive one case of a property is, which sets its case count.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Tier {
    /// Hashing, encoding and Shamir arithmetic only.
    Bytes,
    /// Derives ML-DSA-87 or ML-KEM-1024 keys.
    Keys,
    /// Derives keys and signs with ML-DSA-87.
    Signing,
}

impl Tier {
    fn cases(self) -> u32 {
        match self {
            Self::Bytes => 128,
            Self::Keys => 12,
            Self::Signing => 8,
        }
    }

    /// Shrinking re-runs a failing case many times; keep that bounded for
    /// the expensive tiers so a failure is reported in seconds.
    fn max_shrink_iters(self) -> u32 {
        match self {
            Self::Bytes => 1024,
            Self::Keys | Self::Signing => 32,
        }
    }
}

/// The proptest configuration for a property of the given tier.
pub(crate) fn config(tier: Tier) -> Config {
    let mut config = Config {
        failure_persistence: None,
        max_shrink_iters: tier.max_shrink_iters(),
        ..Config::default()
    };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = tier.cases();
    }
    if std::env::var_os("PROPTEST_RNG_SEED").is_none() {
        config.rng_seed = RngSeed::Fixed(SEED);
    }
    config
}

/// Turn an error from zid into a failed test case, keeping its message.
pub(crate) fn fail(error: impl Display) -> TestCaseError {
    TestCaseError::fail(error.to_string())
}

/// Raw bytes of a root key (`NeuralKey::from_bytes` accepts any 32 bytes).
pub(crate) fn root_key() -> impl Strategy<Value = [u8; 32]> + Clone {
    any::<[u8; 32]>()
}

/// Raw bytes of an identity or machine id.
pub(crate) fn id_bytes() -> impl Strategy<Value = [u8; 16]> + Clone {
    any::<[u8; 16]>()
}

/// Two different values drawn from `strategy`.
pub(crate) fn distinct_pair<S>(strategy: S) -> impl Strategy<Value = (S::Value, S::Value)>
where
    S: Strategy + Clone,
    S::Value: PartialEq,
{
    (strategy.clone(), strategy).prop_filter("values must differ", |(a, b)| a != b)
}

/// Any combination of the eight defined capability flags.
pub(crate) fn capabilities() -> impl Strategy<Value = MachineKeyCapabilities> + Clone {
    any::<u8>().prop_map(|bits| MachineKeyCapabilities::from_bits_truncate(u32::from(bits)))
}

/// An epoch, with the extremes drawn often.
pub(crate) fn epoch() -> impl Strategy<Value = u64> + Clone {
    prop_oneof![Just(0u64), Just(u64::MAX), any::<u64>()]
}

/// A message to sign: empty, short or a few hundred bytes.
pub(crate) fn message() -> impl Strategy<Value = Vec<u8>> + Clone {
    proptest::collection::vec(any::<u8>(), 0..300)
}
