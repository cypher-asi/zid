//! Does the running time of the Shamir code depend on the secret?
//!
//! `src/sharing` is written so that it does not: secret bytes only go
//! through `gf256::mul` and xor, and hex is encoded and decoded without
//! tables or branches on a digit. The compiler may undo that, so the
//! release build was disassembled and read
//! (`docs/security-review-post-quantum.md`). That covers one compiler on
//! one target. This file measures instead, in whatever build it runs in.
//!
//! **Method** (the one of dudect: Reparaz, Balasch and Verbauwhede, "Dude,
//! is my code constant time?", 2017). Each test times one operation many
//! times on inputs of two classes: a *fixed* class, where the secret bytes
//! are all one value (0x00 or 0xff: the values an early exit or a skipped
//! step treats differently from most others, and constants, on which a
//! CPU predicts every branch that it mispredicts on random bits), and a
//! *random* class, where they are drawn afresh for every run. The classes come in a
//! random order, every run has its own input in its own allocation
//! whatever its class, and no input is made while the clock runs.
//! Welch's t statistic then compares the two sets of times, over all runs
//! and again with the slowest runs left out (interrupts and migrations
//! land there). If the time does not depend on the class, |t| stays small
//! however many runs there are; if it does, |t| grows with the square root
//! of their number.
//!
//! **Verdict.** |t| above 4.5 counts as a difference (dudect's threshold).
//! A machine that is doing other work can produce that once by accident,
//! so a test that sees it measures again with new inputs, twice, and fails
//! only when all three attempts are above the threshold. Each attempt
//! prints its t, the difference of the mean times and the smallest
//! difference it could have shown, so a pass says how fine it was.
//!
//! **What a pass means.** No difference as large as the printed one, for
//! these two classes, on this machine and this build. It is not a proof
//! of constant time: a smaller difference, a difference between two other
//! classes of input, or one that only shows through the cache or on
//! another CPU, would pass. `a_secret_dependent_early_exit_is_caught`
//! runs the same harness on a multiplication that stops early, which it
//! must flag: it shows the harness can fail, not how small a leak it can
//! see.
//!
//! **Running it.** The tests are `#[ignore]`d: they mean nothing in a
//! debug build and want a quiet machine. They take about 15 seconds.
//!
//! ```sh
//! cargo test --release --all-features --locked --test timing -- --ignored --test-threads 1
//! ```
//!
//! `ZID_TIMING_RUNS` sets the number of timed runs per attempt (default
//! 400000) and `ZID_TIMING_SEED` the seed of the inputs and of the class
//! order (default fixed). The daily workflow runs this file; `ci.yml`
//! only compiles it.

#![cfg(feature = "shamir")]

use std::hint::black_box;
use std::time::Instant;

use zid::testkit::shamir_split_from_seed;
use zid::{shamir_combine, shamir_split, ShamirShare};

/// |t| above this counts as a timing difference (dudect's threshold).
const T_THRESHOLD: f64 = 4.5;
/// Attempts before a difference is reported as a failure.
const ATTEMPTS: usize = 3;
/// Timed runs per attempt, unless `ZID_TIMING_RUNS` says otherwise.
const DEFAULT_RUNS: usize = 400_000;
/// Runs at the start of an attempt that are timed and thrown away.
const WARM_UP_RUNS: usize = 2_000;
/// Runs whose inputs are made together and then timed together.
const ROUND: usize = 10_000;
/// Fixed seed of the inputs: the ASCII bytes of `zid-time`.
const DEFAULT_SEED: u64 = 0x7a69_642d_7469_6d65;
/// The share of the fastest runs kept for each t statistic. 1.0 keeps all.
const KEPT_FRACTIONS: [f64; 6] = [1.0, 0.99, 0.95, 0.9, 0.75, 0.5];

/// Bytes in a legacy share: `index ‖ y (32) ‖ x`. It has no checksum, so
/// a test can give `y` any value.
const LEGACY_LEN: usize = 34;
/// Shares combined per run, at x = 1, 2, 3.
const SHARES: u8 = 3;
/// Operations per timed run in the hex tests, where one takes well under
/// a microsecond.
const HEX_BATCH: usize = 16;

/// The class of one timed run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Every secret byte has the same, given value.
    Fixed(u8),
    /// Every secret byte is drawn from the generator.
    Random,
}

/// SplitMix64. Not for secrets: it only picks test inputs and their order.
struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for chunk in out.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        out
    }

    /// 32 secret bytes of the given class.
    fn secret(&mut self, class: Class) -> [u8; 32] {
        match class {
            Class::Fixed(value) => [value; 32],
            Class::Random => self.bytes(),
        }
    }
}

fn env_number(name: &str) -> Option<u64> {
    let value = std::env::var(name).ok()?;
    Some(
        value
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be a number, got {value:?}")),
    )
}

/// What one attempt measured.
#[derive(Debug)]
struct Attempt {
    /// The t statistic of largest magnitude over [`KEPT_FRACTIONS`].
    t: f64,
    /// Mean time of the fixed class minus the random class, in
    /// nanoseconds, for the same subset of runs as `t`.
    difference_ns: f64,
    /// The smallest difference of means, in nanoseconds, that would have
    /// reached the threshold in the subset of runs that varied least.
    detectable_ns: f64,
    /// Mean time of one run, in nanoseconds.
    mean_ns: f64,
}

/// Mean and variance of the mean (the squared standard error).
fn mean_and_error(samples: &[f64]) -> (f64, f64) {
    let n = samples.len() as f64;
    let mean = samples.iter().sum::<f64>() / n;
    let variance = samples.iter().map(|s| (s - mean).powi(2)).sum::<f64>() / (n - 1.0);
    (mean, variance / n)
}

/// Welch's t for two sets of times, with the difference of their means
/// and its standard error. `None` when a set is too small to say.
fn welch(fixed: &[f64], random: &[f64]) -> Option<(f64, f64, f64)> {
    if fixed.len() < 2 || random.len() < 2 {
        return None;
    }
    let (fixed_mean, fixed_error) = mean_and_error(fixed);
    let (random_mean, random_error) = mean_and_error(random);
    let difference = fixed_mean - random_mean;
    let error = (fixed_error + random_error).sqrt();
    let t = if error == 0.0 {
        // Every time in both sets is the same number: no difference, or
        // an infinitely clear one.
        if difference == 0.0 {
            0.0
        } else {
            f64::INFINITY.copysign(difference)
        }
    } else {
        difference / error
    };
    Some((t, difference, error))
}

/// Compare the two classes over all runs and over the fastest part of
/// them, and keep the clearest result.
fn compare(fixed: &[f64], random: &[f64]) -> Attempt {
    let mut all: Vec<f64> = fixed.iter().chain(random).copied().collect();
    all.sort_by(f64::total_cmp);
    let mean_ns = all.iter().sum::<f64>() / all.len() as f64;

    let mut attempt = Attempt {
        t: 0.0,
        difference_ns: 0.0,
        detectable_ns: f64::INFINITY,
        mean_ns,
    };
    for kept in KEPT_FRACTIONS {
        let last = ((all.len() - 1) as f64 * kept) as usize;
        let cutoff = all[last];
        let keep = |samples: &[f64]| -> Vec<f64> {
            samples.iter().copied().filter(|&s| s <= cutoff).collect()
        };
        let Some((t, difference, error)) = welch(&keep(fixed), &keep(random)) else {
            continue;
        };
        if t.abs() > attempt.t.abs() {
            attempt.t = t;
            attempt.difference_ns = difference;
        }
        attempt.detectable_ns = attempt.detectable_ns.min(T_THRESHOLD * error);
    }
    attempt
}

/// Time `operation` on inputs of the class `fixed` and of the random
/// class, in random order, and compare the two sets of times.
///
/// `input` makes the input of one run. The runs go in rounds of [`ROUND`]:
/// all inputs of a round are made, then all are timed, so both classes
/// get their own allocation per run, laid out in the same interleaved
/// order, and no input is made while the clock runs.
fn attempt<I>(
    generator: &mut Generator,
    runs: usize,
    fixed: Class,
    mut input: impl FnMut(Class, &mut Generator) -> I,
    mut operation: impl FnMut(&I),
) -> Attempt {
    let mut fixed_times = Vec::with_capacity(runs);
    let mut random_times = Vec::with_capacity(runs);
    let mut remaining = WARM_UP_RUNS + runs;
    let mut warm_up = WARM_UP_RUNS;
    while remaining > 0 {
        let round = remaining.min(ROUND);
        remaining -= round;
        let inputs: Vec<(Class, I)> = (0..round)
            .map(|_| {
                let class = if generator.next() & 1 == 0 {
                    fixed
                } else {
                    Class::Random
                };
                (class, input(class, generator))
            })
            .collect();
        for (class, input) in &inputs {
            let start = Instant::now();
            operation(black_box(input));
            let nanoseconds = start.elapsed().as_nanos() as f64;
            if warm_up > 0 {
                warm_up -= 1;
                continue;
            }
            match class {
                Class::Fixed(_) => fixed_times.push(nanoseconds),
                Class::Random => random_times.push(nanoseconds),
            }
        }
    }
    compare(&fixed_times, &random_times)
}

/// Run up to [`ATTEMPTS`] attempts and say whether a timing difference
/// between `fixed` and the random class showed in every one of them.
fn differs<I>(
    name: &str,
    fixed: Class,
    mut input: impl FnMut(Class, &mut Generator) -> I,
    mut operation: impl FnMut(&I),
) -> bool {
    if cfg!(debug_assertions) {
        panic!("timing is only meaningful with optimization: run this file with --release");
    }
    let runs = env_number("ZID_TIMING_RUNS").map_or(DEFAULT_RUNS, |runs| runs as usize);
    let seed = env_number("ZID_TIMING_SEED").unwrap_or(DEFAULT_SEED);
    let mut generator = Generator(seed);
    for number in 1..=ATTEMPTS {
        let result = attempt(&mut generator, runs, fixed, &mut input, &mut operation);
        eprintln!(
            "{name}, {fixed:?} against random, attempt {number} of {ATTEMPTS}: \
             t = {:+.2}, difference {:+.2} ns of {:.0} ns, \
             smallest difference this attempt could show {:.2} ns ({runs} runs, seed {seed})",
            result.t, result.difference_ns, result.mean_ns, result.detectable_ns,
        );
        if result.t.abs() <= T_THRESHOLD {
            return false;
        }
    }
    true
}

/// Assert that `operation` takes the same time for all-0x00 and all-0xff
/// secret bytes as for random ones.
fn assert_same_time<I>(
    name: &str,
    mut input: impl FnMut(Class, &mut Generator) -> I,
    mut operation: impl FnMut(&I),
) {
    for fixed in [Class::Fixed(0x00), Class::Fixed(0xff)] {
        assert!(
            !differs(name, fixed, &mut input, &mut operation),
            "{name}: the running time differs between {fixed:?} and random secret bytes \
             in {ATTEMPTS} attempts of {ATTEMPTS}; see the lines above"
        );
    }
}

/// A legacy share at `x` whose 32 value bytes have the given class.
fn legacy_share_bytes(class: Class, x: u8, generator: &mut Generator) -> [u8; LEGACY_LEN] {
    let mut bytes = [0u8; LEGACY_LEN];
    bytes[0] = x;
    bytes[1..33].copy_from_slice(&generator.secret(class));
    bytes[33] = x;
    bytes
}

fn legacy_share(class: Class, x: u8, generator: &mut Generator) -> ShamirShare {
    ShamirShare::from_bytes(&legacy_share_bytes(class, x, generator)).expect("a valid share")
}

/// Lowercase hex of a legacy share, written here so that no code of zid
/// runs on the input before it is timed.
fn legacy_share_hex(class: Class, generator: &mut Generator) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    legacy_share_bytes(class, 1, generator)
        .iter()
        .flat_map(|byte| {
            [
                DIGITS[usize::from(byte >> 4)],
                DIGITS[usize::from(byte & 15)],
            ]
        })
        .map(char::from)
        .collect()
}

#[test]
#[ignore = "timing: needs a release build and a quiet machine; see the file header"]
fn split_time_does_not_depend_on_the_secret() {
    // The coefficients come from a seed, so no system call is timed. They
    // are random in both classes: only the secret differs.
    assert_same_time(
        "split 3 of 5, seeded coefficients",
        |class, generator| (generator.secret(class), generator.bytes::<32>()),
        |(secret, seed)| {
            black_box(shamir_split_from_seed(secret, 5, 3, seed).expect("a valid split"));
        },
    );
    // The function callers use, with coefficients from the OS.
    assert_same_time(
        "split 3 of 5, OS coefficients",
        |class, generator| generator.secret(class),
        |secret| {
            black_box(shamir_split(secret, 5, 3).expect("a valid split"));
        },
    );
}

#[test]
#[ignore = "timing: needs a release build and a quiet machine; see the file header"]
fn combine_time_does_not_depend_on_the_share_values() {
    assert_same_time(
        "combine 3 shares",
        |class, generator| -> Vec<ShamirShare> {
            (1..=SHARES)
                .map(|x| legacy_share(class, x, generator))
                .collect()
        },
        |shares| {
            black_box(shamir_combine(shares).expect("combinable shares"));
        },
    );
}

#[test]
#[ignore = "timing: needs a release build and a quiet machine; see the file header"]
fn hex_decoding_time_does_not_depend_on_the_share_value() {
    assert_same_time(
        "from_hex, 16 shares",
        |class, generator| -> Vec<String> {
            (0..HEX_BATCH)
                .map(|_| legacy_share_hex(class, generator))
                .collect()
        },
        |texts| {
            for text in texts {
                black_box(ShamirShare::from_hex(text).expect("a valid share"));
            }
        },
    );
}

#[test]
#[ignore = "timing: needs a release build and a quiet machine; see the file header"]
fn hex_encoding_time_does_not_depend_on_the_share_value() {
    assert_same_time(
        "to_hex, 16 shares",
        |class, generator| -> Vec<ShamirShare> {
            (0..HEX_BATCH)
                .map(|_| legacy_share(class, 1, generator))
                .collect()
        },
        |shares| {
            for share in shares {
                black_box(share.to_hex());
            }
        },
    );
}

/// GF(2^8) multiplication that stops as soon as nothing is left to add:
/// the kind of code `gf256::mul` must not be. Its time depends on `a`.
fn early_exit_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    while a != 0 && b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// The harness must be able to fail. This is `combine`'s inner loop over
/// the same inputs, with a multiplication whose time depends on the share
/// value: it does no work for a zero. Every attempt has to show the
/// difference between all-zero and random share values. (All-0xff values
/// take this multiplication as long as random ones, so they are not a
/// control.)
#[test]
#[ignore = "timing: needs a release build and a quiet machine; see the file header"]
fn a_secret_dependent_early_exit_is_caught() {
    {
        let fixed = Class::Fixed(0x00);
        let caught = differs(
            "control: early-exit multiplication",
            fixed,
            |class, generator| -> Vec<[u8; LEGACY_LEN]> {
                (1..=SHARES)
                    .map(|x| legacy_share_bytes(class, x, generator))
                    .collect()
            },
            |shares| {
                let mut secret = [0u8; 32];
                for share in shares {
                    // A public multiplier, as a Lagrange basis is.
                    let basis = share[33].wrapping_mul(0x53) | 1;
                    for (byte, &y) in secret.iter_mut().zip(&share[1..33]) {
                        *byte ^= early_exit_mul(black_box(y), basis);
                    }
                }
                black_box(secret);
            },
        );
        assert!(
            caught,
            "the harness did not flag a multiplication that exits early on {fixed:?}"
        );
    }
}

#[test]
fn early_exit_mul_is_the_same_function() {
    // The control multiplies in the field zid uses (AES's): 0x53 and 0xca
    // are inverses there, and 0x57 * 0x83 = 0xc1 (FIPS 197, section 4.2).
    assert_eq!(early_exit_mul(0x53, 0xca), 0x01);
    assert_eq!(early_exit_mul(0x57, 0x83), 0xc1);
    assert_eq!(early_exit_mul(0, 0x83), 0);
    assert_eq!(early_exit_mul(0x57, 0), 0);
}

#[test]
fn welch_t_is_computed_as_defined() {
    // Means 2 and 4, sample variances 1 and 1, three samples each:
    // t = (2 - 4) / sqrt(1/3 + 1/3).
    let (t, difference, error) = welch(&[1.0, 2.0, 3.0], &[3.0, 4.0, 5.0]).expect("enough samples");
    assert!((difference + 2.0).abs() < 1e-12);
    assert!((error - (2.0f64 / 3.0).sqrt()).abs() < 1e-12);
    assert!((t + 2.0 / (2.0f64 / 3.0).sqrt()).abs() < 1e-12);
    assert!(welch(&[1.0], &[1.0, 2.0]).is_none());
    // Identical constant sets do not differ; distinct constant sets do.
    assert_eq!(welch(&[5.0, 5.0], &[5.0, 5.0]).map(|r| r.0), Some(0.0));
    assert_eq!(
        welch(&[5.0, 5.0], &[6.0, 6.0]).map(|r| r.0),
        Some(f64::NEG_INFINITY)
    );
}

#[test]
fn the_input_generator_is_splitmix64() {
    // First outputs for seed 1234567, from the reference implementation
    // (Steele, Lea and Flood; https://prng.di.unimi.it/splitmix64.c).
    let mut generator = Generator(1_234_567);
    assert_eq!(generator.next(), 6_457_827_717_110_365_317);
    assert_eq!(generator.next(), 3_203_168_211_198_807_973);
}
