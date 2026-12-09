//! Root secret (NeuralKey) from which all keys are derived.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// How many fresh OS samples [`NeuralKey::generate`] tries before giving up.
const GENERATE_ATTEMPTS: usize = 4;

/// A 256-bit root secret from which all identity and machine keys are derived.
///
/// Must be stored securely (encrypted at rest, Shamir-split for recovery).
/// Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NeuralKey([u8; 32]);

impl NeuralKey {
    /// Generate a new NeuralKey from OS randomness and check its entropy.
    ///
    /// A sample that fails [`validate_entropy`](Self::validate_entropy) is
    /// discarded and redrawn; repeated failure means the RNG is broken.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut last_err = None;
        for _ in 0..GENERATE_ATTEMPTS {
            let mut nk = Self([0u8; 32]);
            getrandom::fill(&mut nk.0)
                .map_err(|e| CryptoError::RandomnessUnavailable(e.to_string()))?;
            match nk.validate_entropy() {
                Ok(()) => return Ok(nk),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or(CryptoError::InsufficientEntropy("no sample")))
    }

    /// Access the raw key material (for HKDF derivation only).
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copy the raw key material into a zeroizing buffer (for Shamir split).
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0)
    }

    /// Reconstruct a NeuralKey from raw bytes (e.g. after Shamir recovery).
    ///
    /// Takes a reference so the caller's buffer stays the only other copy,
    /// and the caller zeroizes it. The key is not entropy-checked: a key
    /// recovered from shares was checked when it was generated, and
    /// refusing it now would lock its owner out.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(*bytes)
    }

    /// Check that the key looks like it came from a working RNG.
    ///
    /// A sanity check for a broken or stuck generator, **not** an NIST SP
    /// 800-90B health test: it looks at one 32-byte sample. It rejects a
    /// repeated single byte, Shannon entropy below 3.5 bits per byte, fewer
    /// than 16 distinct byte values, a monotonic run longer than 10 bytes
    /// and a repeating two- or four-byte pattern.
    ///
    /// Every check runs on every candidate, and the error names the first
    /// check that failed with a fixed message: no measurement of the
    /// candidate is ever put into it.
    ///
    /// The checks never use a key byte as an index or as a branch
    /// condition: bytes are compared pairwise with constant-time
    /// primitives, and only the outcome of each check, which the caller
    /// learns anyway, decides a branch. The one intermediate table (how
    /// often each byte occurs) is zeroized.
    pub fn validate_entropy(&self) -> Result<(), CryptoError> {
        let counts = occurrence_counts(&self.0);
        let failures = [
            (
                is_single_repeated_byte(&counts),
                "repeated single-byte pattern",
            ),
            (has_low_shannon_entropy(&counts), "low Shannon entropy"),
            (
                count_unique_bytes(&self.0) < MIN_DISTINCT_BYTES,
                "too few distinct byte values",
            ),
            (
                max_run_length(&self.0) > MAX_MONOTONIC_RUN,
                "long monotonic run",
            ),
            (has_repeating_pattern(&self.0), "short repeating pattern"),
        ];
        match failures.iter().find(|(failed, _)| *failed) {
            Some((_, message)) => Err(CryptoError::InsufficientEntropy(message)),
            None => Ok(()),
        }
    }
}

impl core::fmt::Debug for NeuralKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("NeuralKey").field(&"[REDACTED]").finish()
    }
}

/// Fewer distinct byte values than this fail the check.
const MIN_DISTINCT_BYTES: u32 = 16;
/// A monotonic run longer than this fails the check.
const MAX_MONOTONIC_RUN: u32 = 10;
/// `2^48`: the product of the occurrence counts above which the Shannon
/// entropy is below 3.5 bits per byte (see [`has_low_shannon_entropy`]).
const LOW_ENTROPY_PRODUCT: u128 = 1 << 48;

/// For every position, how many of the 32 bytes equal the byte there
/// (1 to 32). Computed by comparing all pairs, so no byte is an index.
fn occurrence_counts(data: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut counts = Zeroizing::new([0u8; 32]);
    for (count, byte) in counts.iter_mut().zip(data) {
        for other in data {
            *count += byte.ct_eq(other).unwrap_u8();
        }
    }
    counts
}

/// All 32 bytes are the same: the first one occurs 32 times.
fn is_single_repeated_byte(counts: &[u8; 32]) -> bool {
    counts[0].ct_eq(&32).into()
}

/// Shannon entropy below 3.5 bits per byte, decided in integers.
///
/// With `c_i` the occurrence count at position `i`, the entropy of the 32
/// bytes is `H = 5 - (1/32) Σ log2(c_i)`: a value that occurs `c` times
/// contributes `-(c/32) log2(c/32)`, which is `c` positions each giving
/// `(1/32)(5 - log2 c)`. So `H < 3.5` exactly when `Σ log2(c_i) > 48`,
/// that is when `Π c_i > 2^48`. The product is exact, where a sum of
/// floating-point logarithms could round differently between platforms.
fn has_low_shannon_entropy(counts: &[u8; 32]) -> bool {
    // Each count is at most 32 = 2^5, so sixteen of them multiply to at
    // most 2^80 and each half fits a u128.
    let (low, high) = counts.split_at(16);
    let product = |half: &[u8]| half.iter().fold(1u128, |p, &c| p * u128::from(c));
    // Saturation only happens far above the threshold.
    product(low).saturating_mul(product(high)) > LOW_ENTROPY_PRODUCT
}

/// How many different byte values occur: the positions whose byte did not
/// occur at an earlier position.
fn count_unique_bytes(data: &[u8; 32]) -> u32 {
    let mut unique = 0u32;
    for (i, byte) in data.iter().enumerate() {
        let mut seen_before = Choice::from(0);
        for earlier in data.iter().take(i) {
            seen_before |= byte.ct_eq(earlier);
        }
        unique += u32::from((!seen_before).unwrap_u8());
    }
    unique
}

/// The longest run of adjacent steps in the same direction (up, down or
/// level), counted as zid always has: the first run counts its bytes, a
/// later run counts its steps.
fn max_run_length(data: &[u8; 32]) -> u32 {
    let mut max_run = 1u32;
    let mut current = 1u32;
    // 0 = level, 1 = up, 2 = down. The first step always continues.
    let mut last_direction = 0u8;
    let mut first = Choice::from(1);
    for pair in data.windows(2) {
        let (from, to) = (pair[0], pair[1]);
        let direction = to.ct_gt(&from).unwrap_u8() + 2 * from.ct_gt(&to).unwrap_u8();
        let continues = direction.ct_eq(&last_direction) | first;
        let longest = u32::conditional_select(&max_run, &current, current.ct_gt(&max_run));
        max_run = u32::conditional_select(&longest, &max_run, continues);
        current = u32::conditional_select(&1, &(current + 1), continues);
        last_direction = direction;
        first = Choice::from(0);
    }
    u32::conditional_select(&max_run, &current, current.ct_gt(&max_run))
}

/// The key is its first two bytes, or its first four, repeated.
fn has_repeating_pattern(data: &[u8; 32]) -> bool {
    let mut repeats = Choice::from(0);
    for pattern_len in [2usize, 4] {
        let (pattern, _) = data.split_at(pattern_len);
        let mut all_equal = Choice::from(1);
        for chunk in data.chunks_exact(pattern_len) {
            all_equal &= chunk.ct_eq(pattern);
        }
        repeats |= all_equal;
    }
    repeats.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The checks as zid 0.7.0 wrote them, with tables indexed by key
    /// bytes, branches and floating point. Kept as the definition the
    /// constant-time versions must agree with on every input.
    mod reference {
        pub fn is_single_repeated_byte(data: &[u8; 32]) -> bool {
            data.iter().all(|&b| b == data[0])
        }

        pub fn shannon_entropy(data: &[u8; 32]) -> f64 {
            let mut freq = [0u32; 256];
            for &b in data {
                freq[usize::from(b)] += 1;
            }
            let len = data.len() as f64;
            freq.iter()
                .filter(|&&c| c > 0)
                .map(|&c| {
                    let p = f64::from(c) / len;
                    -p * p.log2()
                })
                .sum()
        }

        pub fn count_unique_bytes(data: &[u8; 32]) -> usize {
            let mut seen = [false; 256];
            for &b in data {
                seen[usize::from(b)] = true;
            }
            seen.iter().filter(|&&b| b).count()
        }

        pub fn max_run_length(data: &[u8; 32]) -> usize {
            let mut max_run = 1usize;
            let mut cur = 1usize;
            let mut last_dir: Option<i16> = None;
            for pair in data.windows(2) {
                let dir = Some((i16::from(pair[1]) - i16::from(pair[0])).signum());
                if dir == last_dir || last_dir.is_none() {
                    cur += 1;
                } else {
                    max_run = max_run.max(cur);
                    cur = 1;
                }
                last_dir = dir;
            }
            max_run.max(cur)
        }

        pub fn has_repeating_pattern(data: &[u8; 32]) -> bool {
            [2usize, 4].iter().any(|&pat_len| {
                let pattern = &data[..pat_len];
                data.chunks(pat_len).all(|c| c == pattern)
            })
        }

        /// The message of the first failing check, in the 0.7.0 order.
        pub fn verdict(data: &[u8; 32]) -> Option<&'static str> {
            if is_single_repeated_byte(data) {
                Some("repeated single-byte pattern")
            } else if shannon_entropy(data) < 3.5 {
                Some("low Shannon entropy")
            } else if count_unique_bytes(data) < 16 {
                Some("too few distinct byte values")
            } else if max_run_length(data) > 10 {
                Some("long monotonic run")
            } else if has_repeating_pattern(data) {
                Some("short repeating pattern")
            } else {
                None
            }
        }
    }

    fn verdict(data: &[u8; 32]) -> Option<&'static str> {
        match NeuralKey::from_bytes(data).validate_entropy() {
            Ok(()) => None,
            Err(CryptoError::InsufficientEntropy(message)) => Some(message),
            Err(other) => panic!("unexpected error {other:?}"),
        }
    }

    /// SplitMix64, so the comparison needs no RNG crate and is repeatable.
    fn next(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(state: &mut u64, n: usize) -> usize {
        usize::try_from(next(state) % u64::try_from(n).unwrap()).unwrap()
    }

    /// A key that sits near the thresholds: bytes from a small alphabet,
    /// with a stretch overwritten by a level, rising or falling run, or
    /// the whole key a short pattern.
    fn structured_key(state: &mut u64) -> [u8; 32] {
        let alphabet_len = 1 + below(state, 40);
        let alphabet: Vec<u8> = (0..alphabet_len)
            .map(|_| next(state).to_le_bytes()[0])
            .collect();
        let mut key = [0u8; 32];
        for b in key.iter_mut() {
            *b = alphabet[below(state, alphabet_len)];
        }
        match below(state, 6) {
            0 | 1 => {
                let run = 2 + below(state, 14);
                let at = below(state, 32 - run);
                let base = next(state).to_le_bytes()[0];
                let step = [0u8, 1, 255][below(state, 3)];
                let mut value = base;
                for b in &mut key[at..at + run] {
                    *b = value;
                    value = value.wrapping_add(step);
                }
            }
            2 => {
                let pattern_len = [2usize, 4, 8][below(state, 3)];
                for i in pattern_len..32 {
                    key[i] = key[i % pattern_len];
                }
            }
            _ => {}
        }
        key
    }

    /// The constant-time checks decide exactly as the 0.7.0 checks did,
    /// one by one and in the overall verdict.
    #[test]
    fn checks_agree_with_the_reference_on_structured_and_random_keys() {
        let mut state = 0x7a69_645f_656e_7472;
        let mut rejected = std::collections::BTreeMap::new();
        for round in 0..60_000u32 {
            let key = if round % 4 == 0 {
                core::array::from_fn(|_| next(&mut state).to_le_bytes()[0])
            } else {
                structured_key(&mut state)
            };
            let counts = occurrence_counts(&key);
            assert_eq!(
                is_single_repeated_byte(&counts),
                reference::is_single_repeated_byte(&key)
            );
            assert_eq!(
                has_low_shannon_entropy(&counts),
                reference::shannon_entropy(&key) < 3.5,
                "{key:?}"
            );
            assert_eq!(
                usize::try_from(count_unique_bytes(&key)).unwrap(),
                reference::count_unique_bytes(&key)
            );
            assert_eq!(
                usize::try_from(max_run_length(&key)).unwrap(),
                reference::max_run_length(&key),
                "{key:?}"
            );
            assert_eq!(
                has_repeating_pattern(&key),
                reference::has_repeating_pattern(&key)
            );
            let verdict = verdict(&key);
            assert_eq!(verdict, reference::verdict(&key), "{key:?}");
            *rejected.entry(verdict).or_insert(0u32) += 1;
        }
        // The sample reaches acceptance and every check that can be the
        // first to fail. ("short repeating pattern" cannot: a key that
        // repeats two or four bytes has entropy of at most 2 bits.)
        for message in [
            None,
            Some("repeated single-byte pattern"),
            Some("low Shannon entropy"),
            Some("too few distinct byte values"),
            Some("long monotonic run"),
        ] {
            assert!(rejected.contains_key(&message), "{message:?}: {rejected:?}");
        }
    }

    /// Entropy exactly at the threshold is not low: two values eight times
    /// each and sixteen values once give
    /// `2 * (8/32) * 2 + 16 * (1/32) * 5 = 3.5` bits.
    ///
    /// The integer check decides this exactly. The 0.7.0 formula sums
    /// `log2` results, which Rust does not promise are correctly rounded
    /// (and Miri varies them on purpose), so it gives 3.5 only to within
    /// rounding, and is compared that way here.
    #[test]
    fn entropy_exactly_at_the_threshold_is_not_low() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            let i = u8::try_from(i).unwrap();
            // Positions 0..16 alternate two values; the rest are distinct.
            *b = if i < 16 {
                0xa0 + (i % 2)
            } else {
                i.wrapping_mul(37)
            };
        }
        let counts = occurrence_counts(&key);
        assert!((reference::shannon_entropy(&key) - 3.5).abs() < 1e-12);
        assert!(!has_low_shannon_entropy(&counts));
        // One more repeat tips it over.
        key[16] = 0xa0;
        let counts = occurrence_counts(&key);
        assert!(reference::shannon_entropy(&key) < 3.5);
        assert!(has_low_shannon_entropy(&counts));
    }

    #[test]
    fn rejects_all_zeros_and_repeated_byte() {
        assert!(NeuralKey::from_bytes(&[0u8; 32])
            .validate_entropy()
            .is_err());
        assert!(NeuralKey::from_bytes(&[0x42; 32])
            .validate_entropy()
            .is_err());
    }

    #[test]
    fn rejects_sequential() {
        let mut buf = [0u8; 32];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert!(NeuralKey::from_bytes(&buf).validate_entropy().is_err());
    }

    #[test]
    fn rejects_two_byte_pattern() {
        let mut buf = [0u8; 32];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = if i % 2 == 0 { 0xAB } else { 0xCD };
        }
        assert!(NeuralKey::from_bytes(&buf).validate_entropy().is_err());
    }

    /// Table of failing keys: each fails with its fixed message, and no
    /// message carries a digit (no measurement of the key).
    #[test]
    fn errors_are_fixed_messages() {
        let mut sequential = [0u8; 32];
        let mut four_byte = [0u8; 32];
        for (i, b) in sequential.iter_mut().enumerate() {
            *b = i as u8;
        }
        for (i, b) in four_byte.iter_mut().enumerate() {
            *b = [0x10u8, 0x80, 0x20, 0x70][i % 4];
        }
        let cases: [([u8; 32], &str); 3] = [
            ([0x42; 32], "repeated single-byte pattern"),
            (sequential, "long monotonic run"),
            (four_byte, "low Shannon entropy"),
        ];
        for (key, expected) in cases {
            match NeuralKey::from_bytes(&key).validate_entropy() {
                Err(CryptoError::InsufficientEntropy(message)) => {
                    assert_eq!(message, expected);
                    assert!(!message.chars().any(|c| c.is_ascii_digit()));
                }
                other => panic!("expected InsufficientEntropy, got {other:?}"),
            }
        }
    }

    #[test]
    fn generate_passes_validation_and_differs() {
        let a = NeuralKey::generate().unwrap();
        let b = NeuralKey::generate().unwrap();
        assert!(a.validate_entropy().is_ok());
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert_eq!(*a.to_bytes(), *a.as_bytes());
    }

    #[test]
    fn debug_is_redacted() {
        let nk = NeuralKey::from_bytes(&[7u8; 32]);
        assert_eq!(format!("{nk:?}"), "NeuralKey(\"[REDACTED]\")");
    }
}
