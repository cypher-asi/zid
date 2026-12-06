//! Root secret (NeuralKey) from which all keys are derived.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// How many fresh OS samples [`NeuralKey::generate`] draws before giving up.
const GENERATE_ATTEMPTS: usize = 4;
/// Minimum Shannon entropy, in bits per byte, of a 32-byte NeuralKey.
const MIN_SHANNON_BITS_PER_BYTE: f64 = 3.5;
/// Minimum number of distinct byte values.
const MIN_UNIQUE_BYTES: usize = 16;
/// Longest allowed monotonic run.
const MAX_MONOTONIC_RUN: usize = 10;

/// A 256-bit root secret from which all identity and machine keys are derived.
///
/// Must be stored securely (e.g. encrypted at rest, Shamir-split for
/// recovery). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NeuralKey([u8; 32]);

impl NeuralKey {
    /// Generate a new NeuralKey from OS randomness and check its entropy.
    ///
    /// A sample that fails [`validate_entropy`](Self::validate_entropy) is
    /// discarded and redrawn; repeated failure means the RNG is broken and
    /// the last entropy error is returned.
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
        Err(last_err.unwrap_or_else(|| CryptoError::InsufficientEntropy("no sample".into())))
    }

    /// Access the raw key material (for HKDF derivation only).
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copy the raw key material into a buffer that zeroizes on drop
    /// (needed by Shamir split).
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0)
    }

    /// Reconstruct a NeuralKey from raw bytes (e.g. after Shamir recovery).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Check that the key looks like it came from a working RNG.
    ///
    /// Statistical checks inspired by NIST SP 800-90B: Shannon entropy
    /// (at least 3.5 bits/byte), at least 16 distinct bytes, no monotonic
    /// run longer than 10, and no repeating 2- or 4-byte pattern. These catch
    /// broken generators, not weak-but-plausible ones.
    pub fn validate_entropy(&self) -> Result<(), CryptoError> {
        let weak = |msg: String| Err(CryptoError::InsufficientEntropy(msg));
        let [first, ..] = self.0;
        if self.0.iter().all(|&b| b == first) {
            return weak(format!("repeated single byte {first:#04x}"));
        }
        let entropy = shannon_entropy(&self.0);
        if entropy < MIN_SHANNON_BITS_PER_BYTE {
            return weak(format!(
                "Shannon entropy {entropy:.2} bits/byte (minimum {MIN_SHANNON_BITS_PER_BYTE})"
            ));
        }
        let unique = count_unique_bytes(&self.0);
        if unique < MIN_UNIQUE_BYTES {
            return weak(format!(
                "only {unique} unique bytes (minimum {MIN_UNIQUE_BYTES})"
            ));
        }
        let max_run = max_run_length(&self.0);
        if max_run > MAX_MONOTONIC_RUN {
            return weak(format!(
                "suspicious sequential pattern (run length {max_run})"
            ));
        }
        if has_repeating_pattern(&self.0) {
            return weak("short repeating pattern detected".into());
        }
        Ok(())
    }

    /// Compute a BLAKE3 commitment of the NeuralKey.
    ///
    /// Store this alongside encrypted Shamir shares to verify that
    /// reconstruction produced the correct secret. The commitment is
    /// a one-way hash and cannot be reversed.
    #[cfg(feature = "commitment")]
    pub fn compute_commitment(&self) -> [u8; 32] {
        blake3::hash(&self.0).into()
    }

    /// Verify that this NeuralKey matches a previously stored commitment.
    ///
    /// Uses a constant-time comparison. Returns `Ok(())` on match,
    /// [`CryptoError::CommitmentMismatch`] otherwise.
    #[cfg(feature = "commitment")]
    pub fn verify_commitment(&self, expected: &[u8; 32]) -> Result<(), CryptoError> {
        use subtle::ConstantTimeEq as _;

        if bool::from(self.compute_commitment().ct_eq(expected)) {
            Ok(())
        } else {
            Err(CryptoError::CommitmentMismatch)
        }
    }
}

impl core::fmt::Debug for NeuralKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("NeuralKey").field(&"[REDACTED]").finish()
    }
}

fn shannon_entropy(data: &[u8; 32]) -> f64 {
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

fn count_unique_bytes(data: &[u8; 32]) -> usize {
    let mut seen = [false; 256];
    for &b in data {
        seen[usize::from(b)] = true;
    }
    seen.iter().filter(|&&b| b).count()
}

fn max_run_length(data: &[u8; 32]) -> usize {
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

fn has_repeating_pattern(data: &[u8; 32]) -> bool {
    [2usize, 4].iter().any(|&pat_len| {
        let pattern = &data[..pat_len];
        data.chunks(pat_len).all(|c| c == pattern)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_all_zeros_and_repeated_byte() {
        assert!(NeuralKey::from_bytes([0u8; 32]).validate_entropy().is_err());
        assert!(NeuralKey::from_bytes([0x42; 32])
            .validate_entropy()
            .is_err());
    }

    #[test]
    fn rejects_sequential() {
        let mut buf = [0u8; 32];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert!(NeuralKey::from_bytes(buf).validate_entropy().is_err());
    }

    #[test]
    fn rejects_two_and_four_byte_patterns() {
        let mut two = [0u8; 32];
        for (i, b) in two.iter_mut().enumerate() {
            *b = if i % 2 == 0 { 0xAB } else { 0xCD };
        }
        assert!(NeuralKey::from_bytes(two).validate_entropy().is_err());
        let mut four = [0u8; 32];
        for (i, b) in four.iter_mut().enumerate() {
            *b = [0x13, 0x9F, 0x44, 0xE2][i % 4];
        }
        assert!(has_repeating_pattern(&four));
        assert!(NeuralKey::from_bytes(four).validate_entropy().is_err());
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
        let nk = NeuralKey::from_bytes([7u8; 32]);
        assert_eq!(format!("{nk:?}"), "NeuralKey(\"[REDACTED]\")");
    }

    #[cfg(feature = "commitment")]
    #[test]
    fn commitment_round_trip_and_mismatch() {
        let a = NeuralKey::generate().unwrap();
        let b = NeuralKey::generate().unwrap();
        let c = a.compute_commitment();
        assert!(a.verify_commitment(&c).is_ok());
        assert!(matches!(
            a.verify_commitment(&[0xFF; 32]),
            Err(CryptoError::CommitmentMismatch)
        ));
        assert_ne!(c, b.compute_commitment());
    }
}
