//! Root secret (NeuralKey) from which all keys are derived.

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
    /// candidate is ever put into it. The checks are not constant-time.
    pub fn validate_entropy(&self) -> Result<(), CryptoError> {
        let failures = [
            (
                is_single_repeated_byte(&self.0),
                "repeated single-byte pattern",
            ),
            (shannon_entropy(&self.0) < 3.5, "low Shannon entropy"),
            (
                count_unique_bytes(&self.0) < 16,
                "too few distinct byte values",
            ),
            (max_run_length(&self.0) > 10, "long monotonic run"),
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

fn is_single_repeated_byte(data: &[u8; 32]) -> bool {
    let first = data[0];
    data.iter().fold(true, |same, &b| same & (b == first))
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
        data.chunks(pat_len)
            .fold(true, |same, c| same & (c == pattern))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
