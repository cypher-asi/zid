//! Error types for cryptographic operations.

use thiserror::Error;

/// Errors that can occur during cryptographic operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// HKDF expand produced an invalid output length.
    #[error("HKDF expand failed: output length invalid")]
    HkdfExpandFailed,

    /// The operating system random number generator failed.
    #[error("randomness unavailable: {0}")]
    RandomnessUnavailable(
        /// Detail message.
        String,
    ),

    /// Producing a signature failed.
    #[error("signing failed")]
    SigningFailed,

    /// Ed25519 signature did not verify.
    #[error("Ed25519 signature verification failed")]
    Ed25519VerifyFailed,

    /// ML-DSA-65 signature did not verify.
    #[error("ML-DSA-65 signature verification failed")]
    MlDsaVerifyFailed,

    /// One or both components of a hybrid signature failed verification.
    #[error("hybrid signature verification failed: {0}")]
    HybridVerifyFailed(
        /// Reason for failure.
        &'static str,
    ),

    /// ML-KEM-768 decapsulation failed. No longer produced: ML-KEM uses
    /// implicit rejection. Kept so existing matches still compile.
    #[error("ML-KEM-768 decapsulation failed")]
    MlKemDecapFailed,

    /// X25519 Diffie-Hellman produced a degenerate all-zero shared secret.
    #[error("X25519 key agreement produced all-zero shared secret")]
    X25519ZeroSharedSecret,

    /// A DID string could not be parsed or did not match the expected format.
    #[error("invalid DID key: {0}")]
    InvalidDid(
        /// Detail message.
        String,
    ),

    /// A key or signature buffer had an unexpected length.
    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength {
        /// Expected byte count.
        expected: usize,
        /// Actual byte count.
        got: usize,
    },

    /// A ciphertext buffer had an unexpected length.
    #[error("invalid ciphertext length: expected {expected}, got {got}")]
    InvalidCiphertextLength {
        /// Expected byte count.
        expected: usize,
        /// Actual byte count.
        got: usize,
    },

    /// A buffer has the right length but is not a valid or canonical encoding.
    #[error("invalid encoding: {0}")]
    InvalidEncoding(
        /// What failed to decode.
        &'static str,
    ),

    /// An encoding carries a version byte this crate does not know.
    #[error("unknown {what} version {version}")]
    UnknownVersion {
        /// What kind of encoding the version belongs to.
        what: &'static str,
        /// The version byte that was found.
        version: u8,
    },

    /// Shamir secret splitting failed.
    #[error("Shamir split failed: {0}")]
    ShamirSplitFailed(
        /// Detail message.
        String,
    ),

    /// Shamir secret recovery failed.
    #[error("Shamir recovery failed: {0}")]
    ShamirRecoveryFailed(
        /// Detail message.
        String,
    ),

    /// NeuralKey has insufficient entropy (weak randomness detected).
    #[error("insufficient entropy: {0}")]
    InsufficientEntropy(
        /// Detail message.
        String,
    ),

    /// NeuralKey commitment mismatch after Shamir reconstruction.
    #[error("Neural Key commitment mismatch: reconstructed key does not match stored commitment")]
    CommitmentMismatch,
}
