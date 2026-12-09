//! Error types for cryptographic operations.

use thiserror::Error;

/// Errors that can occur during cryptographic operations.
///
/// Non-exhaustive: new variants are added in minor releases, so a `match`
/// on it needs a wildcard arm.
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

    /// A signature did not verify.
    #[error("signature verification failed")]
    SignatureVerifyFailed,

    /// An algorithm identifier is not known to this crate.
    #[error("unknown {kind} algorithm id {id}")]
    UnknownAlgorithm {
        /// What kind of algorithm or format the id names.
        kind: &'static str,
        /// The id that was found.
        id: u8,
    },

    /// A buffer had an unexpected length.
    #[error("invalid {what} length: expected {expected}, got {got}")]
    InvalidLength {
        /// What the buffer holds.
        what: &'static str,
        /// Expected byte count.
        expected: usize,
        /// Actual byte count.
        got: usize,
    },

    /// A buffer has the right length but is not a valid encoding.
    #[error("invalid encoding: {0}")]
    InvalidEncoding(
        /// What failed to decode.
        &'static str,
    ),

    /// Authenticated encryption failed (the plaintext is too long for the
    /// AEAD).
    #[error("encryption failed")]
    EncryptionFailed,

    /// Authenticated decryption failed: the ciphertext was made for another
    /// key or context, or was changed.
    #[error("decryption failed")]
    DecryptionFailed,

    /// A key's fingerprint does not match the expected fingerprint.
    #[error("fingerprint mismatch")]
    FingerprintMismatch,

    /// A machine certificate is authentic (signed by the expected identity
    /// key, for the expected machine key) but does not meet what the
    /// verifier requires of it.
    #[error("machine certificate rejected: {0}")]
    CertificateRejected(
        /// The first expectation it does not meet.
        crate::keys::certificate::CertificateRejection,
    ),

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
    ///
    /// The message names the check that failed and never carries a
    /// measurement of the rejected candidate.
    #[error("insufficient entropy: {0}")]
    InsufficientEntropy(
        /// Which check failed.
        &'static str,
    ),

    /// A signing context is malformed, or its role does not match the key.
    #[error("invalid signing context: {0}")]
    InvalidSigningContext(
        /// What is wrong with it.
        &'static str,
    ),

    /// A key derivation request is malformed (purpose or output length).
    #[error("invalid key derivation: {0}")]
    InvalidKeyDerivation(
        /// What is wrong with it.
        &'static str,
    ),

    /// A machine key pair was asked for an operation its capabilities do
    /// not grant.
    #[error("machine key lacks the {capability} capability")]
    CapabilityDenied {
        /// The missing capability flag.
        capability: &'static str,
    },
}
