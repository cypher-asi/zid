//! Identity signing and verifying keys (Ed25519 + ML-DSA-65 hybrid).
//!
//! Encoded [`IdentityVerifyingKey`] (1985 bytes):
//! `version (1) || Ed25519 vk (32) || ML-DSA-65 vk (1952)`.

use ml_dsa::MlDsa65;

use crate::error::CryptoError;
use crate::ops::signing::{
    decode_ed25519_vk, decode_ml_dsa65_vk, encode_ml_dsa65_vk, hybrid_sign, hybrid_verify,
    ml_dsa65_from_seed, HybridSignature, ML_DSA_65_VERIFYING_KEY_LEN,
};

/// Version byte of the [`IdentityVerifyingKey`] encoding.
pub const IDENTITY_VERIFYING_KEY_VERSION: u8 = 1;

/// Identity Signing Key — Ed25519 + ML-DSA-65 hybrid.
///
/// Derived from a NeuralKey via HKDF. Produces hybrid signatures that
/// require both classical and post-quantum components to verify. Both
/// secret keys zeroize themselves on drop.
pub struct IdentitySigningKey {
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa: ml_dsa::SigningKey<MlDsa65>,
}

// Both fields implement `ZeroizeOnDrop` themselves.
impl zeroize::ZeroizeOnDrop for IdentitySigningKey {}

impl IdentitySigningKey {
    /// Construct from pre-derived Ed25519 and ML-DSA-65 seed material.
    pub fn from_seeds(ed25519_seed: &[u8; 32], ml_dsa_seed: &[u8; 32]) -> Self {
        Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(ed25519_seed),
            ml_dsa: ml_dsa65_from_seed(ml_dsa_seed),
        }
    }

    /// Produce a hybrid signature over `msg` (ML-DSA-65 half hedged with OS
    /// randomness).
    pub fn sign(&self, msg: &[u8]) -> Result<HybridSignature, CryptoError> {
        hybrid_sign(&self.ed25519, &self.ml_dsa, msg)
    }

    /// Extract the corresponding verifying key.
    pub fn verifying_key(&self) -> IdentityVerifyingKey {
        let ml_dsa: &ml_dsa::VerifyingKey<MlDsa65> = self.ml_dsa.as_ref();
        IdentityVerifyingKey {
            ed25519: self.ed25519.verifying_key(),
            ml_dsa: ml_dsa.clone(),
        }
    }

    /// Access the raw Ed25519 public key bytes (for DID encoding).
    pub fn ed25519_public_bytes(&self) -> [u8; 32] {
        self.ed25519.verifying_key().to_bytes()
    }
}

impl core::fmt::Debug for IdentitySigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentitySigningKey")
            .field("ed25519_public", &self.ed25519.verifying_key())
            .finish_non_exhaustive()
    }
}

/// Identity Verifying Key — Ed25519 + ML-DSA-65 public keys.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityVerifyingKey {
    ed25519: ed25519_dalek::VerifyingKey,
    ml_dsa: ml_dsa::VerifyingKey<MlDsa65>,
}

impl IdentityVerifyingKey {
    /// Encoded length: version byte, Ed25519 key and ML-DSA-65 key.
    pub const ENCODED_LEN: usize = 1 + 32 + ML_DSA_65_VERIFYING_KEY_LEN;

    /// Verify a hybrid signature: both Ed25519 and ML-DSA-65 must pass.
    pub fn verify(&self, msg: &[u8], sig: &HybridSignature) -> Result<(), CryptoError> {
        hybrid_verify(&self.ed25519, &self.ml_dsa, msg, sig)
    }

    /// Access the raw Ed25519 public key bytes (for DID encoding).
    pub fn ed25519_bytes(&self) -> [u8; 32] {
        self.ed25519.to_bytes()
    }

    /// The ML-DSA-65 verifying key bytes (1952).
    pub fn ml_dsa_bytes(&self) -> Vec<u8> {
        encode_ml_dsa65_vk(&self.ml_dsa)
    }

    /// Encode as `version || ed25519_vk || ml_dsa_vk`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(IDENTITY_VERIFYING_KEY_VERSION);
        out.extend_from_slice(self.ed25519.as_bytes());
        out.extend_from_slice(&self.ml_dsa_bytes());
        out
    }

    /// Decode strictly: known version, exact length, a valid non-small-order
    /// Ed25519 point and a canonical ML-DSA-65 key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&version, rest) = bytes.split_first().ok_or(CryptoError::InvalidKeyLength {
            expected: Self::ENCODED_LEN,
            got: 0,
        })?;
        if version != IDENTITY_VERIFYING_KEY_VERSION {
            return Err(CryptoError::UnknownVersion {
                what: "identity verifying key",
                version,
            });
        }
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        let (ed_part, pq_part) = rest.split_at(32);
        Ok(Self {
            ed25519: decode_ed25519_vk(ed_part)?,
            ml_dsa: decode_ml_dsa65_vk(pq_part)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> IdentitySigningKey {
        IdentitySigningKey::from_seeds(&[3u8; 32], &[4u8; 32])
    }

    #[test]
    fn sign_and_verify() {
        let sk = key();
        let vk = sk.verifying_key();
        let sig = sk.sign(b"msg").unwrap();
        assert!(vk.verify(b"msg", &sig).is_ok());
        assert!(vk.verify(b"other", &sig).is_err());
    }

    #[test]
    fn encoding_round_trip() {
        let vk = key().verifying_key();
        let bytes = vk.to_bytes();
        assert_eq!(bytes.len(), IdentityVerifyingKey::ENCODED_LEN);
        assert_eq!(bytes.len(), 1985);
        assert_eq!(IdentityVerifyingKey::from_bytes(&bytes).unwrap(), vk);
    }

    #[test]
    fn decoding_is_strict() {
        let bytes = key().verifying_key().to_bytes();
        assert!(IdentityVerifyingKey::from_bytes(&[]).is_err());
        assert!(IdentityVerifyingKey::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(IdentityVerifyingKey::from_bytes(&long).is_err());
        let mut wrong_version = bytes.clone();
        wrong_version[0] = 2;
        assert!(matches!(
            IdentityVerifyingKey::from_bytes(&wrong_version),
            Err(CryptoError::UnknownVersion { version: 2, .. })
        ));
        let mut small_order = bytes;
        small_order[1..33].fill(0);
        small_order[1] = 1;
        assert!(matches!(
            IdentityVerifyingKey::from_bytes(&small_order),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let dbg = format!("{:?}", key());
        assert!(dbg.contains("ed25519_public"));
        assert!(!dbg.contains("ml_dsa"));
    }
}
