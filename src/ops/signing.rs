//! Hybrid signature type and signing/verification helpers.
//!
//! Every signature produced by this crate contains both an Ed25519 and an
//! ML-DSA-65 component. Both must verify for the signature to be accepted.
//!
//! Wire layout of a [`HybridSignature`]: `ed25519 (64) || ml_dsa (3309)`.

use ml_dsa::MlDsa65;

use crate::error::CryptoError;

/// ML-DSA-65 encoded verifying key length in bytes (FIPS 204).
pub const ML_DSA_65_VERIFYING_KEY_LEN: usize = 1_952;

/// PQ-Hybrid signature: always contains both Ed25519 and ML-DSA-65 components.
/// Both must verify for the signature to be considered valid.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HybridSignature {
    /// Ed25519 signature bytes.
    #[cfg_attr(feature = "serde", serde(with = "serde_bytes"))]
    pub ed25519: [u8; 64],
    /// ML-DSA-65 signature bytes (fixed 3 309 bytes per FIPS 204).
    #[cfg_attr(feature = "serde", serde(with = "serde_bytes"))]
    pub ml_dsa: [u8; 3_309],
}

impl HybridSignature {
    /// Length of the Ed25519 component.
    pub const ED25519_LEN: usize = 64;
    /// Length of the ML-DSA-65 component.
    pub const ML_DSA_65_LEN: usize = 3_309;
    /// Length of the encoded signature.
    pub const ENCODED_LEN: usize = Self::ED25519_LEN + Self::ML_DSA_65_LEN;

    /// Serialize to bytes: ed25519 (64) || ml\_dsa (3309).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.ml_dsa);
        out
    }

    /// Deserialize from bytes: ed25519 (64) || ml\_dsa (3309).
    ///
    /// Strict: the input must be exactly [`ENCODED_LEN`](Self::ENCODED_LEN)
    /// bytes and the ML-DSA-65 component must be a well-formed encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        let (ed_part, pq_part) = bytes.split_at(Self::ED25519_LEN);
        let ed25519: [u8; 64] = fixed(ed_part)?;
        let ml_dsa: [u8; 3_309] = fixed(pq_part)?;
        decode_ml_dsa65(&ml_dsa).ok_or(CryptoError::InvalidEncoding("ML-DSA-65 signature"))?;
        Ok(Self { ed25519, ml_dsa })
    }
}

/// Copy a slice into a fixed-size array, reporting a length error otherwise.
pub(crate) fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CryptoError> {
    bytes.try_into().map_err(|_| CryptoError::InvalidKeyLength {
        expected: N,
        got: bytes.len(),
    })
}

fn decode_ml_dsa65(bytes: &[u8]) -> Option<ml_dsa::Signature<MlDsa65>> {
    ml_dsa::Signature::<MlDsa65>::try_from(bytes).ok()
}

/// Produce a PQ-Hybrid signature (Ed25519 + ML-DSA-65) over `msg`.
///
/// The ML-DSA-65 half is hedged (randomized with OS randomness, FIPS 204
/// default) with an empty context; the Ed25519 half is deterministic.
pub(crate) fn hybrid_sign(
    ed_key: &ed25519_dalek::SigningKey,
    pq_key: &ml_dsa::SigningKey<MlDsa65>,
    msg: &[u8],
) -> Result<HybridSignature, CryptoError> {
    use ed25519_dalek::Signer as _;

    let pq_sig = pq_key
        .expanded_key()
        .sign_randomized(msg, &[], &mut getrandom::SysRng)
        .map_err(|_| CryptoError::SigningFailed)?;
    let ml_dsa = fixed(pq_sig.encode().as_slice()).map_err(|_| CryptoError::SigningFailed)?;

    Ok(HybridSignature {
        ed25519: ed_key.sign(msg).to_bytes(),
        ml_dsa,
    })
}

/// Verify a PQ-Hybrid signature: both Ed25519 and ML-DSA-65 must pass.
pub(crate) fn hybrid_verify(
    ed_key: &ed25519_dalek::VerifyingKey,
    pq_key: &ml_dsa::VerifyingKey<MlDsa65>,
    msg: &[u8],
    sig: &HybridSignature,
) -> Result<(), CryptoError> {
    use ed25519_dalek::Verifier as _;

    let ed_sig = ed25519_dalek::Signature::from_bytes(&sig.ed25519);
    ed_key
        .verify(msg, &ed_sig)
        .map_err(|_| CryptoError::Ed25519VerifyFailed)?;

    let pq_sig = decode_ml_dsa65(&sig.ml_dsa).ok_or(CryptoError::MlDsaVerifyFailed)?;
    if pq_key.verify_with_context(msg, &[], &pq_sig) {
        Ok(())
    } else {
        Err(CryptoError::MlDsaVerifyFailed)
    }
}

/// Build an ML-DSA-65 signing key from a 32-byte seed (FIPS 204
/// `KeyGen_internal`), zeroizing the intermediate copy.
pub(crate) fn ml_dsa65_from_seed(seed: &[u8; 32]) -> ml_dsa::SigningKey<MlDsa65> {
    use zeroize::Zeroize as _;

    let mut xi = ml_dsa::B32::from(*seed);
    let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&xi);
    xi.zeroize();
    key
}

/// Encode an ML-DSA-65 verifying key (1952 bytes).
pub(crate) fn encode_ml_dsa65_vk(key: &ml_dsa::VerifyingKey<MlDsa65>) -> Vec<u8> {
    key.encode().to_vec()
}

/// Decode an ML-DSA-65 verifying key (1952 bytes). The re-encode check
/// cannot fail with ML-DSA-65's packing; it guards future parameter sets.
pub(crate) fn decode_ml_dsa65_vk(
    bytes: &[u8],
) -> Result<ml_dsa::VerifyingKey<MlDsa65>, CryptoError> {
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(bytes).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: ML_DSA_65_VERIFYING_KEY_LEN,
            got: bytes.len(),
        }
    })?;
    let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
    if key.encode().as_slice() != bytes {
        return Err(CryptoError::InvalidEncoding("ML-DSA-65 verifying key"));
    }
    Ok(key)
}

/// Decode an Ed25519 verifying key, rejecting invalid, non-canonical and
/// small-order points.
pub(crate) fn decode_ed25519_vk(bytes: &[u8]) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
    let raw: [u8; 32] = fixed(bytes)?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&raw)
        .map_err(|_| CryptoError::InvalidEncoding("Ed25519 verifying key"))?;
    if key.is_weak() || key.to_edwards().compress().to_bytes() != raw {
        return Err(CryptoError::InvalidEncoding("Ed25519 verifying key"));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real_signature() -> HybridSignature {
        let ed = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        let pq = ml_dsa65_from_seed(&[6u8; 32]);
        hybrid_sign(&ed, &pq, b"msg").unwrap()
    }

    #[test]
    fn to_bytes_length_and_round_trip() {
        let sig = real_signature();
        let bytes = sig.to_bytes();
        assert_eq!(bytes.len(), HybridSignature::ENCODED_LEN);
        assert_eq!(HybridSignature::from_bytes(&bytes).unwrap(), sig);
    }

    #[test]
    fn from_bytes_rejects_wrong_lengths() {
        let bytes = real_signature().to_bytes();
        for len in [0, 100, HybridSignature::ENCODED_LEN - 1] {
            assert!(matches!(
                HybridSignature::from_bytes(&bytes[..len]),
                Err(CryptoError::InvalidKeyLength { .. })
            ));
        }
        let mut long = bytes.clone();
        long.push(0);
        assert!(matches!(
            HybridSignature::from_bytes(&long),
            Err(CryptoError::InvalidKeyLength { .. })
        ));
    }

    #[test]
    fn from_bytes_rejects_malformed_ml_dsa() {
        // An all-0xFF hint section is not a valid ML-DSA-65 encoding.
        let mut bytes = real_signature().to_bytes();
        let len = bytes.len();
        bytes[len - 100..].fill(0xFF);
        assert!(matches!(
            HybridSignature::from_bytes(&bytes),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }

    #[test]
    fn signing_is_hedged() {
        assert_ne!(real_signature().ml_dsa, real_signature().ml_dsa);
    }

    #[test]
    fn ed25519_decoder_rejects_non_canonical_points() {
        // y = p + k (k < 19) still fits in 255 bits but is not reduced mod p.
        let mut rejected = 0;
        for k in 2u8..19 {
            let mut bytes = [0xFFu8; 32];
            bytes[0] = 0xED + k;
            bytes[31] = 0x7F;
            let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&bytes) else {
                continue;
            };
            if key.is_weak() {
                continue;
            }
            assert!(decode_ed25519_vk(&bytes).is_err(), "accepted y = p + {k}");
            rejected += 1;
        }
        assert!(rejected > 0, "no non-canonical, non-small-order candidate");
    }

    #[test]
    fn ed25519_decoder_rejects_small_order_points() {
        // The identity point (y = 1) has small order.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(decode_ed25519_vk(&identity).is_err());
        let good = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        assert_eq!(decode_ed25519_vk(good.as_bytes()).unwrap(), good);
    }
}
