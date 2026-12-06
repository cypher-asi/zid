//! Hybrid key encapsulation: X25519 + ML-KEM-768.
//!
//! Both classical (X25519) and post-quantum (ML-KEM-768) shared secrets are
//! combined via HKDF to produce the final [`SharedSecret`]. The X25519 half
//! is a static-static DH, so the recipient also needs the sender's public key.
//!
//! Wire layout of an [`EncapBundle`]: `x25519_public (32) || mlkem_ciphertext (1088)`.

use ml_kem::{Decapsulate as _, MlKem768};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::keys::machine::{MachineKeyPair, MachinePublicKey};
use crate::ops::derivation::hkdf_derive_32;

/// ML-KEM-768 ciphertext length in bytes.
const ML_KEM_768_CT_LEN: usize = 1_088;

/// Combined shared secret from hybrid X25519 + ML-KEM-768 key agreement.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    /// Access the 32-byte shared secret.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SharedSecret").field(&"[REDACTED]").finish()
    }
}

/// Bundle produced by hybrid encapsulation: sender's X25519 public key
/// and the ML-KEM-768 ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncapBundle {
    /// Sender's X25519 public key.
    pub x25519_public: [u8; 32],
    /// ML-KEM-768 ciphertext (1 088 bytes).
    pub mlkem_ciphertext: Vec<u8>,
}

impl EncapBundle {
    /// Length of the encoded bundle.
    pub const ENCODED_LEN: usize = 32 + ML_KEM_768_CT_LEN;

    /// Serialize to bytes: x25519\_public (32) || mlkem\_ciphertext (1088).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.mlkem_ciphertext.len());
        out.extend_from_slice(&self.x25519_public);
        out.extend_from_slice(&self.mlkem_ciphertext);
        out
    }

    /// Deserialize from bytes. Strict: the input must be exactly
    /// [`ENCODED_LEN`](Self::ENCODED_LEN) bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidCiphertextLength {
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        let (x_part, ct_part) = bytes.split_at(32);
        let mut x25519_public = [0u8; 32];
        x25519_public.copy_from_slice(x_part);
        Ok(Self {
            x25519_public,
            mlkem_ciphertext: ct_part.to_vec(),
        })
    }
}

impl MachinePublicKey {
    /// Hybrid encapsulate to this public key using sender's key pair.
    ///
    /// Combines X25519 static DH and ML-KEM-768 encapsulation (OS randomness),
    /// then derives a shared secret via HKDF over both shared secrets.
    pub fn encapsulate(
        &self,
        sender: &MachineKeyPair,
    ) -> Result<(SharedSecret, EncapBundle), CryptoError> {
        let x25519_ss = sender.x25519_secret.diffie_hellman(&self.x25519_public);
        let x25519_bytes = nonzero(x25519_ss.as_bytes())?;

        let mut m = Zeroizing::new([0u8; 32]);
        getrandom::fill(m.as_mut())
            .map_err(|e| CryptoError::RandomnessUnavailable(e.to_string()))?;
        let mut m_arr = ml_kem::B32::from(*m);
        let (ct, mut mlkem_ss) = self.ml_kem_encap.encapsulate_deterministic(&m_arr);
        m_arr.zeroize();

        let combined = combine_shared_secrets(x25519_bytes, mlkem_ss.as_slice());
        mlkem_ss.zeroize();

        let bundle = EncapBundle {
            x25519_public: x25519_dalek::PublicKey::from(&sender.x25519_secret).to_bytes(),
            mlkem_ciphertext: ct.to_vec(),
        };
        Ok((combined?, bundle))
    }
}

impl MachineKeyPair {
    /// Hybrid decapsulate using this key pair (recipient) and the sender's public key.
    ///
    /// ML-KEM uses implicit rejection: a tampered ciphertext yields an
    /// unrelated secret rather than an error.
    pub fn decapsulate(
        &self,
        bundle: &EncapBundle,
        sender_public: &MachinePublicKey,
    ) -> Result<SharedSecret, CryptoError> {
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(bundle.mlkem_ciphertext.as_slice())
            .map_err(|_| CryptoError::InvalidCiphertextLength {
                expected: ML_KEM_768_CT_LEN,
                got: bundle.mlkem_ciphertext.len(),
            })?;

        let x25519_ss = self
            .x25519_secret
            .diffie_hellman(&sender_public.x25519_public);
        let x25519_bytes = nonzero(x25519_ss.as_bytes())?;

        let mut mlkem_ss = self.ml_kem_decap.decapsulate(&ct);
        let combined = combine_shared_secrets(x25519_bytes, mlkem_ss.as_slice());
        mlkem_ss.zeroize();
        combined
    }
}

fn nonzero(x25519_ss: &[u8; 32]) -> Result<&[u8; 32], CryptoError> {
    if x25519_ss.iter().all(|&b| b == 0) {
        return Err(CryptoError::X25519ZeroSharedSecret);
    }
    Ok(x25519_ss)
}

fn combine_shared_secrets(x25519_ss: &[u8], mlkem_ss: &[u8]) -> Result<SharedSecret, CryptoError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(x25519_ss.len() + mlkem_ss.len()));
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(mlkem_ss);
    let okm = hkdf_derive_32(&ikm, b"zid:encap:v1")?;
    Ok(SharedSecret(*okm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_decoding_is_strict() {
        let bundle = EncapBundle {
            x25519_public: [1u8; 32],
            mlkem_ciphertext: vec![2u8; ML_KEM_768_CT_LEN],
        };
        let bytes = bundle.to_bytes();
        assert_eq!(bytes.len(), EncapBundle::ENCODED_LEN);
        assert_eq!(EncapBundle::from_bytes(&bytes).unwrap(), bundle);
        assert!(EncapBundle::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes;
        long.push(0);
        assert!(matches!(
            EncapBundle::from_bytes(&long),
            Err(CryptoError::InvalidCiphertextLength { .. })
        ));
    }

    #[test]
    fn shared_secret_debug_is_redacted() {
        let s = SharedSecret([9u8; 32]);
        assert!(format!("{s:?}").contains("REDACTED"));
    }
}
