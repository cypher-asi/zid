//! Identity signing and verifying keys (ML-DSA-87).
//!
//! Encoded [`IdentityVerifyingKey`]: `alg_id (1) || ML-DSA-87 verifying key (2592)`.

use ml_dsa::{KeyInit, MlDsa87};
use zeroize::Zeroize;

use crate::error::CryptoError;
use crate::fingerprint::Fingerprint;
use crate::ops::context::{SigningContext, SigningRole};
use crate::ops::signing::{
    decode_ml_dsa87_vk, encode_ml_dsa87_vk, sign_ml_dsa87, verify_ml_dsa87, Signature,
    SignatureAlgorithm, ML_DSA_87_VERIFYING_KEY_LEN,
};

/// Build an ML-DSA-87 signing key from a 32-byte seed, zeroizing the copy.
pub(crate) fn ml_dsa87_from_seed(seed: &[u8; 32]) -> ml_dsa::SigningKey<MlDsa87> {
    let mut xi = ml_dsa::B32::from(*seed);
    let key = ml_dsa::SigningKey::<MlDsa87>::new(&xi);
    xi.zeroize();
    key
}

/// Identity signing key (ML-DSA-87). The secret key is zeroized on drop.
pub struct IdentitySigningKey {
    signing: ml_dsa::SigningKey<MlDsa87>,
}

impl IdentitySigningKey {
    /// Deterministically build the key from a 32-byte ML-DSA seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: ml_dsa87_from_seed(seed),
        }
    }

    /// Sign `msg` under `ctx` (pure, hedged ML-DSA-87 with OS randomness).
    ///
    /// `ctx` must be an [`identity`](SigningRole::Identity) context;
    /// another role is [`CryptoError::InvalidSigningContext`].
    pub fn sign(&self, ctx: &SigningContext, msg: &[u8]) -> Result<Signature, CryptoError> {
        sign_ml_dsa87(&self.signing, ctx.bytes_for(SigningRole::Identity)?, msg)
    }

    /// The corresponding verifying key.
    pub fn verifying_key(&self) -> IdentityVerifyingKey {
        let vk: &ml_dsa::VerifyingKey<MlDsa87> = self.signing.as_ref();
        IdentityVerifyingKey { key: vk.clone() }
    }

    /// v3 fingerprint of the verifying key.
    pub fn fingerprint(&self) -> Fingerprint {
        self.verifying_key().fingerprint()
    }

    /// v2 fingerprint (zid 0.4.0) of the verifying key. **Migration only**;
    /// see [`IdentityVerifyingKey::fingerprint_v2`].
    pub fn fingerprint_v2(&self) -> Fingerprint {
        self.verifying_key().fingerprint_v2()
    }

    /// `did:zid:` identifier (v3) of the verifying key.
    pub fn did(&self) -> String {
        self.fingerprint().to_did()
    }
}

impl core::fmt::Debug for IdentitySigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentitySigningKey")
            .field("did", &self.did())
            .finish_non_exhaustive()
    }
}

/// Identity verifying key (ML-DSA-87).
#[derive(Clone, PartialEq, Debug)]
pub struct IdentityVerifyingKey {
    key: ml_dsa::VerifyingKey<MlDsa87>,
}

impl IdentityVerifyingKey {
    /// Encoded length: tag byte plus the ML-DSA-87 verifying key.
    pub const ENCODED_LEN: usize = 1 + ML_DSA_87_VERIFYING_KEY_LEN;

    /// Verify a signature over `msg` made under `ctx`.
    ///
    /// `ctx` must be an [`identity`](SigningRole::Identity) context;
    /// another role is [`CryptoError::InvalidSigningContext`], so a machine
    /// signature never verifies through an identity key.
    pub fn verify(
        &self,
        ctx: &SigningContext,
        msg: &[u8],
        sig: &Signature,
    ) -> Result<(), CryptoError> {
        verify_ml_dsa87(&self.key, ctx.bytes_for(SigningRole::Identity)?, msg, sig)
    }

    /// Verify a signature made by zid 0.4.0, with an empty context.
    ///
    /// **Migration only.** An empty-context signature is bound to no role
    /// or purpose, so it verifies in any protocol that uses this key. Use it
    /// to read signatures stored before 0.5.0, never for new ones: zid no
    /// longer makes them.
    pub fn verify_legacy(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        verify_ml_dsa87(&self.key, &[], msg, sig)
    }

    /// v3 fingerprint of this key, in the identity role.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::identity(SignatureAlgorithm::MlDsa87, &encode_ml_dsa87_vk(&self.key))
    }

    /// v2 fingerprint of this key, as zid 0.4.0 computed it
    /// (`SHA3-256("zid:fingerprint:v2" ‖ alg_id ‖ vk)`, no role).
    ///
    /// **Migration only, removed in 0.6.0.** Use it to recognise a `did:zid:`
    /// stored before 0.5.0 (compare with
    /// [`Fingerprint::from_did`]); zid never issues v2 DIDs, and
    /// [`did`](Self::did) and [`matches_did`](Self::matches_did) are v3.
    pub fn fingerprint_v2(&self) -> Fingerprint {
        Fingerprint::v2(SignatureAlgorithm::MlDsa87, &encode_ml_dsa87_vk(&self.key))
    }

    /// `did:zid:` identifier (v3) of this key.
    pub fn did(&self) -> String {
        self.fingerprint().to_did()
    }

    /// Check that `did` is this key's v3 DID. A v2 DID of the same key is
    /// a [`CryptoError::FingerprintMismatch`]; see
    /// [`fingerprint_v2`](Self::fingerprint_v2).
    pub fn matches_did(&self, did: &str) -> Result<(), CryptoError> {
        self.fingerprint().matches_did(did)
    }

    /// The raw ML-DSA-87 verifying key bytes (2592, no tag).
    pub fn ml_dsa_bytes(&self) -> Vec<u8> {
        encode_ml_dsa87_vk(&self.key)
    }

    /// Encode as `alg_id || verifying_key`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(SignatureAlgorithm::MlDsa87.id());
        out.extend_from_slice(&encode_ml_dsa87_vk(&self.key));
        out
    }

    /// Decode `alg_id || verifying_key` strictly (known tag, exact length).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&tag, rest) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "identity verifying key",
            expected: Self::ENCODED_LEN,
            got: 0,
        })?;
        SignatureAlgorithm::from_id(tag)?;
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidLength {
                what: "identity verifying key",
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        Ok(Self {
            key: decode_ml_dsa87_vk(rest)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_encoding() {
        let sk = IdentitySigningKey::from_seed(&[3u8; 32]);
        let vk = sk.verifying_key();
        let ctx = SigningContext::identity("test").unwrap();
        let sig = sk.sign(&ctx, b"msg").unwrap();
        assert!(vk.verify(&ctx, b"msg", &sig).is_ok());
        assert!(vk.verify(&ctx, b"other", &sig).is_err());
        assert!(vk.verify_legacy(b"msg", &sig).is_err());
        let bytes = vk.to_bytes();
        assert_eq!(bytes.len(), IdentityVerifyingKey::ENCODED_LEN);
        assert_eq!(IdentityVerifyingKey::from_bytes(&bytes).unwrap(), vk);
        assert_eq!(sk.did(), vk.did());
        assert!(vk.matches_did(&sk.did()).is_ok());
        assert_eq!(sk.fingerprint_v2(), vk.fingerprint_v2());
        assert!(matches!(
            vk.matches_did(&vk.fingerprint_v2().to_did()),
            Err(CryptoError::FingerprintMismatch)
        ));
    }

    #[test]
    fn machine_contexts_are_refused() {
        let sk = IdentitySigningKey::from_seed(&[3u8; 32]);
        let ctx = SigningContext::machine("test").unwrap();
        assert!(matches!(
            sk.sign(&ctx, b"msg"),
            Err(CryptoError::InvalidSigningContext(_))
        ));
        let sig = sk
            .sign(&SigningContext::identity("test").unwrap(), b"msg")
            .unwrap();
        assert!(matches!(
            sk.verifying_key().verify(&ctx, b"msg", &sig),
            Err(CryptoError::InvalidSigningContext(_))
        ));
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let sk = IdentitySigningKey::from_seed(&[3u8; 32]);
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("did:zid:"));
    }
}
