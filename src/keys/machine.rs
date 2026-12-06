//! Machine key pairs (Ed25519 + ML-DSA-65 signing, X25519 + ML-KEM-768
//! encryption).
//!
//! Encoded [`MachinePublicKey`] (3213 bytes):
//! `version (1) || Ed25519 vk (32) || X25519 pk (32) || ML-DSA-65 vk (1952)
//! || ML-KEM-768 ek (1184) || caps (u32 LE) || epoch (u64 LE)`.

use ml_dsa::MlDsa65;
use ml_kem::{KeyExport as _, MlKem768};
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::CryptoError;
pub use crate::keys::capabilities::MachineKeyCapabilities;
use crate::ops::derivation::hkdf_derive_32;
use crate::ops::signing::{
    decode_ed25519_vk, decode_ml_dsa65_vk, encode_ml_dsa65_vk, fixed, hybrid_sign, hybrid_verify,
    ml_dsa65_from_seed, HybridSignature, ML_DSA_65_VERIFYING_KEY_LEN,
};

/// Version byte of the [`MachinePublicKey`] encoding.
pub const MACHINE_PUBLIC_KEY_VERSION: u8 = 1;
/// ML-KEM-768 encapsulation key length in bytes (FIPS 203).
pub const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1_184;

pub(crate) type KemDecapKey = ml_kem::DecapsulationKey<MlKem768>;
pub(crate) type KemEncapKey = ml_kem::EncapsulationKey<MlKem768>;

const ED_START: usize = 1;
const X_START: usize = ED_START + 32;
const DSA_START: usize = X_START + 32;
const KEM_START: usize = DSA_START + ML_DSA_65_VERIFYING_KEY_LEN;
const CAPS_START: usize = KEM_START + ML_KEM_768_ENCAPSULATION_KEY_LEN;
const EPOCH_START: usize = CAPS_START + 4;

/// Machine Key Pair — full hybrid key set for a single machine/device.
///
/// Contains Ed25519 + ML-DSA-65 for signing and X25519 + ML-KEM-768 for
/// encryption/key encapsulation. All four key types are always present, and
/// every secret zeroizes itself on drop.
pub struct MachineKeyPair {
    pub(crate) ed25519_signing: ed25519_dalek::SigningKey,
    pub(crate) x25519_secret: x25519_dalek::StaticSecret,
    pub(crate) ml_dsa_signing: ml_dsa::SigningKey<MlDsa65>,
    pub(crate) ml_kem_decap: KemDecapKey,
    pub(crate) capabilities: MachineKeyCapabilities,
    pub(crate) epoch: u64,
}

impl MachineKeyPair {
    /// Construct from pre-derived seed material.
    pub fn from_seeds(
        sign_seed: &[u8; 32],
        encrypt_seed: &[u8; 32],
        pq_sign_seed: &[u8; 32],
        pq_encrypt_seed: &[u8; 32],
        capabilities: MachineKeyCapabilities,
        epoch: u64,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            ed25519_signing: ed25519_dalek::SigningKey::from_bytes(sign_seed),
            x25519_secret: x25519_dalek::StaticSecret::from(*encrypt_seed),
            ml_dsa_signing: ml_dsa65_from_seed(pq_sign_seed),
            ml_kem_decap: ml_kem768_from_seed(pq_encrypt_seed)?,
            capabilities,
            epoch,
        })
    }

    /// Produce a hybrid signature (Ed25519 + ML-DSA-65) over `msg`.
    pub fn sign(&self, msg: &[u8]) -> Result<HybridSignature, CryptoError> {
        hybrid_sign(&self.ed25519_signing, &self.ml_dsa_signing, msg)
    }

    /// Extract the corresponding public key.
    pub fn public_key(&self) -> MachinePublicKey {
        let ml_dsa: &ml_dsa::VerifyingKey<MlDsa65> = self.ml_dsa_signing.as_ref();
        MachinePublicKey {
            ed25519_verifying: self.ed25519_signing.verifying_key(),
            x25519_public: x25519_dalek::PublicKey::from(&self.x25519_secret),
            ml_dsa_verifying: ml_dsa.clone(),
            ml_kem_encap: self.ml_kem_decap.encapsulation_key().clone(),
            capabilities: self.capabilities,
            epoch: self.epoch,
        }
    }

    /// Access the raw Ed25519 signing key (for Ed25519-only signature operations).
    pub fn ed25519_signing_key(&self) -> &ed25519_dalek::SigningKey {
        &self.ed25519_signing
    }

    /// The capability flags granted to this machine.
    pub fn capabilities(&self) -> MachineKeyCapabilities {
        self.capabilities
    }

    /// The epoch (rotation counter) for this machine key set.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

impl core::fmt::Debug for MachineKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MachineKeyPair")
            .field("capabilities", &self.capabilities)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Machine Public Key — all four public key components for a machine.
///
/// Used for signature verification and hybrid key encapsulation.
#[derive(Debug, Clone, PartialEq)]
pub struct MachinePublicKey {
    pub(crate) ed25519_verifying: ed25519_dalek::VerifyingKey,
    pub(crate) x25519_public: x25519_dalek::PublicKey,
    pub(crate) ml_dsa_verifying: ml_dsa::VerifyingKey<MlDsa65>,
    pub(crate) ml_kem_encap: KemEncapKey,
    pub(crate) capabilities: MachineKeyCapabilities,
    pub(crate) epoch: u64,
}

impl MachinePublicKey {
    /// Encoded length of [`to_bytes`](Self::to_bytes) (3213).
    pub const ENCODED_LEN: usize = EPOCH_START + 8;

    /// Verify a hybrid signature: both Ed25519 and ML-DSA-65 must pass.
    pub fn verify(&self, msg: &[u8], sig: &HybridSignature) -> Result<(), CryptoError> {
        hybrid_verify(&self.ed25519_verifying, &self.ml_dsa_verifying, msg, sig)
    }

    /// Access the raw Ed25519 public key bytes (signing).
    pub fn ed25519_bytes(&self) -> [u8; 32] {
        self.ed25519_verifying.to_bytes()
    }

    /// Access the raw X25519 public key bytes (encryption).
    pub fn x25519_bytes(&self) -> [u8; 32] {
        self.x25519_public.to_bytes()
    }

    /// Access the ML-DSA-65 verifying key bytes (PQ signing, 1952 bytes).
    pub fn ml_dsa_bytes(&self) -> Vec<u8> {
        encode_ml_dsa65_vk(&self.ml_dsa_verifying)
    }

    /// Access the ML-KEM-768 encapsulation key bytes (PQ encryption, 1184 bytes).
    pub fn ml_kem_bytes(&self) -> Vec<u8> {
        self.ml_kem_encap.to_bytes().to_vec()
    }

    /// The capability flags granted to this machine.
    pub fn capabilities(&self) -> MachineKeyCapabilities {
        self.capabilities
    }

    /// The epoch (rotation counter) for this machine key set.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Encode as `version || ed25519 || x25519 || ml_dsa || ml_kem || caps_le || epoch_le`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(MACHINE_PUBLIC_KEY_VERSION);
        out.extend_from_slice(self.ed25519_verifying.as_bytes());
        out.extend_from_slice(self.x25519_public.as_bytes());
        out.extend_from_slice(&self.ml_dsa_bytes());
        out.extend_from_slice(&self.ml_kem_bytes());
        out.extend_from_slice(&self.capabilities.bits().to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out
    }

    /// Decode strictly: known version, exact length, valid and canonical
    /// keys, and no unknown capability bits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let version = *bytes.first().ok_or(CryptoError::InvalidKeyLength {
            expected: Self::ENCODED_LEN,
            got: 0,
        })?;
        if version != MACHINE_PUBLIC_KEY_VERSION {
            return Err(CryptoError::UnknownVersion {
                what: "machine public key",
                version,
            });
        }
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        let x25519: [u8; 32] = fixed(&bytes[X_START..DSA_START])?;
        Ok(Self {
            ed25519_verifying: decode_ed25519_vk(&bytes[ED_START..X_START])?,
            x25519_public: x25519_dalek::PublicKey::from(x25519),
            ml_dsa_verifying: decode_ml_dsa65_vk(&bytes[DSA_START..KEM_START])?,
            ml_kem_encap: decode_ml_kem768_ek(&bytes[KEM_START..CAPS_START])?,
            capabilities: decode_caps(&bytes[CAPS_START..EPOCH_START])?,
            epoch: u64::from_le_bytes(fixed(&bytes[EPOCH_START..])?),
        })
    }
}

fn decode_caps(bytes: &[u8]) -> Result<MachineKeyCapabilities, CryptoError> {
    MachineKeyCapabilities::from_bits(u32::from_le_bytes(fixed(bytes)?)).ok_or(
        CryptoError::InvalidEncoding("unknown machine capability bits"),
    )
}

fn decode_ml_kem768_ek(bytes: &[u8]) -> Result<KemEncapKey, CryptoError> {
    let arr =
        ml_kem::Key::<KemEncapKey>::try_from(bytes).map_err(|_| CryptoError::InvalidKeyLength {
            expected: ML_KEM_768_ENCAPSULATION_KEY_LEN,
            got: bytes.len(),
        })?;
    let ek = KemEncapKey::new(&arr)
        .map_err(|_| CryptoError::InvalidEncoding("ML-KEM-768 encapsulation key"))?;
    if ek.to_bytes().as_slice() != bytes {
        return Err(CryptoError::InvalidEncoding("ML-KEM-768 encapsulation key"));
    }
    Ok(ek)
}

/// Deterministically build the ML-KEM-768 key from a 32-byte seed:
/// `d = HKDF(seed, "mlkem768:d")`, `z = HKDF(seed, "mlkem768:z")`.
fn ml_kem768_from_seed(seed: &[u8; 32]) -> Result<KemDecapKey, CryptoError> {
    let d = hkdf_derive_32(seed, b"mlkem768:d")?;
    let z = hkdf_derive_32(seed, b"mlkem768:z")?;
    let mut d_z = Zeroizing::new([0u8; 64]);
    d_z[..32].copy_from_slice(d.as_ref());
    d_z[32..].copy_from_slice(z.as_ref());
    let mut kem_seed = ml_kem::Seed::from(*d_z);
    let key = KemDecapKey::from_seed(kem_seed);
    kem_seed.zeroize();
    Ok(key)
}

#[cfg(test)]
mod tests;
