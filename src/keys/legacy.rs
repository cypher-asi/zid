//! Reading the version 1 [`MachinePublicKey`] encoding of zid 0.4.0.
//!
//! ```text
//! version (1) = 1 ‖ ML-DSA-87 vk (2592) ‖ ML-KEM-1024 ek (1568) ‖ caps (u32 LE) ‖ epoch (u64 LE)
//! ```
//!
//! 4173 bytes. zid no longer writes it: the capabilities and epoch in it
//! are covered by no hash and no signature (review finding code H1), and
//! the epoch is little-endian where the key derivation has it big-endian
//! (note N1). Read only, for migration: 0.6.0 is the last release that has it.

use crate::error::CryptoError;
use crate::keys::capabilities::{capabilities_from_bits, MachineKeyCapabilities};
use crate::keys::machine::{decode_ml_kem1024_ek, MachinePublicKey};
use crate::ops::encapsulation::ML_KEM_1024_ENCAPSULATION_KEY_LEN;
use crate::ops::signing::{decode_ml_dsa87_vk, ML_DSA_87_VERIFYING_KEY_LEN};
use crate::wire::Reader;

/// A machine public key read from the version 1 encoding of zid 0.4.0.
///
/// **Migration only; 0.6.0 is the last release that has it.** The keys are the machine's keys
/// (the same as in version 2); the capabilities and epoch are only what
/// the encoding claims. Nothing authenticates them: use them at most as
/// the input of a [`MachineCertificate`](crate::MachineCertificate) that
/// the identity issues after checking them some other way.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MachinePublicKeyV1 {
    key: MachinePublicKey,
    capabilities: MachineKeyCapabilities,
    epoch: u64,
}

impl MachinePublicKeyV1 {
    /// Version byte of this encoding.
    pub const VERSION: u8 = 1;
    /// Encoded length in bytes.
    pub const ENCODED_LEN: usize =
        1 + ML_DSA_87_VERIFYING_KEY_LEN + ML_KEM_1024_ENCAPSULATION_KEY_LEN + 4 + 8;

    /// Decode strictly: version 1, exact length, canonical keys and no
    /// unknown capability bits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let version = *bytes.first().ok_or(CryptoError::InvalidLength {
            what: "machine public key",
            expected: Self::ENCODED_LEN,
            got: 0,
        })?;
        if version != Self::VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                kind: "machine public key version",
                id: version,
            });
        }
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidLength {
                what: "machine public key",
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes, "machine public key");
        r.byte()?;
        let ml_dsa = decode_ml_dsa87_vk(r.take(ML_DSA_87_VERIFYING_KEY_LEN)?)?;
        let ml_kem = decode_ml_kem1024_ek(r.take(ML_KEM_1024_ENCAPSULATION_KEY_LEN)?)?;
        let capabilities = capabilities_from_bits(u32::from_le_bytes(r.array()?))?;
        let epoch = u64::from_le_bytes(r.array()?);
        r.finish()?;
        Ok(Self {
            key: MachinePublicKey { ml_dsa, ml_kem },
            capabilities,
            epoch,
        })
    }

    /// The machine's public keys.
    pub fn key(&self) -> &MachinePublicKey {
        &self.key
    }

    /// The machine's public keys, dropping the claims.
    pub fn into_key(self) -> MachinePublicKey {
        self.key
    }

    /// The capabilities the encoding claims. Unauthenticated.
    pub fn claimed_capabilities(&self) -> MachineKeyCapabilities {
        self.capabilities
    }

    /// The epoch the encoding claims. Unauthenticated.
    pub fn claimed_epoch(&self) -> u64 {
        self.epoch
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::machine::MachineKeyPair;

    fn v1_bytes(pk: &MachinePublicKey, caps: u32, epoch: u64) -> Vec<u8> {
        [
            &[1u8][..],
            &pk.ml_dsa_bytes(),
            &pk.ml_kem_bytes(),
            &caps.to_le_bytes(),
            &epoch.to_le_bytes(),
        ]
        .concat()
    }

    #[test]
    fn reads_version_1() {
        let pk = MachineKeyPair::from_derived_seeds(
            &[1u8; 32],
            &[2u8; 64],
            MachineKeyCapabilities::SIGN,
            7,
        )
        .public_key();
        let bytes = v1_bytes(&pk, 0x02, 7);
        assert_eq!(bytes.len(), 4173);
        let v1 = MachinePublicKeyV1::from_bytes(&bytes).unwrap();
        assert_eq!(v1.key(), &pk);
        assert_eq!(v1.claimed_capabilities(), MachineKeyCapabilities::SIGN);
        assert_eq!(v1.claimed_epoch(), 7);
        assert_eq!(v1.into_key(), pk);

        let mut unknown_bit = v1_bytes(&pk, 0x8000_0000, 7);
        assert!(matches!(
            MachinePublicKeyV1::from_bytes(&unknown_bit),
            Err(CryptoError::InvalidEncoding(_))
        ));
        unknown_bit[0] = 2;
        assert!(matches!(
            MachinePublicKeyV1::from_bytes(&unknown_bit),
            Err(CryptoError::UnknownAlgorithm { id: 2, .. })
        ));
        assert!(matches!(
            MachinePublicKeyV1::from_bytes(&pk.to_bytes()),
            Err(CryptoError::UnknownAlgorithm { id: 2, .. })
        ));
    }
}
