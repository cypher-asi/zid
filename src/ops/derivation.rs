//! HKDF-SHA256 key derivation with domain separation.
//!
//! The labels follow zero-id conventions and must never change: the same
//! NeuralKey has to produce the same keys in every zid release and in
//! zero-id (`tests/it/compat.rs` pins this with known-answer vectors).
//!
//! - identity Ed25519 seed: `HKDF(nk, "cypher:id:identity:v1" || identity_id)`
//! - identity ML-DSA-65 seed: `HKDF(nk, "cypher:id:identity:pq-sign:v1" || identity_id)`
//! - machine seed: `HKDF(nk, "cypher:shared:machine:v1" || identity_id || machine_id || epoch_be)`
//! - machine key seeds: `HKDF(machine_seed, "cypher:shared:machine:<alg>:v1" || machine_id)`

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::identity::IdentitySigningKey;
use crate::keys::machine::MachineKeyPair;
use crate::keys::neural::NeuralKey;
use crate::types::{IdentityId, MachineId};

const LABEL_IDENTITY: &[u8] = b"cypher:id:identity:v1";
const LABEL_IDENTITY_PQ_SIGN: &[u8] = b"cypher:id:identity:pq-sign:v1";
const LABEL_MACHINE: &[u8] = b"cypher:shared:machine:v1";
const LABEL_MACHINE_SIGN: &[u8] = b"cypher:shared:machine:sign:v1";
const LABEL_MACHINE_ENCRYPT: &[u8] = b"cypher:shared:machine:encrypt:v1";
const LABEL_MACHINE_PQ_SIGN: &[u8] = b"cypher:shared:machine:pq-sign:v1";
const LABEL_MACHINE_PQ_ENCRYPT: &[u8] = b"cypher:shared:machine:pq-encrypt:v1";

/// Derive an [`IdentitySigningKey`] (Ed25519 + ML-DSA-65) from a NeuralKey.
pub(crate) fn derive_identity_signing_key(
    nk: &NeuralKey,
    identity_id: IdentityId,
) -> Result<IdentitySigningKey, CryptoError> {
    let id = identity_id.as_bytes();
    let ed25519_seed = hkdf_derive_32(nk.as_bytes(), &build_info(LABEL_IDENTITY, &[id]))?;
    let ml_dsa_seed = hkdf_derive_32(nk.as_bytes(), &build_info(LABEL_IDENTITY_PQ_SIGN, &[id]))?;
    Ok(IdentitySigningKey::from_seeds(&ed25519_seed, &ml_dsa_seed))
}

/// Derive a [`MachineKeyPair`] (Ed25519 + ML-DSA-65 signing, X25519 +
/// ML-KEM-768 encryption) from a NeuralKey.
///
/// Two levels: a machine seed bound to identity, machine and epoch, then one
/// seed per algorithm bound to the machine id.
pub(crate) fn derive_machine_keypair(
    nk: &NeuralKey,
    identity_id: IdentityId,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
) -> Result<MachineKeyPair, CryptoError> {
    let epoch_be = epoch.to_be_bytes();
    let mid = machine_id.as_bytes();
    let machine_seed = hkdf_derive_32(
        nk.as_bytes(),
        &build_info(LABEL_MACHINE, &[identity_id.as_bytes(), mid, &epoch_be]),
    )?;
    let derive = |label: &[u8]| hkdf_derive_32(machine_seed.as_ref(), &build_info(label, &[mid]));
    let sign_seed = derive(LABEL_MACHINE_SIGN)?;
    let encrypt_seed = derive(LABEL_MACHINE_ENCRYPT)?;
    let pq_sign_seed = derive(LABEL_MACHINE_PQ_SIGN)?;
    let pq_encrypt_seed = derive(LABEL_MACHINE_PQ_ENCRYPT)?;
    MachineKeyPair::from_seeds(
        &sign_seed,
        &encrypt_seed,
        &pq_sign_seed,
        &pq_encrypt_seed,
        capabilities,
        epoch,
    )
}

/// HKDF-SHA256 extract (no salt) then expand to 32 bytes that zeroize on drop.
pub(crate) fn hkdf_derive_32(ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .map_err(|_| CryptoError::HkdfExpandFailed)?;
    Ok(out)
}

fn build_info(prefix: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let len = prefix.len() + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut info = Vec::with_capacity(len);
    info.extend_from_slice(prefix);
    for part in parts {
        info.extend_from_slice(part);
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_info_concatenates_prefix_and_parts() {
        assert_eq!(build_info(b"prefix:", &[b"aaa", b"bbb"]), b"prefix:aaabbb");
        assert_eq!(build_info(b"only-prefix", &[]), b"only-prefix");
    }

    #[test]
    fn hkdf_is_deterministic_and_label_separated() {
        let a = hkdf_derive_32(b"ikm", b"info-a").unwrap();
        let a2 = hkdf_derive_32(b"ikm", b"info-a").unwrap();
        let b = hkdf_derive_32(b"ikm", b"info-b").unwrap();
        assert_eq!(*a, *a2);
        assert_ne!(*a, *b);
    }

    #[test]
    fn labels_are_distinct() {
        let labels = [
            LABEL_IDENTITY,
            LABEL_IDENTITY_PQ_SIGN,
            LABEL_MACHINE,
            LABEL_MACHINE_SIGN,
            LABEL_MACHINE_ENCRYPT,
            LABEL_MACHINE_PQ_SIGN,
            LABEL_MACHINE_PQ_ENCRYPT,
        ];
        for (i, a) in labels.iter().enumerate() {
            for b in &labels[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn identity_derivation_is_deterministic_and_id_bound() {
        let nk = NeuralKey::from_bytes([0xAB; 32]);
        let k1 = derive_identity_signing_key(&nk, IdentityId::new([1; 16])).unwrap();
        let k2 = derive_identity_signing_key(&nk, IdentityId::new([1; 16])).unwrap();
        let k3 = derive_identity_signing_key(&nk, IdentityId::new([2; 16])).unwrap();
        assert_eq!(k1.verifying_key(), k2.verifying_key());
        assert_ne!(k1.ed25519_public_bytes(), k3.ed25519_public_bytes());
        assert_ne!(k1.verifying_key(), k3.verifying_key());
    }
}
