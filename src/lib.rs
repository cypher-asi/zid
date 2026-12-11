//! Post-quantum-only identity keys.
//!
//! A 256-bit [`NeuralKey`] root secret deterministically derives (HKDF-SHA-512)
//! an ML-DSA-87 [`IdentitySigningKey`] per [`IdentityId`] and an ML-DSA-87 +
//! ML-KEM-1024 [`MachineKeyPair`] per machine and epoch. Every encoded
//! signature, key and encapsulation bundle carries an algorithm tag or
//! version byte and is decoded strictly.
//!
//! Keys are named by a [`Fingerprint`]:
//! a version byte, then SHA-384 over the key's role (identity or machine)
//! and its public keys with their algorithm ids. A machine's fingerprint covers both
//! of its public keys; its capabilities and epoch, and the fact that it
//! belongs to an identity, are stated by a [`MachineCertificate`] that the
//! identity key signs, with a serial number and a validity, and that a
//! verifier checks against its [`CertificateExpectations`].
//!
//! Every signature is made and checked under a [`SigningContext`]
//! (`zid:v3:<role>:<purpose>`), so it is bound to the role of its key and
//! the purpose it was made for. Keys from an encapsulated secret come from
//! [`SharedSecret::derive_key`], bound to a purpose, the recipient and the
//! bundle. [`MachinePublicKey::seal`] and [`MachineKeyPair::open`] are
//! HPKE (RFC 9180) with ML-KEM-1024, HKDF-SHA384 and AES-256-GCM, for
//! encrypting to a machine key in a standard way, bound to the recipient's
//! fingerprint and a context the caller names.
//! [`MachineKeyPair::seal_signed`] and [`MachineKeyPair::open_signed`] add
//! the sender's signature, so the recipient knows which machine sent an
//! envelope. [`Transcript`] builds the length-prefixed messages to sign or
//! bind.
//!
//! ZID reads and writes one version of each format. What ZID 0.4.0 to
//! 0.8 wrote and 0.9.0 no longer accepts is listed in the README.
//!
//! With the `shamir` feature (default) the root secret can be split into
//! threshold shares (coefficients from the OS RNG) and used ephemerally to
//! sign, derive machine keys or issue machine certificates. Every function
//! that uses a key recovered from shares takes the expected identity's
//! [`Fingerprint`] and refuses shares that recover another identity.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod fingerprint;
pub mod keys;
pub(crate) mod ops;
#[cfg(feature = "shamir")]
pub(crate) mod sharing;
#[cfg(test)]
mod standard_vectors;
pub mod transcript;
pub mod types;
pub(crate) mod wire;

pub use error::CryptoError;
pub use fingerprint::{Fingerprint, FINGERPRINT_VERSION};
pub use keys::capabilities::MachineKeyCapabilities;
pub use keys::certificate::{
    CertificateClaims, CertificateExpectations, CertificateRejection, MachineCertificate,
    VerifiedCertificate, MACHINE_CERTIFICATE_PURPOSE, MACHINE_CERTIFICATE_VERSION,
};
pub use keys::identity::{IdentitySigningKey, IdentityVerifyingKey};
pub use keys::machine::{MachineKeyPair, MachinePublicKey, MACHINE_PUBLIC_KEY_VERSION};
pub use keys::neural::NeuralKey;
pub use ops::context::{
    SigningContext, SigningRole, MAX_SIGNING_CONTEXT_LEN, SIGNING_CONTEXT_PREFIX,
};
pub use ops::encapsulation::{
    EncapBundle, KemAlgorithm, SharedSecret, KEM_DERIVE_KEY_LABEL, MAX_DERIVED_KEY_LEN,
    MAX_DERIVE_KEY_PURPOSE_LEN, MIN_DERIVED_KEY_LEN, ML_KEM_1024_CIPHERTEXT_LEN,
    ML_KEM_1024_ENCAPSULATION_KEY_LEN,
};
pub use ops::hpke::{
    OpenedEnvelope, SealedEnvelope, SignedEnvelope, AES_256_GCM_TAG_LEN, HPKE_AEAD_ID,
    HPKE_EXPORT_LABEL, HPKE_KDF_ID, HPKE_KEM_ID, HPKE_SEAL_LABEL, HPKE_SIGNED_LABEL,
    MESSAGE_ID_LEN, SEALED_ENVELOPE_VERSION, SIGNED_ENVELOPE_PURPOSE, SIGNED_ENVELOPE_VERSION,
};
pub use ops::signing::{
    Signature, SignatureAlgorithm, ML_DSA_87_SIGNATURE_LEN, ML_DSA_87_VERIFYING_KEY_LEN,
};
#[cfg(feature = "shamir")]
pub use sharing::shamir::{combine as shamir_combine, split as shamir_split, ShamirShare};
#[cfg(feature = "shamir")]
pub use sharing::shares_api::{
    derive_machine_keypair_from_shares, generate_identity, identity_from_shares,
    issue_machine_certificate_with_shares, sign_with_shares, verify_shares, IdentityBundle,
    IdentityInfo,
};
pub use transcript::Transcript;
pub use types::{IdentityId, MachineId};

/// Derive an [`IdentitySigningKey`] (ML-DSA-87) from a NeuralKey and identity ID.
pub fn derive_identity_signing_key(
    nk: &NeuralKey,
    identity_id: IdentityId,
) -> Result<IdentitySigningKey, CryptoError> {
    ops::derivation::derive_identity_signing_key(nk, identity_id)
}

/// Derive a [`MachineKeyPair`] (ML-DSA-87 + ML-KEM-1024) from a NeuralKey,
/// identity/machine IDs, epoch and capabilities.
pub fn derive_machine_keypair(
    nk: &NeuralKey,
    identity_id: IdentityId,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
) -> Result<MachineKeyPair, CryptoError> {
    ops::derivation::derive_machine_keypair(nk, identity_id, machine_id, epoch, capabilities)
}

/// Test-only helpers for deterministic key derivation and Shamir splits
/// from raw seeds.
///
/// External crates enable via `zid = { ..., features = ["testkit"] }` in
/// `[dev-dependencies]`. Never enable in a shipped build.
#[cfg(feature = "testkit")]
pub mod testkit {
    use crate::error::CryptoError;
    use crate::keys::capabilities::MachineKeyCapabilities;
    use crate::keys::identity::IdentitySigningKey;
    use crate::keys::machine::MachineKeyPair;
    use crate::keys::neural::NeuralKey;
    use crate::types::{IdentityId, MachineId};

    /// Derive an identity signing key from a raw 32-byte seed (deterministic).
    pub fn derive_identity_signing_key_from_seed(
        seed: &[u8; 32],
        identity_id: IdentityId,
    ) -> Result<IdentitySigningKey, CryptoError> {
        let nk = NeuralKey::from_bytes(seed);
        crate::ops::derivation::derive_identity_signing_key(&nk, identity_id)
    }

    /// Derive a machine key pair from a raw 32-byte seed (deterministic).
    pub fn derive_machine_keypair_from_seed(
        seed: &[u8; 32],
        identity_id: IdentityId,
        machine_id: MachineId,
        epoch: u64,
        capabilities: MachineKeyCapabilities,
    ) -> Result<MachineKeyPair, CryptoError> {
        let nk = NeuralKey::from_bytes(seed);
        crate::ops::derivation::derive_machine_keypair(
            &nk,
            identity_id,
            machine_id,
            epoch,
            capabilities,
        )
    }

    /// HKDF info of the coefficients of [`shamir_split_from_seed`].
    #[cfg(feature = "shamir")]
    const SHAMIR_COEFFICIENTS_INFO: &[u8] = b"zid:testkit:shamir-coefficients:v1";

    /// [`shamir_split`](crate::shamir_split) with the polynomial
    /// coefficients taken from `seed` instead of the OS RNG, so a test can
    /// reproduce a split. The coefficients are HKDF-SHA-512 of `seed` (no
    /// salt, info `zid:testkit:shamir-coefficients:v1`); the same secret,
    /// layout and seed always give the same shares.
    ///
    /// **Never for real secrets:** whoever knows the seed and one share
    /// knows the secret.
    #[cfg(feature = "shamir")]
    pub fn shamir_split_from_seed(
        secret: &[u8; 32],
        total: usize,
        threshold: usize,
        seed: &[u8; 32],
    ) -> Result<Vec<crate::ShamirShare>, CryptoError> {
        crate::sharing::shamir::split_with(secret, total, threshold, |coefficients| {
            crate::ops::derivation::hkdf_expand_into(seed, SHAMIR_COEFFICIENTS_INFO, coefficients)
        })
    }

    /// The share at `x` with value `y`, as
    /// [`shamir_split`](crate::shamir_split) makes one (the encoding
    /// carries its checksum). For tests and fuzzing that need every share
    /// value reachable: such a share belongs to no real secret unless the
    /// caller made it so. Refuses x = 0.
    #[cfg(feature = "shamir")]
    pub fn shamir_share_from_point(x: u8, y: &[u8; 32]) -> Result<crate::ShamirShare, CryptoError> {
        crate::ShamirShare::from_point(x, y)
    }
}
