//! Identity-signed machine-key certificates (proposal 11).
//!
//! A [`MachineCertificate`] is the identity's statement that a machine,
//! named by its v3 fingerprint, belongs to the identity with the given
//! capabilities and epoch. It is what authenticates capabilities and epoch,
//! which are not part of the machine's fingerprint, and what ties a machine to its
//! identity (review finding code H1).
//!
//! Encoding, version 1 (4783 bytes), where `lp(x)` is `x` behind its length
//! as a u32 big-endian and integers are big-endian:
//!
//! ```text
//! version (1) = 1
//!   ‖ lp(identity fingerprint, v3 (49))
//!   ‖ identity_id (16) ‖ machine_id (16)
//!   ‖ epoch (u64 BE) ‖ capabilities (u32 BE)
//!   ‖ lp(machine fingerprint, v3 (49))
//!   ‖ lp(signature (4628))
//! ```
//!
//! The signature is the identity key's, under the signing context
//! `zid:v3:identity:machine-cert`, over every byte before `lp(signature)`.
//! Only v3 fingerprints are accepted inside: a v2 fingerprint covers
//! neither the role nor the machine's KEM key.

use crate::error::CryptoError;
use crate::fingerprint::Fingerprint;
use crate::keys::capabilities::{capabilities_from_bits, MachineKeyCapabilities};
use crate::keys::identity::{IdentitySigningKey, IdentityVerifyingKey};
use crate::keys::machine::MachinePublicKey;
use crate::ops::context::SigningContext;
use crate::ops::signing::{Signature, ML_DSA_87_SIGNATURE_LEN};
use crate::types::{IdentityId, MachineId};
use crate::wire::{push_field, Reader};

/// Version byte of the [`MachineCertificate`] encoding.
pub const MACHINE_CERTIFICATE_VERSION: u8 = 1;

/// Purpose of the identity signing context of a machine certificate
/// (`zid:v3:identity:machine-cert`).
pub const MACHINE_CERTIFICATE_PURPOSE: &str = "machine-cert";

/// Length of a tagged ML-DSA-87 signature.
const SIGNATURE_FIELD_LEN: usize = 1 + ML_DSA_87_SIGNATURE_LEN;

/// An identity-signed certificate for a machine key.
///
/// Read its fields only after [`verify`](Self::verify) succeeded against
/// the identity key you trust and the machine key you hold.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MachineCertificate {
    identity: Fingerprint,
    identity_id: IdentityId,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
    machine: Fingerprint,
    signature: Signature,
}

impl MachineCertificate {
    /// Encoded length in bytes.
    pub const ENCODED_LEN: usize = 1
        + (4 + Fingerprint::LEN)
        + 16
        + 16
        + 8
        + 4
        + (4 + Fingerprint::LEN)
        + (4 + SIGNATURE_FIELD_LEN);

    /// Issue a certificate: `identity_key` states that `machine_key`, with
    /// `machine_id`, belongs to the identity `identity_id` with
    /// `capabilities` at `epoch`.
    ///
    /// zid does not check that the machine key was derived from the same
    /// root or with these values: the identity vouches for what it signs.
    /// For a key from [`derive_machine_keypair`](crate::derive_machine_keypair),
    /// pass the key pair's [`epoch`](crate::MachineKeyPair::epoch) and
    /// [`capabilities`](crate::MachineKeyPair::capabilities).
    pub fn issue(
        identity_key: &IdentitySigningKey,
        identity_id: IdentityId,
        machine_key: &MachinePublicKey,
        machine_id: MachineId,
        epoch: u64,
        capabilities: MachineKeyCapabilities,
    ) -> Result<Self, CryptoError> {
        let unsigned = Unsigned {
            identity: identity_key.fingerprint(),
            identity_id,
            machine_id,
            epoch,
            capabilities,
            machine: machine_key.fingerprint(),
        };
        let signature = identity_key.sign(&context()?, &unsigned.to_bytes())?;
        Ok(unsigned.with_signature(signature))
    }

    /// Verify the certificate against the identity key it claims to be
    /// from and the machine key it claims to certify.
    ///
    /// Fails with [`CryptoError::FingerprintMismatch`] when either key's v3
    /// fingerprint is not the one in the certificate, and with
    /// [`CryptoError::SignatureVerifyFailed`] when the signature does not
    /// cover exactly these fields.
    pub fn verify(
        &self,
        identity_key: &IdentityVerifyingKey,
        machine_key: &MachinePublicKey,
    ) -> Result<(), CryptoError> {
        if identity_key.fingerprint() != self.identity || machine_key.fingerprint() != self.machine
        {
            return Err(CryptoError::FingerprintMismatch);
        }
        identity_key.verify(&context()?, &self.unsigned().to_bytes(), &self.signature)
    }

    /// v3 fingerprint of the issuing identity key.
    pub fn identity_fingerprint(&self) -> &Fingerprint {
        &self.identity
    }

    /// The identity the machine belongs to.
    pub fn identity_id(&self) -> IdentityId {
        self.identity_id
    }

    /// The machine's id.
    pub fn machine_id(&self) -> MachineId {
        self.machine_id
    }

    /// The epoch (rotation counter) of the machine key.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The capabilities the identity grants the machine key.
    pub fn capabilities(&self) -> MachineKeyCapabilities {
        self.capabilities
    }

    /// v3 fingerprint of the certified machine key.
    pub fn machine_fingerprint(&self) -> &Fingerprint {
        &self.machine
    }

    /// The identity key's signature.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Encode (see the [module docs](self)).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.unsigned().to_bytes();
        push_field(&mut out, &self.signature.to_bytes());
        out
    }

    /// Decode strictly: known version, exact length, v3 fingerprints,
    /// length fields equal to what the version fixes, known capability
    /// bits and a well-formed ML-DSA-87 signature. Decoding does not
    /// verify; call [`verify`](Self::verify).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let version = *bytes.first().ok_or(CryptoError::InvalidLength {
            what: "machine certificate",
            expected: Self::ENCODED_LEN,
            got: 0,
        })?;
        if version != MACHINE_CERTIFICATE_VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                kind: "machine certificate version",
                id: version,
            });
        }
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidLength {
                what: "machine certificate",
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes, "machine certificate");
        r.byte()?;
        let identity = Fingerprint::from_bytes(r.field(Fingerprint::LEN)?)?;
        let identity_id = IdentityId::new(r.array()?);
        let machine_id = MachineId::new(r.array()?);
        let epoch = u64::from_be_bytes(r.array()?);
        let capabilities = capabilities_from_bits(u32::from_be_bytes(r.array()?))?;
        let machine = Fingerprint::from_bytes(r.field(Fingerprint::LEN)?)?;
        let signature = Signature::from_bytes(r.field(SIGNATURE_FIELD_LEN)?)?;
        r.finish()?;
        Ok(Unsigned {
            identity,
            identity_id,
            machine_id,
            epoch,
            capabilities,
            machine,
        }
        .with_signature(signature))
    }

    fn unsigned(&self) -> Unsigned {
        Unsigned {
            identity: self.identity,
            identity_id: self.identity_id,
            machine_id: self.machine_id,
            epoch: self.epoch,
            capabilities: self.capabilities,
            machine: self.machine,
        }
    }
}

/// The signed fields of a certificate.
struct Unsigned {
    identity: Fingerprint,
    identity_id: IdentityId,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
    machine: Fingerprint,
}

impl Unsigned {
    /// The bytes the identity signs: the encoding up to `lp(signature)`.
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MachineCertificate::ENCODED_LEN);
        out.push(MACHINE_CERTIFICATE_VERSION);
        push_field(&mut out, self.identity.as_bytes());
        out.extend_from_slice(self.identity_id.as_bytes());
        out.extend_from_slice(self.machine_id.as_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.capabilities.bits().to_be_bytes());
        push_field(&mut out, self.machine.as_bytes());
        out
    }

    fn with_signature(self, signature: Signature) -> MachineCertificate {
        MachineCertificate {
            identity: self.identity,
            identity_id: self.identity_id,
            machine_id: self.machine_id,
            epoch: self.epoch,
            capabilities: self.capabilities,
            machine: self.machine,
            signature,
        }
    }
}

fn context() -> Result<SigningContext, CryptoError> {
    SigningContext::identity(MACHINE_CERTIFICATE_PURPOSE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::machine::MachineKeyPair;

    const IDENTITY: IdentityId = IdentityId::new([1; 16]);
    const MACHINE: MachineId = MachineId::new([2; 16]);

    fn fixture() -> (IdentitySigningKey, MachinePublicKey, MachineCertificate) {
        let sk = IdentitySigningKey::from_seed(&[3; 32]);
        let pk =
            MachineKeyPair::from_derived_seeds(&[4; 32], &[5; 64], MachineKeyCapabilities::SIGN, 9)
                .public_key();
        let cert = MachineCertificate::issue(
            &sk,
            IDENTITY,
            &pk,
            MACHINE,
            0x0102_0304_0506_0708,
            MachineKeyCapabilities::SIGN | MachineKeyCapabilities::FETCH,
        )
        .unwrap();
        (sk, pk, cert)
    }

    #[test]
    fn issue_verify_and_layout() {
        let (sk, pk, cert) = fixture();
        assert!(cert.verify(&sk.verifying_key(), &pk).is_ok());
        let bytes = cert.to_bytes();
        assert_eq!(bytes.len(), MachineCertificate::ENCODED_LEN);
        assert_eq!(bytes.len(), 4783);
        assert_eq!(bytes[0], MACHINE_CERTIFICATE_VERSION);
        assert_eq!(&bytes[1..5], &49u32.to_be_bytes());
        assert_eq!(&bytes[5..54], sk.fingerprint().as_bytes());
        assert_eq!(&bytes[54..70], IDENTITY.as_bytes());
        assert_eq!(&bytes[70..86], MACHINE.as_bytes());
        assert_eq!(&bytes[86..94], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&bytes[94..98], &[0, 0, 0, 0x82]);
        assert_eq!(&bytes[102..151], pk.fingerprint().as_bytes());
        assert_eq!(&bytes[151..155], &4628u32.to_be_bytes());
        assert_eq!(MachineCertificate::from_bytes(&bytes).unwrap(), cert);
    }

    #[test]
    fn verify_refuses_other_keys_and_changed_fields() {
        let (sk, pk, cert) = fixture();
        let vk = sk.verifying_key();
        let other_identity = IdentitySigningKey::from_seed(&[6; 32]).verifying_key();
        assert!(matches!(
            cert.verify(&other_identity, &pk),
            Err(CryptoError::FingerprintMismatch)
        ));
        let other_machine =
            MachineKeyPair::from_derived_seeds(&[4; 32], &[7; 64], MachineKeyCapabilities::SIGN, 9)
                .public_key();
        assert!(matches!(
            cert.verify(&vk, &other_machine),
            Err(CryptoError::FingerprintMismatch)
        ));

        let mut epoch = cert.clone();
        epoch.epoch += 1;
        let mut caps = cert.clone();
        caps.capabilities |= MachineKeyCapabilities::ENCRYPT;
        let mut ids = cert.clone();
        ids.machine_id = MachineId::new([8; 16]);
        for changed in [epoch, caps, ids] {
            assert!(matches!(
                changed.verify(&vk, &pk),
                Err(CryptoError::SignatureVerifyFailed)
            ));
        }
    }

    #[test]
    fn decoding_is_strict() {
        let (_, _, cert) = fixture();
        let bytes = cert.to_bytes();
        assert!(matches!(
            MachineCertificate::from_bytes(&[]),
            Err(CryptoError::InvalidLength { got: 0, .. })
        ));
        assert!(matches!(
            MachineCertificate::from_bytes(&bytes[..bytes.len() - 1]),
            Err(CryptoError::InvalidLength { .. })
        ));
        let mut v = bytes.clone();
        v[0] = 2;
        assert!(matches!(
            MachineCertificate::from_bytes(&v),
            Err(CryptoError::UnknownAlgorithm { id: 2, .. })
        ));
        let mut fp_version = bytes.clone();
        fp_version[5] = 2;
        assert!(matches!(
            MachineCertificate::from_bytes(&fp_version),
            Err(CryptoError::UnknownAlgorithm { id: 2, .. })
        ));
        let mut caps = bytes.clone();
        caps[94] = 1;
        assert!(matches!(
            MachineCertificate::from_bytes(&caps),
            Err(CryptoError::InvalidEncoding(_))
        ));
        let mut len = bytes.clone();
        len[4] = 48;
        assert!(matches!(
            MachineCertificate::from_bytes(&len),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }
}
