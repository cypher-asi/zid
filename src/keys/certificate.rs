//! Identity-signed machine-key certificates (proposal 11).
//!
//! A [`MachineCertificate`] is the identity's statement that a machine,
//! named by its v3 fingerprint, belongs to the identity with the given
//! capabilities and epoch, for a stated time, under a serial number. It is
//! what authenticates capabilities and epoch, which are not part of the
//! machine's fingerprint, and what ties a machine to its identity (review
//! finding code H1).
//!
//! # Checking one
//!
//! A certificate is a signed statement, and a signature alone says only
//! that the identity made the statement once. Whether it is the statement
//! the verifier needs is a separate question, and version 1 left it to the
//! caller: an old certificate of the same machine key, with another epoch
//! or wider capabilities, verified just as well as the current one.
//!
//! So [`MachineCertificate::verify`] takes [`CertificateExpectations`]:
//! the two keys, the ids, the lowest epoch and serial still accepted, the
//! time, and the capabilities the machine needs for what it is about to
//! do. Every one must be given, and the statement must meet every one.
//! The claims can be read only from the [`VerifiedCertificate`] that
//! `verify` returns.
//!
//! What ZID cannot do, because it keeps no state:
//!
//! - **Revocation.** There is no revocation list. A verifier retires
//!   certificates by raising the `min_epoch` or `min_serial` it passes
//!   (rotate the machine key to a new epoch, or reissue with a higher
//!   serial), or by keeping its own list of refused serials or machine
//!   fingerprints.
//! - **Time.** `now` is the caller's clock, in seconds since the Unix
//!   epoch. Allow for clock error by issuing with `not_before` a little in
//!   the past, not by passing a shifted `now`.
//! - **Serial numbers.** The issuer picks them. Use a counter that only
//!   grows, per identity; ZID does not check that two certificates differ.
//!
//! # Encoding
//!
//! Version 2 (4807 bytes), where `lp(x)` is `x` behind its length as a u32
//! big-endian and integers are big-endian:
//!
//! ```text
//! version (1) = 2
//!   ‖ lp(identity fingerprint, v3 (49))
//!   ‖ identity_id (16) ‖ machine_id (16)
//!   ‖ epoch (u64 BE) ‖ capabilities (u32 BE)
//!   ‖ serial (u64 BE) ‖ not_before (u64 BE) ‖ not_after (u64 BE)
//!   ‖ lp(machine fingerprint, v3 (49))
//!   ‖ lp(signature (4628))
//! ```
//!
//! The signature is the identity key's, under the signing context
//! `zid:v3:identity:machine-cert`, over every byte before `lp(signature)`.
//! The version byte is signed, so a version 1 statement cannot be read as
//! version 2. Version 1 certificates (ZID 0.5.0 to 0.7.1, without serial
//! and validity) are refused: reissue them.

use core::fmt;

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
pub const MACHINE_CERTIFICATE_VERSION: u8 = 2;

/// Purpose of the identity signing context of a machine certificate
/// (`zid:v3:identity:machine-cert`).
pub const MACHINE_CERTIFICATE_PURPOSE: &str = "machine-cert";

/// Length of a tagged ML-DSA-87 signature.
const SIGNATURE_FIELD_LEN: usize = 1 + ML_DSA_87_SIGNATURE_LEN;

/// What an identity states about a machine key in a certificate.
///
/// Every field is signed. ZID does not check that the machine key was
/// derived from the same root or with these values: the identity vouches
/// for what it signs. For a key from
/// [`derive_machine_keypair`](crate::derive_machine_keypair), pass the key
/// pair's [`epoch`](crate::MachineKeyPair::epoch) and
/// [`capabilities`](crate::MachineKeyPair::capabilities).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CertificateClaims {
    /// The identity the machine belongs to.
    pub identity_id: IdentityId,
    /// The machine's id.
    pub machine_id: MachineId,
    /// The epoch (rotation counter) of the machine key.
    pub epoch: u64,
    /// The capabilities the identity grants the machine key.
    pub capabilities: MachineKeyCapabilities,
    /// Number of this certificate among those the identity has issued. Use
    /// a counter that only grows: a verifier retires older certificates by
    /// the lowest serial it still accepts.
    pub serial: u64,
    /// First second, counted from the Unix epoch, at which the certificate
    /// is valid.
    pub not_before: u64,
    /// Last second, counted from the Unix epoch, at which the certificate
    /// is valid. Not before `not_before`.
    pub not_after: u64,
}

/// What a verifier requires of a machine certificate. Every field must be
/// given; see [`MachineCertificate::verify`].
#[derive(Clone, Copy)]
pub struct CertificateExpectations<'a> {
    /// The identity key the verifier trusts.
    pub identity_key: &'a IdentityVerifyingKey,
    /// The machine key the verifier was given and is about to use.
    pub machine_key: &'a MachinePublicKey,
    /// The identity the machine must belong to.
    pub identity_id: IdentityId,
    /// The machine the key must be for.
    pub machine_id: MachineId,
    /// Lowest epoch still accepted. Raise it when a machine key is
    /// rotated, so the certificate of the old key stops verifying.
    pub min_epoch: u64,
    /// Lowest serial still accepted. Raise it to retire every certificate
    /// issued before a given one.
    pub min_serial: u64,
    /// The current time, in seconds since the Unix epoch.
    pub now: u64,
    /// Capabilities the certificate must grant, for what the verifier is
    /// about to let the machine do: `SIGN` before accepting its signature,
    /// `ENCRYPT` before sealing to it. The certificate may grant more.
    pub required_capabilities: MachineKeyCapabilities,
}

/// Why an authentic machine certificate was refused: which of the
/// verifier's [`CertificateExpectations`] it does not meet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CertificateRejection {
    /// It is for another identity id.
    IdentityId,
    /// It is for another machine id.
    MachineId,
    /// Its epoch is below the lowest accepted.
    Epoch,
    /// Its serial is below the lowest accepted.
    Serial,
    /// Its validity has not begun.
    NotYetValid,
    /// Its validity has ended.
    Expired,
    /// It does not grant a required capability.
    Capabilities,
}

impl fmt::Display for CertificateRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::IdentityId => "it is for another identity id",
            Self::MachineId => "it is for another machine id",
            Self::Epoch => "its epoch is below the lowest accepted",
            Self::Serial => "its serial is below the lowest accepted",
            Self::NotYetValid => "it is not valid yet",
            Self::Expired => "it has expired",
            Self::Capabilities => "it does not grant a required capability",
        })
    }
}

/// An identity-signed certificate for a machine key, not yet checked.
///
/// It can be stored, sent and decoded, and it says which keys it claims to
/// be about so that a verifier can look them up. Its claims are readable
/// only after [`verify`](Self::verify), from the [`VerifiedCertificate`]
/// that returns.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MachineCertificate {
    identity: Fingerprint,
    claims: CertificateClaims,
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
        + 8
        + 8
        + 8
        + (4 + Fingerprint::LEN)
        + (4 + SIGNATURE_FIELD_LEN);

    /// Issue a certificate: `identity_key` states `claims` about
    /// `machine_key`.
    ///
    /// Fails with [`CryptoError::InvalidEncoding`] when `not_before` is
    /// after `not_after`.
    pub fn issue(
        identity_key: &IdentitySigningKey,
        machine_key: &MachinePublicKey,
        claims: &CertificateClaims,
    ) -> Result<Self, CryptoError> {
        check_validity(claims)?;
        let identity = identity_key.fingerprint();
        let machine = machine_key.fingerprint();
        let signature =
            identity_key.sign(&context()?, &signed_bytes(&identity, claims, &machine))?;
        Ok(Self {
            identity,
            claims: *claims,
            machine,
            signature,
        })
    }

    /// Check the certificate against everything the verifier expects, and
    /// return its claims.
    ///
    /// In this order:
    ///
    /// 1. The v3 fingerprints of `identity_key` and `machine_key` are the
    ///    ones in the certificate, else [`CryptoError::FingerprintMismatch`].
    /// 2. The identity key's signature covers exactly these fields, else
    ///    [`CryptoError::SignatureVerifyFailed`].
    /// 3. The claims meet the expectations, else
    ///    [`CryptoError::CertificateRejected`] with the first that fails:
    ///    identity id, machine id, `epoch >= min_epoch`,
    ///    `serial >= min_serial`, `not_before <= now <= not_after`, and
    ///    every required capability granted.
    ///
    /// A rejection is reported only for an authentic certificate, so its
    /// reason can be trusted (for example to ask for a renewal).
    pub fn verify(
        &self,
        expected: &CertificateExpectations<'_>,
    ) -> Result<VerifiedCertificate, CryptoError> {
        if expected.identity_key.fingerprint() != self.identity
            || expected.machine_key.fingerprint() != self.machine
        {
            return Err(CryptoError::FingerprintMismatch);
        }
        expected
            .identity_key
            .verify(&context()?, &self.signed_bytes(), &self.signature)?;

        let claims = &self.claims;
        let rejection = if claims.identity_id != expected.identity_id {
            Some(CertificateRejection::IdentityId)
        } else if claims.machine_id != expected.machine_id {
            Some(CertificateRejection::MachineId)
        } else if claims.epoch < expected.min_epoch {
            Some(CertificateRejection::Epoch)
        } else if claims.serial < expected.min_serial {
            Some(CertificateRejection::Serial)
        } else if expected.now < claims.not_before {
            Some(CertificateRejection::NotYetValid)
        } else if expected.now > claims.not_after {
            Some(CertificateRejection::Expired)
        } else if !claims.capabilities.contains(expected.required_capabilities) {
            Some(CertificateRejection::Capabilities)
        } else {
            None
        };
        match rejection {
            Some(reason) => Err(CryptoError::CertificateRejected(reason)),
            None => Ok(VerifiedCertificate {
                identity: self.identity,
                claims: self.claims,
                machine: self.machine,
            }),
        }
    }

    /// The v3 fingerprint of the identity key the certificate claims to be
    /// from. **Not authenticated**: use it only to find the key to verify
    /// with.
    pub fn claimed_identity_fingerprint(&self) -> &Fingerprint {
        &self.identity
    }

    /// The v3 fingerprint of the machine key the certificate claims to
    /// certify. **Not authenticated**: use it only to find the key to
    /// verify with.
    pub fn claimed_machine_fingerprint(&self) -> &Fingerprint {
        &self.machine
    }

    /// Encode (see the [module docs](self)).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.signed_bytes();
        push_field(&mut out, &self.signature.to_bytes());
        out
    }

    /// Decode strictly: known version, exact length, v3 fingerprints,
    /// length fields equal to what the version fixes, known capability
    /// bits, `not_before` not after `not_after`, and a well-formed
    /// ML-DSA-87 signature. Decoding does not verify; call
    /// [`verify`](Self::verify).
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
        // A field of `Fingerprint::LEN` bytes can only be a v3 fingerprint.
        let identity = Fingerprint::from_bytes(r.field(Fingerprint::LEN)?)?;
        let claims = CertificateClaims {
            identity_id: IdentityId::new(r.array()?),
            machine_id: MachineId::new(r.array()?),
            epoch: u64::from_be_bytes(r.array()?),
            capabilities: capabilities_from_bits(u32::from_be_bytes(r.array()?))?,
            serial: u64::from_be_bytes(r.array()?),
            not_before: u64::from_be_bytes(r.array()?),
            not_after: u64::from_be_bytes(r.array()?),
        };
        check_validity(&claims)?;
        let machine = Fingerprint::from_bytes(r.field(Fingerprint::LEN)?)?;
        let signature = Signature::from_bytes(r.field(SIGNATURE_FIELD_LEN)?)?;
        r.finish()?;
        Ok(Self {
            identity,
            claims,
            machine,
            signature,
        })
    }

    fn signed_bytes(&self) -> Vec<u8> {
        signed_bytes(&self.identity, &self.claims, &self.machine)
    }
}

/// The bytes the identity signs: the encoding up to `lp(signature)`.
fn signed_bytes(
    identity: &Fingerprint,
    claims: &CertificateClaims,
    machine: &Fingerprint,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MachineCertificate::ENCODED_LEN);
    out.push(MACHINE_CERTIFICATE_VERSION);
    push_field(&mut out, identity.as_bytes());
    out.extend_from_slice(claims.identity_id.as_bytes());
    out.extend_from_slice(claims.machine_id.as_bytes());
    out.extend_from_slice(&claims.epoch.to_be_bytes());
    out.extend_from_slice(&claims.capabilities.bits().to_be_bytes());
    out.extend_from_slice(&claims.serial.to_be_bytes());
    out.extend_from_slice(&claims.not_before.to_be_bytes());
    out.extend_from_slice(&claims.not_after.to_be_bytes());
    push_field(&mut out, machine.as_bytes());
    out
}

/// The claims of a machine certificate that passed
/// [`MachineCertificate::verify`]: signed by the identity key the verifier
/// trusts, about the machine key the verifier holds, and meeting every
/// expectation the verifier gave.
///
/// Only `verify` makes one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedCertificate {
    identity: Fingerprint,
    claims: CertificateClaims,
    machine: Fingerprint,
}

impl VerifiedCertificate {
    /// v3 fingerprint of the issuing identity key.
    pub fn identity_fingerprint(&self) -> &Fingerprint {
        &self.identity
    }

    /// v3 fingerprint of the certified machine key.
    pub fn machine_fingerprint(&self) -> &Fingerprint {
        &self.machine
    }

    /// Everything the identity stated.
    pub fn claims(&self) -> &CertificateClaims {
        &self.claims
    }

    /// The identity the machine belongs to.
    pub fn identity_id(&self) -> IdentityId {
        self.claims.identity_id
    }

    /// The machine's id.
    pub fn machine_id(&self) -> MachineId {
        self.claims.machine_id
    }

    /// The epoch (rotation counter) of the machine key.
    pub fn epoch(&self) -> u64 {
        self.claims.epoch
    }

    /// The capabilities the identity grants the machine key.
    pub fn capabilities(&self) -> MachineKeyCapabilities {
        self.claims.capabilities
    }

    /// The certificate's serial number.
    pub fn serial(&self) -> u64 {
        self.claims.serial
    }

    /// First second (Unix time) at which the certificate is valid.
    pub fn not_before(&self) -> u64 {
        self.claims.not_before
    }

    /// Last second (Unix time) at which the certificate is valid.
    pub fn not_after(&self) -> u64 {
        self.claims.not_after
    }
}

fn context() -> Result<SigningContext, CryptoError> {
    SigningContext::identity(MACHINE_CERTIFICATE_PURPOSE)
}

fn check_validity(claims: &CertificateClaims) -> Result<(), CryptoError> {
    if claims.not_before > claims.not_after {
        return Err(CryptoError::InvalidEncoding(
            "machine certificate: not_before is after not_after",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::machine::MachineKeyPair;

    const IDENTITY: IdentityId = IdentityId::new([1; 16]);
    const MACHINE: MachineId = MachineId::new([2; 16]);
    const CLAIMS: CertificateClaims = CertificateClaims {
        identity_id: IDENTITY,
        machine_id: MACHINE,
        epoch: 0x0102_0304_0506_0708,
        capabilities: MachineKeyCapabilities::SIGN.union(MachineKeyCapabilities::FETCH),
        serial: 0x1112_1314_1516_1718,
        not_before: 1_000,
        not_after: 2_000,
    };

    fn fixture() -> (IdentitySigningKey, MachinePublicKey, MachineCertificate) {
        let sk = IdentitySigningKey::from_seed(&[3; 32]);
        let pk =
            MachineKeyPair::from_derived_seeds(&[4; 32], &[5; 64], MachineKeyCapabilities::SIGN, 9)
                .public_key();
        let cert = MachineCertificate::issue(&sk, &pk, &CLAIMS).unwrap();
        (sk, pk, cert)
    }

    fn expectations<'a>(
        vk: &'a IdentityVerifyingKey,
        pk: &'a MachinePublicKey,
    ) -> CertificateExpectations<'a> {
        CertificateExpectations {
            identity_key: vk,
            machine_key: pk,
            identity_id: IDENTITY,
            machine_id: MACHINE,
            min_epoch: CLAIMS.epoch,
            min_serial: CLAIMS.serial,
            now: 1_500,
            required_capabilities: MachineKeyCapabilities::SIGN,
        }
    }

    #[test]
    fn issue_verify_and_layout() {
        let (sk, pk, cert) = fixture();
        let vk = sk.verifying_key();
        let verified = cert.verify(&expectations(&vk, &pk)).unwrap();
        assert_eq!(verified.claims(), &CLAIMS);
        let bytes = cert.to_bytes();
        assert_eq!(bytes.len(), MachineCertificate::ENCODED_LEN);
        assert_eq!(bytes.len(), 4807);
        assert_eq!(bytes[0], 2);
        assert_eq!(&bytes[1..5], &49u32.to_be_bytes());
        assert_eq!(&bytes[5..54], sk.fingerprint().as_bytes());
        assert_eq!(&bytes[54..70], IDENTITY.as_bytes());
        assert_eq!(&bytes[70..86], MACHINE.as_bytes());
        assert_eq!(&bytes[86..94], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&bytes[94..98], &[0, 0, 0, 0x82]);
        assert_eq!(
            &bytes[98..106],
            &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]
        );
        assert_eq!(&bytes[106..114], &1_000u64.to_be_bytes());
        assert_eq!(&bytes[114..122], &2_000u64.to_be_bytes());
        assert_eq!(&bytes[122..126], &49u32.to_be_bytes());
        assert_eq!(&bytes[126..175], pk.fingerprint().as_bytes());
        assert_eq!(&bytes[175..179], &4628u32.to_be_bytes());
        assert_eq!(MachineCertificate::from_bytes(&bytes).unwrap(), cert);
    }

    #[test]
    fn verify_refuses_other_keys_and_changed_fields() {
        let (sk, pk, cert) = fixture();
        let vk = sk.verifying_key();
        let other_identity = IdentitySigningKey::from_seed(&[6; 32]).verifying_key();
        assert!(matches!(
            cert.verify(&expectations(&other_identity, &pk)),
            Err(CryptoError::FingerprintMismatch)
        ));
        let other_machine =
            MachineKeyPair::from_derived_seeds(&[4; 32], &[7; 64], MachineKeyCapabilities::SIGN, 9)
                .public_key();
        assert!(matches!(
            cert.verify(&expectations(&vk, &other_machine)),
            Err(CryptoError::FingerprintMismatch)
        ));

        let mut epoch = cert.clone();
        epoch.claims.epoch += 1;
        let mut caps = cert.clone();
        caps.claims.capabilities |= MachineKeyCapabilities::ENCRYPT;
        let mut ids = cert.clone();
        ids.claims.machine_id = MachineId::new([8; 16]);
        let mut serial = cert.clone();
        serial.claims.serial += 1;
        let mut longer = cert.clone();
        longer.claims.not_after += 1;
        for changed in [epoch, caps, ids, serial, longer] {
            assert!(matches!(
                changed.verify(&expectations(&vk, &pk)),
                Err(CryptoError::SignatureVerifyFailed)
            ));
        }
    }

    /// The first expectation that fails is the one reported, in the
    /// documented order.
    #[test]
    fn rejections_come_in_the_documented_order() {
        let (sk, pk, cert) = fixture();
        let vk = sk.verifying_key();
        let mut e = expectations(&vk, &pk);
        // Everything wrong at once, then fixed one at a time.
        e.identity_id = IdentityId::new([9; 16]);
        e.machine_id = MachineId::new([9; 16]);
        e.min_epoch = u64::MAX;
        e.min_serial = u64::MAX;
        e.now = 0;
        e.required_capabilities = MachineKeyCapabilities::ENCRYPT;
        let reason = |e: &CertificateExpectations<'_>| match cert.verify(e) {
            Err(CryptoError::CertificateRejected(reason)) => reason,
            other => panic!("expected a rejection, got {other:?}"),
        };
        assert_eq!(reason(&e), CertificateRejection::IdentityId);
        e.identity_id = IDENTITY;
        assert_eq!(reason(&e), CertificateRejection::MachineId);
        e.machine_id = MACHINE;
        assert_eq!(reason(&e), CertificateRejection::Epoch);
        e.min_epoch = CLAIMS.epoch;
        assert_eq!(reason(&e), CertificateRejection::Serial);
        e.min_serial = CLAIMS.serial;
        assert_eq!(reason(&e), CertificateRejection::NotYetValid);
        e.now = 2_001;
        assert_eq!(reason(&e), CertificateRejection::Expired);
        e.now = 2_000;
        assert_eq!(reason(&e), CertificateRejection::Capabilities);
        e.required_capabilities = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::FETCH;
        assert!(cert.verify(&e).is_ok());
    }

    #[test]
    fn rejections_have_messages() {
        let error = CryptoError::CertificateRejected(CertificateRejection::Expired);
        assert_eq!(
            error.to_string(),
            "machine certificate rejected: it has expired"
        );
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
        for version in [1, 3] {
            let mut v = bytes.clone();
            v[0] = version;
            assert!(matches!(
                MachineCertificate::from_bytes(&v),
                Err(CryptoError::UnknownAlgorithm { id, .. }) if id == version
            ));
        }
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
        let mut backwards = bytes.clone();
        backwards[106..114].copy_from_slice(&2_001u64.to_be_bytes());
        assert!(matches!(
            MachineCertificate::from_bytes(&backwards),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }
}
