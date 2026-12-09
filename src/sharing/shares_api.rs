//! High-level threshold API: generate identities, sign, derive machine keys
//! and issue machine certificates using Shamir shares.
//!
//! Invariants:
//!
//! - **The root secret is ephemeral.** The NeuralKey is only reconstructed
//!   for the duration of a single call, and every copy of the secret is
//!   zeroized before returning.
//! - **Recovery checks the identity (proposal 12, code H2).** Shares carry
//!   no authentication: a mistyped, damaged, altered or too-small set of
//!   shares interpolates to some other root secret. Every function that
//!   uses the recovered key takes the identity the caller expects, as a
//!   [`Fingerprint`], and fails with [`CryptoError::FingerprintMismatch`]
//!   before the key signs, derives or certifies anything. Only
//!   [`identity_from_shares`] skips the check, and says so in its name.
//! - **Expected identities of version 2 are accepted, for migration only.**
//!   0.6.0 is the last release that does. A v3
//!   fingerprint is compared with the recovered key's v3 fingerprint, a v2
//!   one with its v2 fingerprint.
//!   Both are constant-time comparisons of [`Fingerprint`] values, and a
//!   machine fingerprint never matches.

use crate::error::CryptoError;
use crate::fingerprint::{Fingerprint, FingerprintVersion};
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::certificate::{CertificateClaims, MachineCertificate};
use crate::keys::identity::{IdentitySigningKey, IdentityVerifyingKey};
use crate::keys::machine::{MachineKeyPair, MachinePublicKey};
use crate::keys::neural::NeuralKey;
use crate::ops::context::SigningContext;
use crate::ops::derivation::{derive_identity_signing_key, derive_machine_keypair};
use crate::ops::signing::Signature;
use crate::sharing::shamir::{self, ShamirShare};
use crate::types::{IdentityId, MachineId};

/// Everything returned after generating a new identity.
///
/// Keep a trusted copy of the public [`fingerprint`](Self::fingerprint)
/// and pass it as the expected identity when recovering.
#[derive(Debug)]
pub struct IdentityBundle {
    /// Shamir shares of the root secret.
    pub shares: Vec<ShamirShare>,
    /// Number of shares required for recovery.
    pub threshold: usize,
    /// Public verifying key for the identity.
    pub verifying_key: IdentityVerifyingKey,
    /// Version 3 fingerprint of the verifying key.
    pub fingerprint: Fingerprint,
}

/// Public identity info recovered from shares (no secret material).
#[derive(Debug)]
pub struct IdentityInfo {
    /// Public verifying key for the identity.
    pub verifying_key: IdentityVerifyingKey,
    /// Version 3 fingerprint of the verifying key.
    pub fingerprint: Fingerprint,
}

impl IdentityInfo {
    fn of(key: &IdentitySigningKey) -> Self {
        let verifying_key = key.verifying_key();
        let fingerprint = verifying_key.fingerprint();
        Self {
            verifying_key,
            fingerprint,
        }
    }
}

/// Generate a new identity and split its root secret into `total` shares,
/// `threshold` of which are needed for recovery.
///
/// The NeuralKey (entropy-checked) and the Shamir coefficients both come
/// from the OS RNG. The NeuralKey and its byte copy are zeroized before
/// returning.
pub fn generate_identity(
    threshold: usize,
    total: usize,
    identity_id: IdentityId,
) -> Result<IdentityBundle, CryptoError> {
    let nk = NeuralKey::generate()?;
    let shares = {
        let secret = nk.to_bytes();
        shamir::split(&secret, total, threshold)?
    };
    let verifying_key = derive_identity_signing_key(&nk, identity_id)?.verifying_key();
    drop(nk);
    let fingerprint = verifying_key.fingerprint();
    Ok(IdentityBundle {
        shares,
        threshold,
        verifying_key,
        fingerprint,
    })
}

/// Recover the identity the shares give, **without checking it**.
///
/// Wrong, damaged or too few shares give another identity, not an error.
/// Use this only when there is nothing to compare with yet, and compare the
/// returned fingerprint with one you already trust before relying on it. Otherwise
/// use [`verify_shares`].
pub fn identity_from_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
) -> Result<IdentityInfo, CryptoError> {
    with_neural_key(shares, |nk| {
        Ok(IdentityInfo::of(&derive_identity_signing_key(
            nk,
            identity_id,
        )?))
    })
}

/// Check that the shares recover the identity `expected` names, and return
/// it.
///
/// `expected` is a trusted identity fingerprint: v3, or v2 from zid 0.4.0
/// (accepted for migration only; 0.6.0 is the last release that does).
/// Fails with [`CryptoError::FingerprintMismatch`]
/// when the shares give another identity.
pub fn verify_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
    expected: &Fingerprint,
) -> Result<IdentityInfo, CryptoError> {
    with_identity_key(shares, identity_id, expected, |key| {
        Ok(IdentityInfo::of(key))
    })
}

/// Sign a message under `ctx` with the identity key, reconstructed
/// ephemerally from shares. `ctx` must be an identity context.
///
/// The recovered key signs only if it is the identity `expected` names
/// (see [`verify_shares`]); otherwise [`CryptoError::FingerprintMismatch`].
pub fn sign_with_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
    expected: &Fingerprint,
    ctx: &SigningContext,
    msg: &[u8],
) -> Result<Signature, CryptoError> {
    with_identity_key(shares, identity_id, expected, |key| key.sign(ctx, msg))
}

/// Derive a machine key pair from a root secret reconstructed ephemerally
/// from shares.
///
/// Derives nothing unless the shares recover the identity `expected` names
/// (see [`verify_shares`]); otherwise [`CryptoError::FingerprintMismatch`].
pub fn derive_machine_keypair_from_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
    expected: &Fingerprint,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
) -> Result<MachineKeyPair, CryptoError> {
    with_checked_neural_key(shares, identity_id, expected, |nk, _| {
        derive_machine_keypair(nk, identity_id, machine_id, epoch, capabilities)
    })
}

/// Issue a [`MachineCertificate`] with the identity key, reconstructed
/// ephemerally from shares: the identity states `claims` about
/// `machine_key`. The identity key is the one of `claims.identity_id`.
///
/// The same as [`MachineCertificate::issue`], and like it zid does not
/// check how `machine_key` was derived. Issues nothing unless the shares
/// recover the identity `expected` names (see [`verify_shares`]);
/// otherwise [`CryptoError::FingerprintMismatch`].
pub fn issue_machine_certificate_with_shares(
    shares: &[ShamirShare],
    expected: &Fingerprint,
    machine_key: &MachinePublicKey,
    claims: &CertificateClaims,
) -> Result<MachineCertificate, CryptoError> {
    with_identity_key(shares, claims.identity_id, expected, |key| {
        MachineCertificate::issue(key, machine_key, claims)
    })
}

/// Recover the identity key and run `f` with it, only if it is the
/// identity `expected` names.
fn with_identity_key<T>(
    shares: &[ShamirShare],
    identity_id: IdentityId,
    expected: &Fingerprint,
    f: impl FnOnce(&IdentitySigningKey) -> Result<T, CryptoError>,
) -> Result<T, CryptoError> {
    with_checked_neural_key(shares, identity_id, expected, |_, key| f(key))
}

/// Recover the root secret, derive the identity key, and run `f` with both
/// only if the key is the identity `expected` names. Nothing else is done
/// with a key that does not match.
fn with_checked_neural_key<T>(
    shares: &[ShamirShare],
    identity_id: IdentityId,
    expected: &Fingerprint,
    f: impl FnOnce(&NeuralKey, &IdentitySigningKey) -> Result<T, CryptoError>,
) -> Result<T, CryptoError> {
    with_neural_key(shares, |nk| {
        let key = derive_identity_signing_key(nk, identity_id)?;
        require_expected_identity(&key, expected)?;
        f(nk, &key)
    })
}

/// `expected` must be the key's fingerprint of the same version: v3, or v2
/// for identities stored by zid 0.4.0 (migration only; 0.6.0 is the last
/// release that accepts it).
fn require_expected_identity(
    key: &IdentitySigningKey,
    expected: &Fingerprint,
) -> Result<(), CryptoError> {
    let actual = match expected.version() {
        FingerprintVersion::V2 => key.fingerprint_v2(),
        FingerprintVersion::V3 => key.fingerprint(),
    };
    if actual == *expected {
        Ok(())
    } else {
        Err(CryptoError::FingerprintMismatch)
    }
}

/// Reconstruct a NeuralKey from shares and run `f` with it. The recovered
/// bytes and the NeuralKey are zeroized on drop.
fn with_neural_key<T>(
    shares: &[ShamirShare],
    f: impl FnOnce(&NeuralKey) -> Result<T, CryptoError>,
) -> Result<T, CryptoError> {
    let secret = shamir::combine(shares)?;
    let nk = NeuralKey::from_bytes(&secret);
    drop(secret);
    f(&nk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::certificate::CertificateExpectations;

    const ID: IdentityId = IdentityId::new([4u8; 16]);
    const MACHINE: MachineId = MachineId::new([5u8; 16]);

    fn ctx() -> SigningContext {
        SigningContext::identity("test").unwrap()
    }

    /// Fingerprints that must be refused for `bundle`'s identity: another
    /// identity's (v3 and v2), and the machine fingerprint of the
    /// identity's own ML-DSA key.
    fn wrong_fingerprints(bundle: &IdentityBundle) -> Vec<Fingerprint> {
        let other = generate_identity(2, 2, ID).unwrap().verifying_key;
        let own = with_neural_key(&bundle.shares, |nk| {
            Ok(
                derive_machine_keypair(nk, ID, MACHINE, 0, MachineKeyCapabilities::SIGN)?
                    .public_key()
                    .fingerprint(),
            )
        })
        .unwrap();
        vec![other.fingerprint(), other.fingerprint_v2(), own]
    }

    #[test]
    fn generate_then_verify_and_sign() {
        let bundle = generate_identity(2, 3, ID).unwrap();
        let expected = bundle.fingerprint;
        assert_eq!(bundle.shares.len(), 3);
        assert_eq!(bundle.fingerprint, bundle.verifying_key.fingerprint());
        let info = verify_shares(&bundle.shares[1..], ID, &expected).unwrap();
        assert_eq!(info.verifying_key, bundle.verifying_key);
        assert_eq!(info.fingerprint, bundle.fingerprint);
        let sig = sign_with_shares(&bundle.shares[..2], ID, &expected, &ctx(), b"hello").unwrap();
        assert!(bundle.verifying_key.verify(&ctx(), b"hello", &sig).is_ok());
    }

    #[test]
    fn generate_rejects_bad_threshold() {
        assert!(generate_identity(4, 3, ID).is_err());
        assert!(generate_identity(0, 3, ID).is_err());
    }

    #[test]
    fn empty_shares_rejected() {
        let expected = generate_identity(2, 2, ID)
            .unwrap()
            .verifying_key
            .fingerprint();
        assert!(identity_from_shares(&[], ID).is_err());
        assert!(verify_shares(&[], ID, &expected).is_err());
        assert!(sign_with_shares(&[], ID, &expected, &ctx(), b"m").is_err());
    }

    /// Every checking function refuses every wrong expected identity with
    /// `FingerprintMismatch`.
    #[test]
    fn wrong_expected_identity_is_refused_everywhere() {
        let bundle = generate_identity(2, 3, ID).unwrap();
        let caps = MachineKeyCapabilities::SIGN;
        let machine_key = derive_machine_keypair_from_shares(
            &bundle.shares,
            ID,
            &bundle.fingerprint,
            MACHINE,
            0,
            caps,
        )
        .unwrap()
        .public_key();
        for wrong in wrong_fingerprints(&bundle) {
            let shares = &bundle.shares[..2];
            let results = [
                verify_shares(shares, ID, &wrong).map(drop),
                sign_with_shares(shares, ID, &wrong, &ctx(), b"m").map(drop),
                derive_machine_keypair_from_shares(shares, ID, &wrong, MACHINE, 0, caps).map(drop),
                issue_machine_certificate_with_shares(
                    shares,
                    &wrong,
                    &machine_key,
                    &claims(0, caps),
                )
                .map(drop),
            ];
            for result in results {
                assert!(matches!(result, Err(CryptoError::FingerprintMismatch)));
            }
        }
    }

    /// A v2 expected identity is accepted for
    /// the right key; the v2 fingerprint of another key is not.
    #[test]
    fn v2_expected_identity_of_the_right_key_is_accepted() {
        let bundle = generate_identity(2, 3, ID).unwrap();
        let v2 = bundle.verifying_key.fingerprint_v2();
        assert_eq!(v2.version(), FingerprintVersion::V2);
        let info = verify_shares(&bundle.shares[..2], ID, &v2).unwrap();
        assert_eq!(info.fingerprint, bundle.fingerprint);
        let sig = sign_with_shares(&bundle.shares[1..], ID, &v2, &ctx(), b"m").unwrap();
        assert!(bundle.verifying_key.verify(&ctx(), b"m", &sig).is_ok());
    }

    /// Too few shares recover another identity: `identity_from_shares`
    /// returns it, and `verify_shares` refuses it.
    #[test]
    fn identity_from_shares_does_not_check() {
        let bundle = generate_identity(3, 5, ID).unwrap();
        let unchecked = identity_from_shares(&bundle.shares[..2], ID).unwrap();
        assert_ne!(unchecked.fingerprint, bundle.fingerprint);
        let checked = identity_from_shares(&bundle.shares[..3], ID).unwrap();
        assert_eq!(checked.fingerprint, bundle.fingerprint);
        assert!(matches!(
            verify_shares(&bundle.shares[..2], ID, &bundle.fingerprint),
            Err(CryptoError::FingerprintMismatch)
        ));
    }

    #[test]
    fn certificate_from_shares_verifies() {
        let bundle = generate_identity(2, 3, ID).unwrap();
        let expected = bundle.fingerprint;
        let caps = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT;
        let machine = derive_machine_keypair_from_shares(
            &bundle.shares[1..],
            ID,
            &expected,
            MACHINE,
            3,
            caps,
        )
        .unwrap();
        let machine_key = machine.public_key();
        let cert = issue_machine_certificate_with_shares(
            &bundle.shares[..2],
            &expected,
            &machine_key,
            &claims(machine.epoch(), machine.capabilities()),
        )
        .unwrap();
        let verified = cert
            .verify(&CertificateExpectations {
                identity_key: &bundle.verifying_key,
                machine_key: &machine_key,
                identity_id: ID,
                machine_id: MACHINE,
                min_epoch: 3,
                min_serial: 1,
                now: 150,
                required_capabilities: caps,
            })
            .unwrap();
        assert_eq!(verified.epoch(), 3);
        assert_eq!(verified.capabilities(), caps);
        assert_eq!(verified.identity_fingerprint(), &expected);
    }

    fn claims(epoch: u64, capabilities: MachineKeyCapabilities) -> CertificateClaims {
        CertificateClaims {
            identity_id: ID,
            machine_id: MACHINE,
            epoch,
            capabilities,
            serial: 1,
            not_before: 100,
            not_after: 200,
        }
    }
}
