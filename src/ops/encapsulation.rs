//! ML-KEM-1024 key encapsulation.
//!
//! Wire layout of an [`EncapBundle`]: `alg_id (1) || ciphertext (1568)`.
//!
//! Encapsulation is anonymous and decapsulation uses implicit rejection, so
//! neither side learns from the KEM alone who sent a bundle or whether it
//! was meant for this key. Get keys from the secret with
//! [`SharedSecret::derive_key`], which binds them to a purpose, the
//! recipient and the bundle; decrypt with an authenticated cipher; and have
//! the sender sign the bundle under a [`SigningContext`](crate::SigningContext)
//! when the sender must be known.

use ml_kem::{Decapsulate, MlKem1024};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::machine::{MachineKeyPair, MachinePublicKey};
use crate::ops::context::check_purpose;
use crate::ops::derivation::hkdf_derive;

/// ML-KEM-1024 ciphertext length in bytes (FIPS 203).
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1_568;
/// ML-KEM-1024 encapsulation key length in bytes (FIPS 203).
pub const ML_KEM_1024_ENCAPSULATION_KEY_LEN: usize = 1_568;

/// Key encapsulation algorithm identifier carried in every bundle.
///
/// Non-exhaustive: a later algorithm is added as a new variant with its own
/// id and keys (proposal 11), so a `match` needs a wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum KemAlgorithm {
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024 = 1,
}

impl KemAlgorithm {
    /// The one-byte wire identifier.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Look up an algorithm by its wire identifier.
    pub fn from_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::MlKem1024),
            _ => Err(CryptoError::UnknownAlgorithm { kind: "kem", id }),
        }
    }

    /// Ciphertext length of this algorithm (without the tag byte).
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem1024 => ML_KEM_1024_CIPHERTEXT_LEN,
        }
    }

    /// Encapsulation key length of this algorithm (without the tag byte).
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem1024 => ML_KEM_1024_ENCAPSULATION_KEY_LEN,
        }
    }
}

/// HKDF info label of [`SharedSecret::derive_key`].
pub const KEM_DERIVE_KEY_LABEL: &str = "zid:v3:kem-derive-key";
/// Shortest key [`SharedSecret::derive_key`] produces, in bytes.
pub const MIN_DERIVED_KEY_LEN: usize = 16;
/// Longest key [`SharedSecret::derive_key`] produces, in bytes (one
/// SHA-512 output).
pub const MAX_DERIVED_KEY_LEN: usize = 64;
/// Longest purpose [`SharedSecret::derive_key`] accepts, in bytes.
pub const MAX_DERIVE_KEY_PURPOSE_LEN: usize = 255;

/// A 32-byte shared secret from key encapsulation. Zeroized on drop.
///
/// The raw secret is bound to nothing: not to the recipient, the bundle or
/// a purpose. Use [`derive_key`](Self::derive_key) to get a key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    /// Access the 32-byte shared secret.
    ///
    /// Deprecated; 0.6.0 is the last release that has it.
    #[deprecated(
        since = "0.5.0",
        note = "use derive_key() to get a key, or expose_raw() for the raw KEM output"
    )]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The raw ML-KEM-1024 shared secret.
    ///
    /// It is bound to no recipient, bundle or purpose; prefer
    /// [`derive_key`](Self::derive_key). Use the raw value only as the input
    /// of a key derivation of your own that binds those.
    pub fn expose_raw(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive an `N`-byte key bound to `purpose`, the `recipient` and the
    /// `bundle`.
    ///
    /// HKDF-SHA-512 (no salt) with the raw secret as input key material and
    /// this info, where `lp(x)` is `x` behind its length as u32 big-endian:
    ///
    /// ```text
    /// lp("zid:v3:kem-derive-key") ‖ lp(purpose)
    ///   ‖ lp(sig_alg ‖ ML-DSA-87 vk ‖ kem_alg ‖ ML-KEM-1024 ek)   (recipient)
    ///   ‖ lp(kem_alg ‖ ciphertext)                               (bundle)
    ///   ‖ N as u32 big-endian
    /// ```
    ///
    /// Sender and recipient get the same key only if they agree on all of
    /// these. The recipient is named by its two public keys, not by its
    /// capabilities or epoch.
    ///
    /// Fails with [`CryptoError::InvalidKeyDerivation`] unless `N` is
    /// between [`MIN_DERIVED_KEY_LEN`] and [`MAX_DERIVED_KEY_LEN`] and the
    /// purpose is non-empty, at most [`MAX_DERIVE_KEY_PURPOSE_LEN`] bytes
    /// and uses only `a-z 0-9 - . _ :` (the signing-context purpose rules).
    pub fn derive_key<const N: usize>(
        &self,
        purpose: &str,
        recipient: &MachinePublicKey,
        bundle: &EncapBundle,
    ) -> Result<Zeroizing<[u8; N]>, CryptoError> {
        if !(MIN_DERIVED_KEY_LEN..=MAX_DERIVED_KEY_LEN).contains(&N) {
            return Err(CryptoError::InvalidKeyDerivation(
                "key length must be 16 to 64 bytes",
            ));
        }
        check_purpose(purpose, MAX_DERIVE_KEY_PURPOSE_LEN)
            .map_err(CryptoError::InvalidKeyDerivation)?;
        let mut info = Vec::new();
        push_field(&mut info, KEM_DERIVE_KEY_LABEL.as_bytes())?;
        push_field(&mut info, purpose.as_bytes())?;
        push_field(&mut info, &recipient.tagged_keys())?;
        push_field(&mut info, &bundle.to_bytes())?;
        info.extend_from_slice(&be_u32(N)?);
        hkdf_derive(&self.0, &info)
    }
}

/// Append `bytes` behind its length as u32 big-endian.
fn push_field(info: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CryptoError> {
    info.extend_from_slice(&be_u32(bytes.len())?);
    info.extend_from_slice(bytes);
    Ok(())
}

fn be_u32(n: usize) -> Result<[u8; 4], CryptoError> {
    u32::try_from(n)
        .map(u32::to_be_bytes)
        .map_err(|_| CryptoError::InvalidKeyDerivation("field longer than u32::MAX"))
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SharedSecret").field(&"[REDACTED]").finish()
    }
}

/// Output of encapsulation: the algorithm and its ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncapBundle {
    alg: KemAlgorithm,
    ciphertext: Vec<u8>,
}

impl EncapBundle {
    /// Build a bundle, checking the ciphertext length for the algorithm.
    pub fn new(alg: KemAlgorithm, ciphertext: Vec<u8>) -> Result<Self, CryptoError> {
        if ciphertext.len() != alg.ciphertext_len() {
            return Err(CryptoError::InvalidLength {
                what: "KEM ciphertext",
                expected: alg.ciphertext_len(),
                got: ciphertext.len(),
            });
        }
        Ok(Self { alg, ciphertext })
    }

    /// The KEM algorithm.
    pub fn algorithm(&self) -> KemAlgorithm {
        self.alg
    }

    /// The raw ciphertext, without the algorithm tag.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Encode as `alg_id || ciphertext`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.ciphertext.len());
        out.push(self.alg.id());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode `alg_id || ciphertext` strictly (known tag, exact length).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&tag, rest) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "encapsulation bundle",
            expected: 1 + ML_KEM_1024_CIPHERTEXT_LEN,
            got: 0,
        })?;
        let alg = KemAlgorithm::from_id(tag)?;
        if rest.len() != alg.ciphertext_len() {
            return Err(CryptoError::InvalidLength {
                what: "encapsulation bundle",
                expected: 1 + alg.ciphertext_len(),
                got: bytes.len(),
            });
        }
        Ok(Self {
            alg,
            ciphertext: rest.to_vec(),
        })
    }
}

/// Move an ml-kem shared key into a [`SharedSecret`], zeroizing the source.
///
/// The `SharedSecret` is built first and filled in place, so no other copy
/// of the secret is made on the way.
fn shared_secret(key: &mut ml_kem::SharedKey) -> SharedSecret {
    let mut out = SharedSecret([0u8; 32]);
    // `SharedKey` is a 32-byte array type, so the lengths always match.
    out.0.copy_from_slice(key.as_slice());
    key.zeroize();
    out
}

/// ML-KEM-1024 `Encaps` (FIPS 203 Algorithm 20) with `m` drawn from the
/// OS generator.
///
/// Why the hazmat API: `ml-kem` 0.3.4 offers randomized encapsulation only
/// through `Encapsulate::encapsulate_with_rng`, which takes an infallible
/// `CryptoRng`, so a failing OS generator could only panic there. zid draws
/// `m` itself with `getrandom::fill`, which returns an error, and calls
/// `encapsulate_deterministic`, which is public only with the `hazmat`
/// feature (`#[doc(hidden)]` otherwise). That is the same computation
/// `encapsulate_with_rng` does. What must hold: `m` is 32 uniform bytes from
/// the OS generator, fresh for this call, used once and zeroized after. A
/// repeated or predictable `m` reveals the shared secret. `ml-kem` is pinned
/// exactly so the hazmat function cannot change under zid. See review
/// finding code L7 and proposal 17.
fn encapsulate_with_os_randomness(
    ek: &ml_kem::EncapsulationKey<MlKem1024>,
) -> Result<(ml_kem::Ciphertext<MlKem1024>, ml_kem::SharedKey), CryptoError> {
    let mut m = Zeroizing::new(ml_kem::B32::default());
    getrandom::fill(m.as_mut_slice())
        .map_err(|e| CryptoError::RandomnessUnavailable(e.to_string()))?;
    Ok(ek.encapsulate_deterministic(&m))
}

impl MachinePublicKey {
    /// Encapsulate a fresh shared secret to this key with OS randomness.
    ///
    /// The bundle is anonymous. Authenticate the full machine public key
    /// before encapsulating to it, and get keys from the
    /// secret with [`SharedSecret::derive_key`].
    pub fn encapsulate(&self) -> Result<(SharedSecret, EncapBundle), CryptoError> {
        let (ct, mut key) = encapsulate_with_os_randomness(&self.ml_kem)?;
        let secret = shared_secret(&mut key);
        let bundle = EncapBundle::new(KemAlgorithm::MlKem1024, ct.to_vec())?;
        Ok((secret, bundle))
    }

    /// FIPS 203 `Encaps_internal` with a caller-chosen `m`, for
    /// known-answer tests only: a repeated or predictable `m` reveals the
    /// shared secret.
    #[cfg(test)]
    pub(crate) fn encapsulate_with_m(
        &self,
        m: &[u8; 32],
    ) -> Result<(SharedSecret, EncapBundle), CryptoError> {
        let (ct, mut key) = self
            .ml_kem
            .encapsulate_deterministic(&ml_kem::B32::from(*m));
        let secret = shared_secret(&mut key);
        let bundle = EncapBundle::new(KemAlgorithm::MlKem1024, ct.to_vec())?;
        Ok((secret, bundle))
    }
}

impl MachineKeyPair {
    /// Decapsulate a bundle addressed to this key pair.
    ///
    /// Fails with [`CryptoError::CapabilityDenied`] without the
    /// [`ENCRYPT`](MachineKeyCapabilities::ENCRYPT) capability.
    ///
    /// **`Ok` does not mean the bundle was meant for this key.** ML-KEM uses
    /// implicit rejection: a ciphertext made for another key, or altered on
    /// the way, yields an unrelated secret rather than an error. Only an
    /// authenticated decryption with a key from
    /// [`SharedSecret::derive_key`] shows that the sender used this key. The
    /// KEM does not say who the sender is; a sender who must be known signs
    /// the bundle under a [`SigningContext`](crate::SigningContext).
    pub fn decapsulate(&self, bundle: &EncapBundle) -> Result<SharedSecret, CryptoError> {
        self.require(MachineKeyCapabilities::ENCRYPT, "ENCRYPT")?;
        if bundle.alg != KemAlgorithm::MlKem1024 {
            return Err(CryptoError::UnknownAlgorithm {
                kind: "kem",
                id: bundle.alg.id(),
            });
        }
        let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(bundle.ciphertext.as_slice()).map_err(
            |_| CryptoError::InvalidLength {
                what: "KEM ciphertext",
                expected: ML_KEM_1024_CIPHERTEXT_LEN,
                got: bundle.ciphertext.len(),
            },
        )?;
        let mut key = self.ml_kem_decap.decapsulate(&ct);
        Ok(shared_secret(&mut key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_round_trip_and_strictness() {
        let b = EncapBundle::new(KemAlgorithm::MlKem1024, vec![3u8; 1568]).unwrap();
        let bytes = b.to_bytes();
        assert_eq!(bytes.len(), 1569);
        assert_eq!(bytes[0], 1);
        assert_eq!(EncapBundle::from_bytes(&bytes).unwrap(), b);
        assert!(EncapBundle::from_bytes(&bytes[..1568]).is_err());
        assert!(EncapBundle::from_bytes(&[]).is_err());
        let mut bad = bytes.clone();
        bad[0] = 2;
        assert!(EncapBundle::from_bytes(&bad).is_err());
        assert!(EncapBundle::new(KemAlgorithm::MlKem1024, vec![0u8; 10]).is_err());
    }

    #[test]
    fn shared_secret_debug_is_redacted() {
        let s = SharedSecret([9u8; 32]);
        assert!(format!("{s:?}").contains("REDACTED"));
    }
}
