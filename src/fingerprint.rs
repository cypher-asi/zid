//! Key fingerprints.
//!
//! A fingerprint is 49 bytes: `0x03 ‖ SHA-384(input)`, where every field
//! of the input is `lp(x)`, `x` behind its length as a u32 big-endian:
//!
//! ```text
//! identity: lp("zid:fingerprint:v3") ‖ lp([1]) ‖ lp([sig_alg]) ‖ lp(vk)
//! machine:  lp("zid:fingerprint:v3") ‖ lp([2]) ‖ lp([sig_alg]) ‖ lp(vk) ‖ lp([kem_alg]) ‖ lp(ek)
//! ```
//!
//! The role byte (1 identity, 2 machine) separates identity and machine
//! fingerprints even for the same ML-DSA key. A machine
//! fingerprint covers both of the machine's public keys with their
//! algorithm ids. The version byte fixes the hash and the input layout: a
//! later hash is a new version, not a new format.
//!
//! This is version 3, the only one ZID computes or reads. Version 2 (32
//! bytes, SHA3-256 of an ML-DSA-87 verifying key with no role, ZID 0.4.0)
//! was removed in 0.8.0: any 32 bytes decoded as one, and a machine's
//! covered only its signing key.

use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;

use crate::error::CryptoError;
use crate::ops::encapsulation::KemAlgorithm;
use crate::ops::signing::SignatureAlgorithm;
use crate::wire::len_prefix;

/// Version byte of a fingerprint (its first byte).
pub const FINGERPRINT_VERSION: u8 = 3;

/// Label of v3 fingerprints.
const FINGERPRINT_LABEL_V3: &[u8] = b"zid:fingerprint:v3";
/// Role id of an identity key in a v3 fingerprint.
const ROLE_IDENTITY: u8 = 1;
/// Role id of a machine key in a v3 fingerprint.
const ROLE_MACHINE: u8 = 2;

const V3_LEN: usize = 49;

/// A fingerprint of a public key: 49 bytes, [`FINGERPRINT_VERSION`] then
/// SHA-384 over the key's role, algorithms and bytes. Compared in constant
/// time.
#[derive(Clone, Copy)]
pub struct Fingerprint([u8; V3_LEN]);

impl Fingerprint {
    /// Length of a fingerprint in bytes.
    pub const LEN: usize = V3_LEN;

    /// The v3 fingerprint of an identity verifying key.
    pub(crate) fn identity(alg: SignatureAlgorithm, verifying_key: &[u8]) -> Self {
        Self::v3(&[&[ROLE_IDENTITY], &[alg.id()], verifying_key])
    }

    /// The v3 fingerprint of a machine's two public keys.
    pub(crate) fn machine(
        sig_alg: SignatureAlgorithm,
        verifying_key: &[u8],
        kem_alg: KemAlgorithm,
        encapsulation_key: &[u8],
    ) -> Self {
        Self::v3(&[
            &[ROLE_MACHINE],
            &[sig_alg.id()],
            verifying_key,
            &[kem_alg.id()],
            encapsulation_key,
        ])
    }

    /// `0x03 ‖ SHA-384(lp(label) ‖ lp(field) ‖ ...)`.
    fn v3(fields: &[&[u8]]) -> Self {
        let mut h = Sha384::new();
        for field in core::iter::once(&FINGERPRINT_LABEL_V3).chain(fields) {
            h.update(len_prefix(field.len()));
            h.update(field);
        }
        let digest = h.finalize();
        let mut bytes = [FINGERPRINT_VERSION; V3_LEN];
        for (out, d) in bytes.iter_mut().skip(1).zip(digest) {
            *out = d;
        }
        Self(bytes)
    }

    /// Decode raw fingerprint bytes: exactly 49, the first being
    /// [`FINGERPRINT_VERSION`].
    ///
    /// Fails with [`CryptoError::InvalidLength`] for any other length (the
    /// 32-byte version 2 fingerprints of ZID 0.4.0 included), and with
    /// [`CryptoError::UnknownAlgorithm`] for 49 bytes with another version
    /// byte.
    ///
    /// Decoding proves nothing about the bytes after the version: any 48
    /// bytes are accepted there. A fingerprint is worth what its source is.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let v3 = <[u8; V3_LEN]>::try_from(bytes).map_err(|_| CryptoError::InvalidLength {
            what: "fingerprint",
            expected: V3_LEN,
            got: bytes.len(),
        })?;
        match v3.first() {
            Some(&FINGERPRINT_VERSION) => Ok(Self(v3)),
            other => Err(CryptoError::UnknownAlgorithm {
                kind: "fingerprint version",
                id: other.copied().unwrap_or_default(),
            }),
        }
    }

    /// The raw fingerprint bytes (49, version byte included).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl ConstantTimeEq for Fingerprint {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for Fingerprint {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Fingerprint {}

// Hashes exactly the bytes that `PartialEq` compares, so `a == b` implies
// equal hashes.
impl core::hash::Hash for Fingerprint {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl core::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

impl core::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in self.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v3_bytes(fill: u8) -> [u8; V3_LEN] {
        let mut b = [fill; V3_LEN];
        b[0] = FINGERPRINT_VERSION;
        b
    }

    #[test]
    fn bytes_round_trip_and_format() {
        let bytes = v3_bytes(0xab);
        let hex = format!("03{}", "ab".repeat(V3_LEN - 1));
        let fp = Fingerprint::from_bytes(&bytes).unwrap();
        assert_eq!(fp.as_bytes(), bytes);
        assert_eq!(fp.to_string(), hex);
        assert_eq!(format!("{fp:?}"), format!("Fingerprint({hex})"));
        assert_eq!(fp, Fingerprint::from_bytes(&bytes).unwrap());
        assert_ne!(fp, Fingerprint::from_bytes(&v3_bytes(0xac)).unwrap());
    }

    #[test]
    fn v3_layout_and_role_separation() {
        let id = Fingerprint::identity(SignatureAlgorithm::MlDsa87, b"key");
        assert_eq!(id.as_bytes().len(), Fingerprint::LEN);
        assert_eq!(id.as_bytes()[0], FINGERPRINT_VERSION);
        assert_eq!(
            id,
            Fingerprint::identity(SignatureAlgorithm::MlDsa87, b"key")
        );
        assert_ne!(
            id,
            Fingerprint::identity(SignatureAlgorithm::MlDsa87, b"kez")
        );
        let machine = Fingerprint::machine(
            SignatureAlgorithm::MlDsa87,
            b"key",
            KemAlgorithm::MlKem1024,
            b"ek",
        );
        assert_ne!(id, machine);
        assert_ne!(
            machine,
            Fingerprint::machine(
                SignatureAlgorithm::MlDsa87,
                b"key",
                KemAlgorithm::MlKem1024,
                b"ez"
            )
        );
        // Length prefixes keep field boundaries: moving a byte across a
        // boundary changes the fingerprint.
        assert_ne!(
            machine,
            Fingerprint::machine(
                SignatureAlgorithm::MlDsa87,
                b"keye",
                KemAlgorithm::MlKem1024,
                b"k"
            )
        );
    }

    #[test]
    fn v3_input_is_length_prefixed() {
        let mut input = Vec::new();
        for field in [&b"zid:fingerprint:v3"[..], &[1], &[1], b"key"] {
            crate::wire::push_field(&mut input, field);
        }
        let mut expected = vec![FINGERPRINT_VERSION];
        expected.extend_from_slice(&Sha384::digest(&input));
        assert_eq!(
            Fingerprint::identity(SignatureAlgorithm::MlDsa87, b"key").as_bytes(),
            expected.as_slice()
        );
    }

    #[test]
    fn from_bytes_is_strict() {
        // 32 was the length of a version 2 fingerprint.
        for len in [0, 31, 32, 33, 48, 50] {
            assert!(matches!(
                Fingerprint::from_bytes(&vec![3; len]),
                Err(CryptoError::InvalidLength { expected: 49, got, .. }) if got == len
            ));
        }
        for version in [0, 1, 2, 4, 0xFF] {
            let mut b = v3_bytes(7);
            b[0] = version;
            assert!(matches!(
                Fingerprint::from_bytes(&b),
                Err(CryptoError::UnknownAlgorithm { id, .. }) if id == version
            ));
        }
    }
}
