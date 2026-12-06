//! Key fingerprints and `did:zid:` identifiers.
//!
//! A DID is `did:zid:` followed by the base58 encoding of the fingerprint
//! bytes. There are two fingerprint versions, told apart by their length.
//!
//! **Version 3** (49 bytes, issued since 0.5.0) is `0x03 ‖ SHA-384(input)`,
//! where every field of the input is `lp(x)`, `x` behind its length as a
//! u32 big-endian:
//!
//! ```text
//! identity: lp("zid:fingerprint:v3") ‖ lp([1]) ‖ lp([sig_alg]) ‖ lp(vk)
//! machine:  lp("zid:fingerprint:v3") ‖ lp([2]) ‖ lp([sig_alg]) ‖ lp(vk) ‖ lp([kem_alg]) ‖ lp(ek)
//! ```
//!
//! The role byte (1 identity, 2 machine) means an identity DID and a
//! machine DID never collide, even for the same ML-DSA key, and a machine
//! fingerprint covers both of the machine's public keys with their
//! algorithm ids. The version byte fixes the hash and the input layout: a
//! later hash is a new version, not a new format.
//!
//! **Version 2** (32 bytes, zid 0.4.0) is
//! `SHA3-256("zid:fingerprint:v2" ‖ alg_id ‖ vk)` of an ML-DSA-87 verifying
//! key, with no role: a machine's v2 DID is the DID of its ML-DSA key
//! alone. v2 DIDs still parse, and keys still compute them through
//! `fingerprint_v2`, so stored identifiers can be read until 0.6.0. zid
//! never issues them.

use sha2::Sha384;
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;

use crate::error::CryptoError;
use crate::ops::encapsulation::KemAlgorithm;
use crate::ops::signing::SignatureAlgorithm;
use crate::wire::len_prefix;

/// Prefix of every zid DID.
pub const DID_PREFIX: &str = "did:zid:";

/// Version byte of the fingerprints zid issues (the first byte of a v3
/// fingerprint).
pub const FINGERPRINT_VERSION: u8 = 3;

/// Longest DID suffix [`Fingerprint::from_did`] decodes: 49 bytes are at
/// most 67 base58 characters (32 bytes, a v2 fingerprint, at most 44).
const MAX_DID_SUFFIX_LEN: usize = 67;

/// Label of v2 fingerprints (zid 0.4.0).
const FINGERPRINT_LABEL_V2: &[u8] = b"zid:fingerprint:v2";
/// Label of v3 fingerprints.
const FINGERPRINT_LABEL_V3: &[u8] = b"zid:fingerprint:v3";
/// Role id of an identity key in a v3 fingerprint.
const ROLE_IDENTITY: u8 = 1;
/// Role id of a machine key in a v3 fingerprint.
const ROLE_MACHINE: u8 = 2;

const V2_LEN: usize = 32;
const V3_LEN: usize = 49;

/// The version of a [`Fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FingerprintVersion {
    /// 32 bytes, SHA3-256, no role (zid 0.4.0). Read only, until 0.6.0.
    V2,
    /// 49 bytes, version byte 3 then SHA-384, with role and algorithms.
    V3,
}

/// A fingerprint of a public key: version 3 (49 bytes) or, for reading
/// identifiers made by zid 0.4.0, version 2 (32 bytes). Compared in
/// constant time; fingerprints of different versions are never equal.
#[derive(Clone, Copy)]
pub struct Fingerprint(Inner);

#[derive(Clone, Copy)]
enum Inner {
    V2([u8; V2_LEN]),
    V3([u8; V3_LEN]),
}

impl Fingerprint {
    /// Length of a v3 fingerprint in bytes.
    pub const LEN: usize = V3_LEN;
    /// Length of a v2 fingerprint in bytes.
    pub const V2_LEN: usize = V2_LEN;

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
        Self(Inner::V3(bytes))
    }

    /// The v2 fingerprint (zid 0.4.0) of an encoded verifying key:
    /// `SHA3-256("zid:fingerprint:v2" ‖ alg_id ‖ verifying_key)`.
    pub(crate) fn v2(alg: SignatureAlgorithm, verifying_key: &[u8]) -> Self {
        let mut h = Sha3_256::new();
        h.update(FINGERPRINT_LABEL_V2);
        h.update([alg.id()]);
        h.update(verifying_key);
        Self(Inner::V2(h.finalize().into()))
    }

    /// Decode raw fingerprint bytes: 32 bytes are a v2 fingerprint, 49
    /// bytes a v3 fingerprint, whose first byte must be
    /// [`FINGERPRINT_VERSION`].
    ///
    /// Fails with [`CryptoError::UnknownAlgorithm`] for 49 bytes with
    /// another version byte, and [`CryptoError::InvalidLength`] for any
    /// other length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if let Ok(v2) = <[u8; V2_LEN]>::try_from(bytes) {
            return Ok(Self(Inner::V2(v2)));
        }
        let v3 = <[u8; V3_LEN]>::try_from(bytes).map_err(|_| CryptoError::InvalidLength {
            what: "fingerprint",
            expected: V3_LEN,
            got: bytes.len(),
        })?;
        match v3.first() {
            Some(&FINGERPRINT_VERSION) => Ok(Self(Inner::V3(v3))),
            other => Err(CryptoError::UnknownAlgorithm {
                kind: "fingerprint version",
                id: other.copied().unwrap_or_default(),
            }),
        }
    }

    /// The raw fingerprint bytes: 49 for v3 (version byte included), 32
    /// for v2.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Inner::V2(b) => b,
            Inner::V3(b) => b,
        }
    }

    /// The fingerprint's version.
    pub fn version(&self) -> FingerprintVersion {
        match self.0 {
            Inner::V2(_) => FingerprintVersion::V2,
            Inner::V3(_) => FingerprintVersion::V3,
        }
    }

    /// Encode as a `did:zid:` string.
    pub fn to_did(&self) -> String {
        format!(
            "{DID_PREFIX}{}",
            bs58::encode(self.as_bytes()).into_string()
        )
    }

    /// Parse a `did:zid:` string strictly, v3 or v2.
    ///
    /// The suffix must decode to a fingerprint ([`Self::from_bytes`]) and
    /// re-encode to the same string, so every fingerprint has exactly one
    /// accepted DID. Check [`version`](Self::version) to tell a v2 DID from
    /// a v3 one.
    ///
    /// A suffix longer than 67 characters is rejected before it is decoded:
    /// base58 decoding takes time quadratic in its input, so an unbounded
    /// string from outside could tie up a thread for minutes (review finding
    /// code L6).
    pub fn from_did(did: &str) -> Result<Self, CryptoError> {
        let encoded = did
            .strip_prefix(DID_PREFIX)
            .ok_or_else(|| CryptoError::InvalidDid(format!("must start with '{DID_PREFIX}'")))?;
        if encoded.len() > MAX_DID_SUFFIX_LEN {
            return Err(CryptoError::InvalidDid(format!(
                "suffix longer than {MAX_DID_SUFFIX_LEN} characters"
            )));
        }
        let decoded = bs58::decode(encoded)
            .into_vec()
            .map_err(|e| CryptoError::InvalidDid(format!("base58 decode failed: {e}")))?;
        let fp = Self::from_bytes(&decoded).map_err(|e| CryptoError::InvalidDid(e.to_string()))?;
        if fp.to_did() != did {
            return Err(CryptoError::InvalidDid("non-canonical encoding".into()));
        }
        Ok(fp)
    }

    /// Check that `did` is the DID of this fingerprint.
    ///
    /// Fails with [`CryptoError::FingerprintMismatch`] when `did` names
    /// another fingerprint, including the same key's fingerprint of the
    /// other version.
    pub fn matches_did(&self, did: &str) -> Result<(), CryptoError> {
        let other = Self::from_did(did)?;
        if *self == other {
            Ok(())
        } else {
            Err(CryptoError::FingerprintMismatch)
        }
    }
}

impl ConstantTimeEq for Fingerprint {
    /// Constant time in the bytes; the version is public and compared
    /// first.
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (&self.0, &other.0) {
            (Inner::V2(a), Inner::V2(b)) => a.ct_eq(b),
            (Inner::V3(a), Inner::V3(b)) => a.ct_eq(b),
            _ => subtle::Choice::from(0),
        }
    }
}

impl PartialEq for Fingerprint {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Fingerprint {}

// Hashes exactly the bytes that `PartialEq` compares (their length tells
// the version), so `a == b` implies equal hashes.
impl core::hash::Hash for Fingerprint {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl core::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Fingerprint").field(&self.to_did()).finish()
    }
}

impl core::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_did())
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
    fn did_round_trip_both_versions() {
        for bytes in [&v3_bytes(0x5A)[..], &[0x5A; V2_LEN][..]] {
            let fp = Fingerprint::from_bytes(bytes).unwrap();
            let did = fp.to_did();
            assert!(did.starts_with(DID_PREFIX));
            assert_eq!(Fingerprint::from_did(&did).unwrap(), fp);
            assert!(fp.matches_did(&did).is_ok());
            assert_eq!(fp.as_bytes(), bytes);
        }
    }

    #[test]
    fn versions_are_told_apart_and_never_equal() {
        let v2 = Fingerprint::from_bytes(&[3; V2_LEN]).unwrap();
        let v3 = Fingerprint::from_bytes(&[3; V3_LEN]).unwrap();
        assert_eq!(v2.version(), FingerprintVersion::V2);
        assert_eq!(v3.version(), FingerprintVersion::V3);
        assert_ne!(v2, v3);
        assert!(matches!(
            v3.matches_did(&v2.to_did()),
            Err(CryptoError::FingerprintMismatch)
        ));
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
        for len in [0, 31, 33, 48, 50] {
            assert!(matches!(
                Fingerprint::from_bytes(&vec![3; len]),
                Err(CryptoError::InvalidLength { .. })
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

    #[test]
    fn from_did_rejects_bad_input() {
        assert!(Fingerprint::from_did("did:key:z6Mk").is_err());
        assert!(Fingerprint::from_did("did:zid:0OIl").is_err());
        let short = format!("{DID_PREFIX}{}", bs58::encode([1u8; 31]).into_string());
        assert!(Fingerprint::from_did(&short).is_err());
        let mut wrong_version = v3_bytes(1);
        wrong_version[0] = 4;
        let did = format!("{DID_PREFIX}{}", bs58::encode(wrong_version).into_string());
        assert!(matches!(
            Fingerprint::from_did(&did),
            Err(CryptoError::InvalidDid(_))
        ));
        // Leading zero bytes: an extra leading '1' adds a byte, so it is rejected.
        let fp = Fingerprint::from_bytes(&[0u8; 32]).unwrap();
        let did = fp.to_did();
        let padded = did.replacen(DID_PREFIX, "did:zid:1", 1);
        assert!(Fingerprint::from_did(&padded).is_err());
    }

    #[test]
    fn from_did_rejects_long_suffix_before_decoding() {
        // 68 characters that would decode (to more than 49 bytes).
        let long = format!("{DID_PREFIX}{}", "z".repeat(MAX_DID_SUFFIX_LEN + 1));
        assert!(matches!(
            Fingerprint::from_did(&long),
            Err(CryptoError::InvalidDid(msg)) if msg.contains("longer than 67")
        ));
        // A v3 DID never reaches the bound (its first byte is 3), but the
        // longest 49-byte suffix is 67 characters.
        assert_eq!(bs58::encode([0xFF; V3_LEN]).into_string().len(), 67);
        let max = Fingerprint::from_bytes(&v3_bytes(0xFF)).unwrap();
        assert_eq!(Fingerprint::from_did(&max.to_did()).unwrap(), max);
        let max_v2 = Fingerprint::from_bytes(&[0xFF; V2_LEN]).unwrap();
        assert_eq!(max_v2.to_did().len(), DID_PREFIX.len() + 44);
        assert_eq!(Fingerprint::from_did(&max_v2.to_did()).unwrap(), max_v2);
    }

    #[test]
    fn matches_did_mismatch() {
        let a = Fingerprint::from_bytes(&v3_bytes(1)).unwrap();
        let b = Fingerprint::from_bytes(&v3_bytes(2)).unwrap();
        assert!(matches!(
            a.matches_did(&b.to_did()),
            Err(CryptoError::FingerprintMismatch)
        ));
    }
}
