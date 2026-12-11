//! Tagged ML-DSA-87 signatures and the signing / verification helpers.
//!
//! Wire layout of a [`Signature`]: `alg_id (1) || signature (4627)`. The
//! layout does not say which signing context was used: the verifier names
//! the context it expects (see [`SigningContext`](crate::SigningContext)).

use getrandom::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::MlDsa87;

use crate::error::CryptoError;

/// ML-DSA-87 signature length in bytes (FIPS 204).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;
/// ML-DSA-87 encoded verifying key length in bytes (FIPS 204).
pub const ML_DSA_87_VERIFYING_KEY_LEN: usize = 2_592;

/// Signature algorithm identifier carried in every encoded signature and key.
///
/// Non-exhaustive: a later algorithm is added as a new variant with its own
/// id, keys and fingerprints (proposal 11), so a `match` needs a wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// ML-DSA-87 (FIPS 204): pure (no pre-hash), hedged, with a signing
    /// context.
    MlDsa87 = 1,
}

impl SignatureAlgorithm {
    /// The one-byte wire identifier.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Look up an algorithm by its wire identifier.
    pub fn from_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::MlDsa87),
            _ => Err(CryptoError::UnknownAlgorithm {
                kind: "signature",
                id,
            }),
        }
    }

    /// Length of a signature of this algorithm (without the tag byte).
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
        }
    }

    /// Length of an encoded verifying key of this algorithm (without the tag byte).
    pub const fn verifying_key_len(self) -> usize {
        match self {
            Self::MlDsa87 => ML_DSA_87_VERIFYING_KEY_LEN,
        }
    }
}

/// An algorithm-tagged signature.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    alg: SignatureAlgorithm,
    bytes: Vec<u8>,
}

impl Signature {
    /// The signature algorithm.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    /// The raw signature bytes, without the algorithm tag.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Encode as `alg_id || signature`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.bytes.len());
        out.push(self.alg.id());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Decode `alg_id || signature` strictly: known tag, exact length and a
    /// well-formed ML-DSA encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&tag, rest) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "signature",
            expected: 1 + ML_DSA_87_SIGNATURE_LEN,
            got: 0,
        })?;
        let alg = SignatureAlgorithm::from_id(tag)?;
        if rest.len() != alg.signature_len() {
            return Err(CryptoError::InvalidLength {
                what: "signature",
                expected: 1 + alg.signature_len(),
                got: bytes.len(),
            });
        }
        decode_ml_dsa87(rest).ok_or(CryptoError::InvalidEncoding("ML-DSA-87 signature"))?;
        Ok(Self {
            alg,
            bytes: rest.to_vec(),
        })
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("alg", &self.alg)
            .field("len", &self.bytes.len())
            .finish()
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Signature {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(&self.to_bytes()).serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Signature {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let buf = serde_bytes::ByteBuf::deserialize(deserializer)?;
        Self::from_bytes(&buf).map_err(serde::de::Error::custom)
    }
}

fn decode_ml_dsa87(bytes: &[u8]) -> Option<ml_dsa::Signature<MlDsa87>> {
    ml_dsa::Signature::<MlDsa87>::try_from(bytes).ok()
}

/// Hedged (randomized) ML-DSA-87 signing with OS randomness.
///
/// `ctx` is the FIPS 204 context string: an encoded
/// [`SigningContext`](crate::SigningContext) for every new signature.
pub(crate) fn sign_ml_dsa87(
    key: &ml_dsa::SigningKey<MlDsa87>,
    ctx: &[u8],
    msg: &[u8],
) -> Result<Signature, CryptoError> {
    let sig = hedged_sign(key, ctx, msg)?;
    Ok(Signature {
        alg: SignatureAlgorithm::MlDsa87,
        bytes: sig.encode().to_vec(),
    })
}

/// Pure ML-DSA-87 `ML-DSA.Sign` (FIPS 204 Algorithm 2), hedged, with a
/// context string.
///
/// Why the hidden API: `ml-dsa` 0.1.2 offers hedged signing with a context
/// only on `ExpandedSigningKey::sign_randomized`, reached through
/// `SigningKey::expanded_key()`, which is `#[doc(hidden)]`. The public
/// `SigningKey` signers are deterministic or fix an empty context. A hidden
/// function can change in a patch release, so `ml-dsa` is pinned exactly
/// and `ctx_is_passed_as_fips204_context` below checks this path against
/// the public verifier. What must hold: `ctx` is at most 255 bytes (checked
/// by `ml-dsa` too) and the RNG is the OS generator, so `rnd` is fresh for
/// every signature. Pure ML-DSA, not HashML-DSA: the message is not
/// pre-hashed. See review finding code L7 and proposal 17.
///
/// A failing OS generator is [`CryptoError::RandomnessUnavailable`], as it
/// is everywhere else in ZID; any other refusal (a context over 255 bytes)
/// is [`CryptoError::SigningFailed`].
fn hedged_sign(
    key: &ml_dsa::SigningKey<MlDsa87>,
    ctx: &[u8],
    msg: &[u8],
) -> Result<ml_dsa::Signature<MlDsa87>, CryptoError> {
    hedged_sign_with(key, ctx, msg, getrandom::SysRng)
}

/// [`hedged_sign`] with the generator as a parameter, so a test can make
/// it fail. `ml-dsa` reports a failing generator, a long context and an
/// exhausted rejection loop as one opaque error; the generator is wrapped
/// to tell the first from the rest.
fn hedged_sign_with<R: TryCryptoRng>(
    key: &ml_dsa::SigningKey<MlDsa87>,
    ctx: &[u8],
    msg: &[u8],
    rng: R,
) -> Result<ml_dsa::Signature<MlDsa87>, CryptoError> {
    let mut rng = NotingFailure { rng, failure: None };
    let signed = key.expanded_key().sign_randomized(msg, ctx, &mut rng);
    match (signed, rng.failure) {
        (Ok(sig), None) => Ok(sig),
        (_, Some(detail)) => Err(CryptoError::RandomnessUnavailable(detail)),
        (Err(_), None) => Err(CryptoError::SigningFailed),
    }
}

/// A generator that remembers its first failure.
struct NotingFailure<R> {
    rng: R,
    failure: Option<String>,
}

impl<R: TryRng> NotingFailure<R> {
    fn note<T>(&mut self, result: Result<T, R::Error>) -> Result<T, R::Error> {
        if let Err(error) = &result {
            self.failure.get_or_insert_with(|| error.to_string());
        }
        result
    }
}

impl<R: TryRng> TryRng for NotingFailure<R> {
    type Error = R::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let result = self.rng.try_next_u32();
        self.note(result)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let result = self.rng.try_next_u64();
        self.note(result)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let result = self.rng.try_fill_bytes(dst);
        self.note(result)
    }
}

impl<R: TryCryptoRng> TryCryptoRng for NotingFailure<R> {}

/// Verify an ML-DSA-87 signature under the FIPS 204 context `ctx`.
pub(crate) fn verify_ml_dsa87(
    key: &ml_dsa::VerifyingKey<MlDsa87>,
    ctx: &[u8],
    msg: &[u8],
    sig: &Signature,
) -> Result<(), CryptoError> {
    if sig.alg != SignatureAlgorithm::MlDsa87 {
        return Err(CryptoError::SignatureVerifyFailed);
    }
    let decoded = decode_ml_dsa87(&sig.bytes).ok_or(CryptoError::SignatureVerifyFailed)?;
    if key.verify_with_context(msg, ctx, &decoded) {
        Ok(())
    } else {
        Err(CryptoError::SignatureVerifyFailed)
    }
}

/// Encode an ML-DSA-87 verifying key (2592 bytes, no tag).
pub(crate) fn encode_ml_dsa87_vk(key: &ml_dsa::VerifyingKey<MlDsa87>) -> Vec<u8> {
    key.encode().to_vec()
}

/// Decode an ML-DSA-87 verifying key (2592 bytes, no tag), checking that the
/// encoding is canonical.
pub(crate) fn decode_ml_dsa87_vk(
    bytes: &[u8],
) -> Result<ml_dsa::VerifyingKey<MlDsa87>, CryptoError> {
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(bytes).map_err(|_| {
        CryptoError::InvalidLength {
            what: "ML-DSA-87 verifying key",
            expected: ML_DSA_87_VERIFYING_KEY_LEN,
            got: bytes.len(),
        }
    })?;
    let key = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
    if key.encode().as_slice() != bytes {
        return Err(CryptoError::InvalidEncoding("ML-DSA-87 verifying key"));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_ids() {
        assert_eq!(SignatureAlgorithm::MlDsa87.id(), 1);
        assert_eq!(
            SignatureAlgorithm::from_id(1).unwrap(),
            SignatureAlgorithm::MlDsa87
        );
        assert!(SignatureAlgorithm::from_id(0).is_err());
        assert!(SignatureAlgorithm::from_id(2).is_err());
    }

    #[test]
    fn from_bytes_rejects_empty_and_wrong_length() {
        assert!(Signature::from_bytes(&[]).is_err());
        let mut buf = vec![1u8; 1 + ML_DSA_87_SIGNATURE_LEN - 1];
        assert!(matches!(
            Signature::from_bytes(&buf),
            Err(CryptoError::InvalidLength { .. })
        ));
        buf.extend_from_slice(&[0, 0]);
        assert!(Signature::from_bytes(&buf).is_err());
    }

    #[test]
    fn from_bytes_rejects_unknown_tag() {
        let mut buf = vec![0u8; 1 + ML_DSA_87_SIGNATURE_LEN];
        buf[0] = 7;
        assert!(matches!(
            Signature::from_bytes(&buf),
            Err(CryptoError::UnknownAlgorithm { id: 7, .. })
        ));
    }

    /// The hidden signing path (proposal 17) must put `ctx` where FIPS 204
    /// puts the context: ml-dsa's public verifier accepts the signature
    /// with the same bytes and rejects it with an empty or other context.
    #[test]
    fn ctx_is_passed_as_fips204_context() {
        let key = crate::keys::identity::ml_dsa87_from_seed(&[9u8; 32]);
        let vk: &ml_dsa::VerifyingKey<MlDsa87> = key.as_ref();
        let ctx = b"zid:v3:identity:test";
        let sig = hedged_sign(&key, ctx, b"msg").unwrap();
        assert!(vk.verify_with_context(b"msg", ctx, &sig));
        assert!(!vk.verify_with_context(b"msg", &[], &sig));
        assert!(!vk.verify_with_context(b"msg", b"zid:v3:machine:test", &sig));
        assert!(!vk.verify_with_context(b"other", ctx, &sig));

        let empty = hedged_sign(&key, &[], b"msg").unwrap();
        assert!(vk.verify_with_context(b"msg", &[], &empty));
        assert!(!vk.verify_with_context(b"msg", ctx, &empty));
    }

    /// A generator that always fails, standing in for a broken OS RNG.
    struct Failing;

    impl TryRng for Failing {
        type Error = getrandom::Error;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(getrandom::Error::UNSUPPORTED)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(getrandom::Error::UNSUPPORTED)
        }

        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
            Err(getrandom::Error::UNSUPPORTED)
        }
    }

    impl TryCryptoRng for Failing {}

    /// A failing generator must stop signing (never a silent fall back to
    /// deterministic signing) and be reported as what it is.
    #[test]
    fn rng_failure_is_randomness_unavailable() {
        let key = crate::keys::identity::ml_dsa87_from_seed(&[9u8; 32]);
        let result = hedged_sign_with(&key, b"zid:v3:identity:test", b"msg", Failing);
        match result {
            Err(CryptoError::RandomnessUnavailable(detail)) => {
                assert_eq!(detail, getrandom::Error::UNSUPPORTED.to_string());
            }
            other => panic!("expected RandomnessUnavailable, got {other:?}"),
        }
        // With a working generator the same call signs.
        assert!(hedged_sign_with(&key, b"zid:v3:identity:test", b"msg", getrandom::SysRng).is_ok());
    }

    #[test]
    fn context_over_255_bytes_is_refused() {
        let key = crate::keys::identity::ml_dsa87_from_seed(&[9u8; 32]);
        assert!(matches!(
            hedged_sign(&key, &[b'a'; 256], b"msg"),
            Err(CryptoError::SigningFailed)
        ));
    }
}
