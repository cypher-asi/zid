//! Machine key pairs: ML-DSA-87 signing and ML-KEM-1024 encapsulation.
//!
//! Encoded [`MachinePublicKey`], version 2 (4171 bytes), where `lp(x)` is
//! `x` behind its length as a u32 big-endian:
//!
//! ```text
//! version (1) = 2 ‖ sig_alg (1) ‖ lp(ML-DSA-87 vk (2592)) ‖ kem_alg (1) ‖ lp(ML-KEM-1024 ek (1568))
//! ```
//!
//! The public key holds only the two keys. Capabilities and epoch are
//! policy that changes over a key's life; they are authenticated by a
//! [`MachineCertificate`](crate::MachineCertificate) signed by the identity
//! key, never by the key encoding (review finding code H1). The version 1
//! encoding of zid 0.4.0, which carried them unauthenticated, is read by
//! [`MachinePublicKeyV1`](crate::MachinePublicKeyV1).
//!
//! Capabilities are enforced on the holder's side: [`MachineKeyPair::sign`]
//! needs [`SIGN`](MachineKeyCapabilities::SIGN) and
//! [`MachineKeyPair::decapsulate`] needs
//! [`ENCRYPT`](MachineKeyCapabilities::ENCRYPT). That guards against
//! mistakes by whoever holds the key; it proves nothing to anyone else. The
//! flags are not part of key derivation.

use ml_dsa::MlDsa87;
use ml_kem::{KeyExport, MlKem1024};
use zeroize::Zeroize;

use crate::error::CryptoError;
use crate::fingerprint::Fingerprint;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::identity::ml_dsa87_from_seed;
use crate::ops::context::{SigningContext, SigningRole};
use crate::ops::encapsulation::{KemAlgorithm, ML_KEM_1024_ENCAPSULATION_KEY_LEN};
use crate::ops::signing::{
    decode_ml_dsa87_vk, encode_ml_dsa87_vk, sign_ml_dsa87, verify_ml_dsa87, Signature,
    SignatureAlgorithm, ML_DSA_87_VERIFYING_KEY_LEN,
};
use crate::wire::{push_field, Reader};

/// Version byte of the [`MachinePublicKey`] encoding zid writes.
pub const MACHINE_PUBLIC_KEY_VERSION: u8 = 2;

type KemDecapKey = ml_kem::DecapsulationKey<MlKem1024>;
pub(crate) type KemEncapKey = ml_kem::EncapsulationKey<MlKem1024>;

/// Machine key pair: ML-DSA-87 signing key and ML-KEM-1024 decapsulation
/// key. Both secrets are zeroized on drop.
pub struct MachineKeyPair {
    pub(crate) ml_dsa: ml_dsa::SigningKey<MlDsa87>,
    pub(crate) ml_kem_decap: KemDecapKey,
    pub(crate) capabilities: MachineKeyCapabilities,
    pub(crate) epoch: u64,
}

impl MachineKeyPair {
    /// Deterministically build the key pair from a 32-byte ML-DSA seed and a
    /// 64-byte ML-KEM seed (`d || z`), with any capabilities and epoch.
    ///
    /// Test-only (`testkit` feature): in a shipped build machine keys come
    /// from [`derive_machine_keypair`](crate::derive_machine_keypair).
    #[cfg(feature = "testkit")]
    pub fn from_seeds(
        sign_seed: &[u8; 32],
        kem_seed: &[u8; 64],
        capabilities: MachineKeyCapabilities,
        epoch: u64,
    ) -> Self {
        Self::from_derived_seeds(sign_seed, kem_seed, capabilities, epoch)
    }

    /// Build the key pair from seeds derived by `ops::derivation`.
    pub(crate) fn from_derived_seeds(
        sign_seed: &[u8; 32],
        kem_seed: &[u8; 64],
        capabilities: MachineKeyCapabilities,
        epoch: u64,
    ) -> Self {
        let mut seed = ml_kem::Seed::from(*kem_seed);
        let ml_kem_decap = KemDecapKey::from_seed(seed);
        seed.zeroize();
        Self {
            ml_dsa: ml_dsa87_from_seed(sign_seed),
            ml_kem_decap,
            capabilities,
            epoch,
        }
    }

    /// Sign `msg` under `ctx` (pure, hedged ML-DSA-87 with OS randomness).
    ///
    /// Fails with [`CryptoError::CapabilityDenied`] without the
    /// [`SIGN`](MachineKeyCapabilities::SIGN) capability, and with
    /// [`CryptoError::InvalidSigningContext`] unless `ctx` is a
    /// [`machine`](SigningRole::Machine) context.
    pub fn sign(&self, ctx: &SigningContext, msg: &[u8]) -> Result<Signature, CryptoError> {
        self.require(MachineKeyCapabilities::SIGN, "SIGN")?;
        sign_ml_dsa87(&self.ml_dsa, ctx.bytes_for(SigningRole::Machine)?, msg)
    }

    /// Fail with [`CryptoError::CapabilityDenied`] unless this key pair has
    /// `flag` (named `name` in the error).
    pub(crate) fn require(
        &self,
        flag: MachineKeyCapabilities,
        name: &'static str,
    ) -> Result<(), CryptoError> {
        if self.capabilities.contains(flag) {
            Ok(())
        } else {
            Err(CryptoError::CapabilityDenied { capability: name })
        }
    }

    /// The corresponding public key (the two public keys only).
    pub fn public_key(&self) -> MachinePublicKey {
        let vk: &ml_dsa::VerifyingKey<MlDsa87> = self.ml_dsa.as_ref();
        MachinePublicKey {
            ml_dsa: vk.clone(),
            ml_kem: self.ml_kem_decap.encapsulation_key().clone(),
        }
    }

    /// The capability flags this key pair was derived with. Others learn
    /// them from a [`MachineCertificate`](crate::MachineCertificate).
    pub fn capabilities(&self) -> MachineKeyCapabilities {
        self.capabilities
    }

    /// The epoch (rotation counter) of this key set.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

impl core::fmt::Debug for MachineKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MachineKeyPair")
            .field("capabilities", &self.capabilities)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Machine public key: an ML-DSA-87 verifying key and an ML-KEM-1024
/// encapsulation key.
///
/// It says nothing about the machine's capabilities, epoch or identity:
/// those come from a verified
/// [`MachineCertificate`](crate::MachineCertificate).
#[derive(Clone, PartialEq, Debug)]
pub struct MachinePublicKey {
    pub(crate) ml_dsa: ml_dsa::VerifyingKey<MlDsa87>,
    pub(crate) ml_kem: KemEncapKey,
}

impl Eq for MachinePublicKey {}

impl MachinePublicKey {
    /// Encoded length in bytes (version 2).
    pub const ENCODED_LEN: usize =
        1 + 1 + 4 + ML_DSA_87_VERIFYING_KEY_LEN + 1 + 4 + ML_KEM_1024_ENCAPSULATION_KEY_LEN;

    /// Verify a signature over `msg` made under `ctx` with the ML-DSA-87 key.
    ///
    /// `ctx` must be a [`machine`](SigningRole::Machine) context; another
    /// role is [`CryptoError::InvalidSigningContext`]. Whether the machine
    /// may sign is said by its certificate, not checked here.
    pub fn verify(
        &self,
        ctx: &SigningContext,
        msg: &[u8],
        sig: &Signature,
    ) -> Result<(), CryptoError> {
        verify_ml_dsa87(&self.ml_dsa, ctx.bytes_for(SigningRole::Machine)?, msg, sig)
    }

    /// Verify a signature made by zid 0.4.0, with an empty context.
    ///
    /// **Migration only.** An empty-context signature is bound to no role
    /// or purpose; never accept one for new data.
    pub fn verify_legacy(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        verify_ml_dsa87(&self.ml_dsa, &[], msg, sig)
    }

    /// v3 fingerprint of the machine, in the machine role: it covers both
    /// public keys with their algorithm ids.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::machine(
            SignatureAlgorithm::MlDsa87,
            &self.ml_dsa_bytes(),
            KemAlgorithm::MlKem1024,
            &self.ml_kem_bytes(),
        )
    }

    /// v2 fingerprint, as zid 0.4.0 computed a machine's: the fingerprint
    /// of the ML-DSA-87 key alone, with no role.
    ///
    /// **Migration only, removed in 0.6.0.** It does not cover the ML-KEM
    /// key (review finding code H1): use it only to recognise a machine
    /// `did:zid:` stored before 0.5.0, never to authenticate the machine.
    pub fn fingerprint_v2(&self) -> Fingerprint {
        Fingerprint::v2(SignatureAlgorithm::MlDsa87, &self.ml_dsa_bytes())
    }

    /// `did:zid:` identifier (v3) of the machine.
    pub fn did(&self) -> String {
        self.fingerprint().to_did()
    }

    /// Check that `did` is this machine's v3 DID. A v2 DID is a
    /// [`CryptoError::FingerprintMismatch`]; see
    /// [`fingerprint_v2`](Self::fingerprint_v2).
    pub fn matches_did(&self, did: &str) -> Result<(), CryptoError> {
        self.fingerprint().matches_did(did)
    }

    /// ML-DSA-87 verifying key bytes (2592).
    pub fn ml_dsa_bytes(&self) -> Vec<u8> {
        encode_ml_dsa87_vk(&self.ml_dsa)
    }

    /// ML-KEM-1024 encapsulation key bytes (1568).
    pub fn ml_kem_bytes(&self) -> Vec<u8> {
        self.ml_kem.to_bytes().to_vec()
    }

    /// Both public keys, each behind its algorithm id:
    /// `sig_alg (1) || ML-DSA-87 vk (2592) || kem_alg (1) || ML-KEM-1024 ek (1568)`.
    ///
    /// Names the recipient in [`SharedSecret::derive_key`](crate::SharedSecret::derive_key).
    /// Not length-prefixed: the layout is pinned by the derived-key
    /// known answer of 0.5.0.
    pub(crate) fn tagged_keys(&self) -> Vec<u8> {
        let dsa = self.ml_dsa_bytes();
        let kem = self.ml_kem_bytes();
        let mut out = Vec::with_capacity(2 + dsa.len() + kem.len());
        out.push(SignatureAlgorithm::MlDsa87.id());
        out.extend_from_slice(&dsa);
        out.push(KemAlgorithm::MlKem1024.id());
        out.extend_from_slice(&kem);
        out
    }

    /// Encode as version 2:
    /// `2 ‖ sig_alg ‖ lp(ML-DSA-87 vk) ‖ kem_alg ‖ lp(ML-KEM-1024 ek)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(MACHINE_PUBLIC_KEY_VERSION);
        out.push(SignatureAlgorithm::MlDsa87.id());
        push_field(&mut out, &self.ml_dsa_bytes());
        out.push(KemAlgorithm::MlKem1024.id());
        push_field(&mut out, &self.ml_kem_bytes());
        out
    }

    /// Decode version 2 strictly: known version, exact length, known
    /// algorithm ids, length fields equal to what the algorithms fix,
    /// canonical keys and no trailing bytes.
    ///
    /// Version 1 (zid 0.4.0) is refused with
    /// [`CryptoError::UnknownAlgorithm`]; read it with
    /// [`MachinePublicKeyV1`](crate::MachinePublicKeyV1).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let version = *bytes.first().ok_or(CryptoError::InvalidLength {
            what: "machine public key",
            expected: Self::ENCODED_LEN,
            got: 0,
        })?;
        if version != MACHINE_PUBLIC_KEY_VERSION {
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
        let sig_alg = SignatureAlgorithm::from_id(r.byte()?)?;
        let ml_dsa = decode_ml_dsa87_vk(r.field(sig_alg.verifying_key_len())?)?;
        let kem_alg = KemAlgorithm::from_id(r.byte()?)?;
        let ml_kem = decode_ml_kem1024_ek(r.field(kem_alg.encapsulation_key_len())?)?;
        r.finish()?;
        Ok(Self { ml_dsa, ml_kem })
    }
}

/// Decode an ML-KEM-1024 encapsulation key (1568 bytes), checking that the
/// encoding is canonical.
pub(crate) fn decode_ml_kem1024_ek(bytes: &[u8]) -> Result<KemEncapKey, CryptoError> {
    let arr =
        ml_kem::Key::<KemEncapKey>::try_from(bytes).map_err(|_| CryptoError::InvalidLength {
            what: "ML-KEM-1024 encapsulation key",
            expected: ML_KEM_1024_ENCAPSULATION_KEY_LEN,
            got: bytes.len(),
        })?;
    let ek = KemEncapKey::new(&arr)
        .map_err(|_| CryptoError::InvalidEncoding("ML-KEM-1024 encapsulation key"))?;
    if ek.to_bytes().as_slice() != bytes {
        return Err(CryptoError::InvalidEncoding(
            "ML-KEM-1024 encapsulation key",
        ));
    }
    Ok(ek)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> MachineKeyPair {
        MachineKeyPair::from_derived_seeds(&[1u8; 32], &[2u8; 64], MachineKeyCapabilities::SIGN, 7)
    }

    #[test]
    fn encoded_len_is_4171() {
        assert_eq!(MachinePublicKey::ENCODED_LEN, 4171);
        assert_eq!(keypair().public_key().to_bytes().len(), 4171);
    }

    #[test]
    fn encoding_layout() {
        let pk = keypair().public_key();
        let mut expected = vec![2, 1, 0, 0, 0x0A, 0x20];
        expected.extend_from_slice(&pk.ml_dsa_bytes());
        expected.extend_from_slice(&[1, 0, 0, 0x06, 0x20]);
        expected.extend_from_slice(&pk.ml_kem_bytes());
        assert_eq!(pk.to_bytes(), expected);
    }

    #[test]
    fn public_key_round_trip() {
        let kp = keypair();
        let pk = kp.public_key();
        let back = MachinePublicKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(back, pk);
        assert_eq!(back.did(), pk.did());
        assert_eq!(kp.epoch(), 7);
        assert_eq!(kp.capabilities(), MachineKeyCapabilities::SIGN);
    }

    #[test]
    fn machine_did_is_not_the_identity_did_of_its_ml_dsa_key() {
        let pk = keypair().public_key();
        let identity_view = crate::IdentityVerifyingKey::from_bytes(
            &[
                &[SignatureAlgorithm::MlDsa87.id()],
                pk.ml_dsa_bytes().as_slice(),
            ]
            .concat(),
        )
        .unwrap();
        assert_ne!(identity_view.fingerprint(), pk.fingerprint());
        assert!(matches!(
            pk.matches_did(&identity_view.did()),
            Err(CryptoError::FingerprintMismatch)
        ));
        // In v2 they were the same, which is what v3 fixes.
        assert_eq!(identity_view.fingerprint_v2(), pk.fingerprint_v2());
    }

    #[test]
    fn decoding_refuses_bad_ids_and_length_fields() {
        let bytes = keypair().public_key().to_bytes();
        let kem_alg_at = 1 + 1 + 4 + ML_DSA_87_VERIFYING_KEY_LEN;
        for (at, value) in [(1, 2), (kem_alg_at, 2)] {
            let mut bad = bytes.clone();
            bad[at] = value;
            assert!(matches!(
                MachinePublicKey::from_bytes(&bad),
                Err(CryptoError::UnknownAlgorithm { id: 2, .. })
            ));
        }
        for at in [2, 5, kem_alg_at + 1, kem_alg_at + 4] {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            assert!(matches!(
                MachinePublicKey::from_bytes(&bad),
                Err(CryptoError::InvalidEncoding(_))
            ));
        }
        let mut v1 = bytes.clone();
        v1[0] = 1;
        assert!(matches!(
            MachinePublicKey::from_bytes(&v1),
            Err(CryptoError::UnknownAlgorithm { id: 1, .. })
        ));
    }

    #[test]
    fn sign_needs_capability_and_machine_context() {
        let ctx = SigningContext::machine("test").unwrap();
        let kp = keypair();
        let pk = kp.public_key();
        let sig = kp.sign(&ctx, b"msg").unwrap();
        assert!(pk.verify(&ctx, b"msg", &sig).is_ok());
        assert!(pk.verify_legacy(b"msg", &sig).is_err());

        let identity_ctx = SigningContext::identity("test").unwrap();
        assert!(matches!(
            kp.sign(&identity_ctx, b"msg"),
            Err(CryptoError::InvalidSigningContext(_))
        ));
        assert!(matches!(
            pk.verify(&identity_ctx, b"msg", &sig),
            Err(CryptoError::InvalidSigningContext(_))
        ));

        let fetch_only = MachineKeyPair::from_derived_seeds(
            &[1u8; 32],
            &[2u8; 64],
            MachineKeyCapabilities::FETCH,
            7,
        );
        assert!(matches!(
            fetch_only.sign(&ctx, b"msg"),
            Err(CryptoError::CapabilityDenied { capability: "SIGN" })
        ));
    }

    #[test]
    fn tagged_keys_layout() {
        let pk = keypair().public_key();
        let tagged = pk.tagged_keys();
        assert_eq!(
            tagged,
            [
                &[1u8][..],
                &pk.ml_dsa_bytes(),
                &[1u8][..],
                &pk.ml_kem_bytes()
            ]
            .concat()
        );
    }

    #[test]
    fn debug_is_redacted() {
        let dbg = format!("{:?}", keypair());
        assert!(dbg.contains("MachineKeyPair"));
        assert!(!dbg.contains("ml_dsa"));
    }
}
