//! HPKE (RFC 9180) to a machine key, with ML-KEM-1024.
//!
//! One cipher suite, all three algorithms standardized and inside the CNSA
//! 2.0 profile zid targets:
//!
//! | Part | Algorithm | HPKE id |
//! | --- | --- | --- |
//! | KEM | ML-KEM-1024 (FIPS 203; draft-ietf-hpke-pq) | `0x0042` |
//! | KDF | HKDF-SHA384 | `0x0002` |
//! | AEAD | AES-256-GCM | `0x0002` |
//!
//! Only the base mode (`mode_base`, no PSK, no sender key) and the
//! single-shot APIs are offered: [`MachinePublicKey::seal`] /
//! [`MachineKeyPair::open`] (RFC 9180 section 6.1) and
//! [`MachinePublicKey::send_export`] / [`MachineKeyPair::receive_export`]
//! (section 6.2). Each call runs a fresh encapsulation, so the one AEAD
//! nonce used per key is `base_nonce` itself (sequence number 0).
//!
//! `enc` is the raw ML-KEM-1024 ciphertext and the recipient's public key
//! is its raw ML-KEM-1024 encapsulation key
//! ([`MachinePublicKey::ml_kem_bytes`]), so any implementation of this
//! suite interoperates given the same `info` and `aad`. The test vectors of
//! draft-ietf-hpke-pq (appendix A.3) pin the construction.
//!
//! What HPKE base mode gives: confidentiality and integrity of the
//! plaintext for the holder of the recipient's decapsulation key, bound to
//! `info` and `aad`. What it does not give: the recipient learns nothing
//! about the sender. A sender who must be known signs the envelope (or a
//! transcript naming it) under a [`SigningContext`](crate::SigningContext).
//! Authenticate the recipient's full public key (for example through its
//! [`MachineCertificate`](crate::MachineCertificate)) before sealing to it.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, AeadInOut, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha384;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::keys::machine::{MachineKeyPair, MachinePublicKey};
use crate::ops::encapsulation::{
    EncapBundle, KemAlgorithm, SharedSecret, MAX_DERIVED_KEY_LEN, MIN_DERIVED_KEY_LEN,
    ML_KEM_1024_CIPHERTEXT_LEN,
};

/// HPKE KEM id of ML-KEM-1024 (IANA HPKE registry, draft-ietf-hpke-pq).
pub const HPKE_KEM_ID: u16 = 0x0042;
/// HPKE KDF id of HKDF-SHA384 (RFC 9180).
pub const HPKE_KDF_ID: u16 = 0x0002;
/// HPKE AEAD id of AES-256-GCM (RFC 9180).
pub const HPKE_AEAD_ID: u16 = 0x0002;
/// Version byte of the [`SealedEnvelope`] encoding: HPKE base mode with
/// ML-KEM-1024, HKDF-SHA384 and AES-256-GCM.
pub const SEALED_ENVELOPE_VERSION: u8 = 1;
/// AES-256-GCM tag length in bytes; every sealed ciphertext is the
/// plaintext plus this.
pub const AES_256_GCM_TAG_LEN: usize = 16;

/// `mode_base` (RFC 9180 section 5).
const MODE_BASE: u8 = 0x00;
/// `Nk`: AES-256-GCM key length.
const KEY_LEN: usize = 32;
/// `Nn`: AES-256-GCM nonce length.
const NONCE_LEN: usize = 12;
/// `Nh`: HKDF-SHA384 output length.
const HASH_LEN: usize = 48;
/// Prefix of every labeled HKDF input (RFC 9180 section 4).
const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";

/// `suite_id = "HPKE" ‖ I2OSP(kem_id, 2) ‖ I2OSP(kdf_id, 2) ‖ I2OSP(aead_id, 2)`.
type SuiteId = [u8; 10];

const fn suite_id(kem_id: u16, kdf_id: u16, aead_id: u16) -> SuiteId {
    let [k0, k1] = kem_id.to_be_bytes();
    let [d0, d1] = kdf_id.to_be_bytes();
    let [a0, a1] = aead_id.to_be_bytes();
    [b'H', b'P', b'K', b'E', k0, k1, d0, d1, a0, a1]
}

/// The suite of every [`SealedEnvelope`] zid makes.
const SUITE: SuiteId = suite_id(HPKE_KEM_ID, HPKE_KDF_ID, HPKE_AEAD_ID);

/// The secrets of an HPKE context (RFC 9180 section 5.1). All three are
/// outputs of the key schedule and are zeroized on drop.
struct KeySchedule {
    key: Zeroizing<[u8; KEY_LEN]>,
    base_nonce: Zeroizing<[u8; NONCE_LEN]>,
    exporter_secret: Zeroizing<[u8; HASH_LEN]>,
}

/// `LabeledExtract(salt, label, ikm)`.
fn labeled_extract(
    suite: &SuiteId,
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Zeroizing<[u8; HASH_LEN]> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION_LABEL.len() + suite.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_ikm.extend_from_slice(suite);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    // `extract` returns the pseudorandom key by value, in a plain array:
    // copy it into zeroizing storage and wipe the returned copy. The HKDF
    // state returned with it wipes its hash states on drop (`sha2/zeroize`).
    let (mut prk, _) = Hkdf::<Sha384>::extract(Some(salt), &labeled_ikm);
    let mut out = Zeroizing::new([0u8; HASH_LEN]);
    out.copy_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    out
}

/// `LabeledExpand(prk, label, info, L)` into `out` (`L = out.len()`).
fn labeled_expand(
    suite: &SuiteId,
    prk: &[u8; HASH_LEN],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let len = u16::try_from(out.len()).map_err(|_| CryptoError::HkdfExpandFailed)?;
    let mut labeled_info =
        Vec::with_capacity(2 + HPKE_VERSION_LABEL.len() + suite.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&len.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_info.extend_from_slice(suite);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    Hkdf::<Sha384>::from_prk(prk)
        .map_err(|_| CryptoError::HkdfExpandFailed)?
        .expand(&labeled_info, out)
        .map_err(|_| CryptoError::HkdfExpandFailed)
}

/// `KeySchedule(mode_base, shared_secret, info, "", "")`.
fn key_schedule(
    suite: &SuiteId,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<KeySchedule, CryptoError> {
    let psk_id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(suite, b"", b"info_hash", info);
    let mut context = Vec::with_capacity(1 + 2 * HASH_LEN);
    context.push(MODE_BASE);
    context.extend_from_slice(psk_id_hash.as_ref());
    context.extend_from_slice(info_hash.as_ref());

    let secret = labeled_extract(suite, shared_secret, b"secret", b"");
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    labeled_expand(suite, &secret, b"key", &context, key.as_mut())?;
    let mut base_nonce = Zeroizing::new([0u8; NONCE_LEN]);
    labeled_expand(suite, &secret, b"base_nonce", &context, base_nonce.as_mut())?;
    let mut exporter_secret = Zeroizing::new([0u8; HASH_LEN]);
    labeled_expand(suite, &secret, b"exp", &context, exporter_secret.as_mut())?;
    Ok(KeySchedule {
        key,
        base_nonce,
        exporter_secret,
    })
}

impl KeySchedule {
    /// AES-256-GCM under the context key. The key is passed by reference
    /// (a cast of the zeroizing array, not a copy), and the cipher wipes
    /// its round keys and GHASH key on drop (`aes-gcm/zeroize`).
    fn cipher(&self) -> Aes256Gcm {
        let key: &Key<Aes256Gcm> = (&*self.key).into();
        Aes256Gcm::new(key)
    }

    /// The nonce of sequence number 0, by reference.
    fn nonce(&self) -> &Nonce<U12> {
        (&*self.base_nonce).into()
    }

    /// `Context.Seal(aad, pt)` at sequence number 0.
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.cipher()
            .encrypt(
                self.nonce(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)
    }

    /// `Context.Open(aad, ct)` at sequence number 0. The plaintext is
    /// decrypted in a zeroizing buffer that is never reallocated.
    fn open(&self, aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        self.cipher()
            .decrypt_in_place(self.nonce(), aad, &mut *buffer)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(buffer)
    }

    /// `Context.Export(exporter_context, N)`.
    fn export<const N: usize>(
        &self,
        suite: &SuiteId,
        exporter_context: &[u8],
    ) -> Result<Zeroizing<[u8; N]>, CryptoError> {
        if !(MIN_DERIVED_KEY_LEN..=MAX_DERIVED_KEY_LEN).contains(&N) {
            return Err(CryptoError::InvalidKeyDerivation(
                "exported secret length must be 16 to 64 bytes",
            ));
        }
        let mut out = Zeroizing::new([0u8; N]);
        labeled_expand(
            suite,
            &self.exporter_secret,
            b"sec",
            exporter_context,
            out.as_mut(),
        )?;
        Ok(out)
    }
}

/// An HPKE single-shot ciphertext: the KEM output `enc` and the AEAD
/// ciphertext (plaintext plus a 16-byte tag).
///
/// Encoded as `version (1) ‖ enc (1568) ‖ ciphertext`, version
/// [`SEALED_ENVELOPE_VERSION`]. To exchange the two parts with another
/// HPKE implementation, use [`enc`](Self::enc) (whose
/// [`ciphertext`](EncapBundle::ciphertext) is HPKE's `enc`),
/// [`ciphertext`](Self::ciphertext) and [`from_parts`](Self::from_parts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEnvelope {
    enc: EncapBundle,
    ciphertext: Vec<u8>,
}

impl SealedEnvelope {
    /// Shortest encoding: version, `enc` and an empty plaintext's tag.
    pub const MIN_ENCODED_LEN: usize = 1 + ML_KEM_1024_CIPHERTEXT_LEN + AES_256_GCM_TAG_LEN;

    /// Build an envelope from HPKE's `enc` and the AEAD ciphertext.
    ///
    /// Fails with [`CryptoError::InvalidLength`] when the ciphertext is
    /// shorter than the AES-256-GCM tag, and with
    /// [`CryptoError::UnknownAlgorithm`] for a bundle of another KEM.
    pub fn from_parts(enc: EncapBundle, ciphertext: Vec<u8>) -> Result<Self, CryptoError> {
        if enc.algorithm() != KemAlgorithm::MlKem1024 {
            return Err(CryptoError::UnknownAlgorithm {
                kind: "kem",
                id: enc.algorithm().id(),
            });
        }
        if ciphertext.len() < AES_256_GCM_TAG_LEN {
            return Err(CryptoError::InvalidLength {
                what: "sealed ciphertext",
                expected: AES_256_GCM_TAG_LEN,
                got: ciphertext.len(),
            });
        }
        Ok(Self { enc, ciphertext })
    }

    /// The KEM output. Its raw ciphertext is HPKE's `enc`.
    pub fn enc(&self) -> &EncapBundle {
        &self.enc
    }

    /// The AEAD ciphertext, tag included.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Encode as `version ‖ enc ‖ ciphertext`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let enc = self.enc.ciphertext();
        let mut out = Vec::with_capacity(1 + enc.len() + self.ciphertext.len());
        out.push(SEALED_ENVELOPE_VERSION);
        out.extend_from_slice(enc);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode `version ‖ enc ‖ ciphertext` strictly: known version and at
    /// least [`MIN_ENCODED_LEN`](Self::MIN_ENCODED_LEN) bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&version, rest) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "sealed envelope",
            expected: Self::MIN_ENCODED_LEN,
            got: 0,
        })?;
        if version != SEALED_ENVELOPE_VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                kind: "sealed envelope",
                id: version,
            });
        }
        let (enc, ciphertext) = rest.split_at_checked(ML_KEM_1024_CIPHERTEXT_LEN).ok_or(
            CryptoError::InvalidLength {
                what: "sealed envelope",
                expected: Self::MIN_ENCODED_LEN,
                got: bytes.len(),
            },
        )?;
        if ciphertext.len() < AES_256_GCM_TAG_LEN {
            return Err(CryptoError::InvalidLength {
                what: "sealed envelope",
                expected: Self::MIN_ENCODED_LEN,
                got: bytes.len(),
            });
        }
        Self::from_parts(
            EncapBundle::new(KemAlgorithm::MlKem1024, enc.to_vec())?,
            ciphertext.to_vec(),
        )
    }
}

/// `SealBase` after the encapsulation.
pub(crate) fn seal_encapsulated(
    encapsulated: (SharedSecret, EncapBundle),
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedEnvelope, CryptoError> {
    let (shared, enc) = encapsulated;
    let schedule = key_schedule(&SUITE, shared.expose_raw(), info)?;
    let ciphertext = schedule.seal(aad, plaintext)?;
    SealedEnvelope::from_parts(enc, ciphertext)
}

/// `OpenBase` on the raw parts another implementation exchanges, for the
/// published vectors in `standard_vectors`.
#[cfg(test)]
pub(crate) fn open_parts(
    recipient: &MachineKeyPair,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let enc = EncapBundle::new(KemAlgorithm::MlKem1024, enc.to_vec())?;
    let envelope = SealedEnvelope::from_parts(enc, ciphertext.to_vec())?;
    recipient.open(info, aad, &envelope)
}

impl MachinePublicKey {
    /// HPKE `SealBase(pkR, info, aad, pt)` to this key's ML-KEM-1024 key,
    /// with ML-KEM-1024 (HPKE KEM `0x0042`), HKDF-SHA384 (`0x0002`) and
    /// AES-256-GCM (`0x0002`), single shot (sequence number 0).
    ///
    /// `info` binds the envelope to the application context (name the
    /// protocol and the purpose, for example with a
    /// [`Transcript`](crate::Transcript)); `aad` is authenticated but not
    /// encrypted. The recipient must pass the same `info` and `aad` to
    /// [`MachineKeyPair::open`].
    ///
    /// Anonymous: the envelope says nothing about the sender. Authenticate
    /// this public key before sealing to it.
    pub fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<SealedEnvelope, CryptoError> {
        seal_encapsulated(self.encapsulate()?, info, aad, plaintext)
    }

    /// HPKE `SendExport(pkR, info, exporter_context, N)`: a fresh `N`-byte
    /// secret shared with the holder of this key, and the bundle that
    /// carries it. The recipient gets the same secret from
    /// [`MachineKeyPair::receive_export`].
    ///
    /// Fails with [`CryptoError::InvalidKeyDerivation`] unless `N` is
    /// between 16 and 64.
    pub fn send_export<const N: usize>(
        &self,
        info: &[u8],
        exporter_context: &[u8],
    ) -> Result<(EncapBundle, Zeroizing<[u8; N]>), CryptoError> {
        let (shared, enc) = self.encapsulate()?;
        let secret = key_schedule(&SUITE, shared.expose_raw(), info)?
            .export::<N>(&SUITE, exporter_context)?;
        Ok((enc, secret))
    }
}

impl MachineKeyPair {
    /// HPKE `OpenBase(enc, skR, info, aad, ct)`: decrypt an envelope made
    /// by [`MachinePublicKey::seal`] (or any implementation of the suite)
    /// to this key pair.
    ///
    /// Fails with [`CryptoError::CapabilityDenied`] without the
    /// [`ENCRYPT`](crate::MachineKeyCapabilities::ENCRYPT) capability, and
    /// with [`CryptoError::DecryptionFailed`] when the envelope was made for
    /// another key, another `info` or `aad`, or was changed. The plaintext
    /// is zeroized on drop.
    pub fn open(
        &self,
        info: &[u8],
        aad: &[u8],
        envelope: &SealedEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let shared = self.decapsulate(&envelope.enc)?;
        key_schedule(&SUITE, shared.expose_raw(), info)?.open(aad, &envelope.ciphertext)
    }

    /// HPKE `ReceiveExport(enc, skR, info, exporter_context, N)`: the
    /// secret of [`MachinePublicKey::send_export`].
    ///
    /// Fails with [`CryptoError::CapabilityDenied`] without the
    /// [`ENCRYPT`](crate::MachineKeyCapabilities::ENCRYPT) capability.
    /// **A wrong bundle is not an error**: ML-KEM's implicit rejection
    /// yields an unrelated secret. Confirm the secret (for example with an
    /// AEAD or a MAC under it) before relying on it.
    pub fn receive_export<const N: usize>(
        &self,
        enc: &EncapBundle,
        info: &[u8],
        exporter_context: &[u8],
    ) -> Result<Zeroizing<[u8; N]>, CryptoError> {
        let shared = self.decapsulate(enc)?;
        key_schedule(&SUITE, shared.expose_raw(), info)?.export::<N>(&SUITE, exporter_context)
    }
}

#[cfg(test)]
mod tests {
    //! Known answers from draft-ietf-hpke-pq-05 appendix A.3 (the
    //! ML-KEM-1024 suite zid uses) and RFC 9180 appendix A.6.1 (the same
    //! KDF family and AEAD, to check the key schedule on its own).

    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .flat_map(str::bytes)
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    const PQ_INFO: &str =
        "34663634363532303666366532303631323034373732363536333639363136653230353537323665";
    const PQ_IKM_E: &str = "54e68c4d0f72b94d956acf637c23570e505db5c08c0068bd136cacbc7dedda89";
    const PQ_SHARED_SECRET: &str =
        "ef4fb9e654c1f7cfe66da7f2d0ed39429067dfdf3b65723ae941221177f55552";
    const PQ_KEY: &str = "85147d20f1ff72eb9a5d3de9a3c920ab0cac7b00300e6b07a7f53b87ef07e1b0";
    const PQ_BASE_NONCE: &str = "75437389e6da148fdcaa309d";
    const PQ_EXPORTER_SECRET: &str = "2bb8e6404f0df42e403505b7888d04bcdccf4cc33a93d90cdcde8b3604b5278a38aa272e5ae8aa4a0a8ed96eb4ee86f7";
    const PQ_AAD_0: &str = "436f756e742d30";
    const PQ_PT: &str = "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739";
    const PQ_CT_0: &str = "9d16979cb9ac997886c0ec51ed2c049d7ec53b369467026157ef061af23695b996e1893afd2173c310546859e82eea9c16e0a1363bc994f2ff708e5d60089c1b233f38ce6a7fbd176744";
    const PQ_EXPORT_CONTEXT_0: &str = "70736575646f72616e646f6d30";
    const PQ_EXPORT_0: &str = "5bfa8896ed24e61987426ef9c223994f5ea8088f25f6cd46bfed4418a358c352";
    const PQ_PK_R: &str = include_str!("../../tests/vectors/hpke_pk_r.hex");
    const PQ_ENC: &str = include_str!("../../tests/vectors/hpke_enc.hex");

    #[test]
    fn suite_id_matches_the_vector() {
        assert_eq!(SUITE.to_vec(), unhex("48504b45004200020002"));
    }

    #[test]
    fn key_schedule_matches_hpke_pq_vector() {
        let ks = key_schedule(&SUITE, &unhex(PQ_SHARED_SECRET), &unhex(PQ_INFO)).unwrap();
        assert_eq!(ks.key.to_vec(), unhex(PQ_KEY));
        assert_eq!(ks.base_nonce.to_vec(), unhex(PQ_BASE_NONCE));
        assert_eq!(ks.exporter_secret.to_vec(), unhex(PQ_EXPORTER_SECRET));
        assert_eq!(
            ks.seal(&unhex(PQ_AAD_0), &unhex(PQ_PT)).unwrap(),
            unhex(PQ_CT_0)
        );
        assert_eq!(
            ks.export::<32>(&SUITE, &unhex(PQ_EXPORT_CONTEXT_0))
                .unwrap()
                .to_vec(),
            unhex(PQ_EXPORT_0)
        );
    }

    /// RFC 9180 A.6.1: DHKEM(P-521, HKDF-SHA512), HKDF-SHA512,
    /// AES-256-GCM. The KDF differs from zid's suite, so this checks the
    /// labeled HKDF layout against a second, independent source by
    /// running the same schedule over SHA-512.
    #[test]
    fn labeled_layout_matches_rfc9180_through_sha512() {
        use sha2::Sha512;
        let suite = suite_id(0x0012, 0x0003, 0x0002);
        let shared = unhex(
            "776ab421302f6eff7d7cb5cb1adaea0cd50872c71c2d63c30c4f1d5e43653336fef33b103c67e7a98add2d3b66e2fda95b5b2a667aa9dac7e59cc1d46d30e818",
        );
        let info = unhex("4f6465206f6e2061204772656369616e2055726e");
        let extract = |salt: &[u8], label: &[u8], ikm: &[u8]| {
            let ikm = [HPKE_VERSION_LABEL, &suite, label, ikm].concat();
            Hkdf::<Sha512>::extract(Some(salt), &ikm).0
        };
        let expand = |prk: &[u8], label: &[u8], info: &[u8], len: u16| {
            let info = [&len.to_be_bytes(), HPKE_VERSION_LABEL, &suite, label, info].concat();
            let mut out = vec![0u8; usize::from(len)];
            Hkdf::<Sha512>::from_prk(prk)
                .unwrap()
                .expand(&info, &mut out)
                .unwrap();
            out
        };
        let context = [
            &[MODE_BASE][..],
            &extract(b"", b"psk_id_hash", b""),
            &extract(b"", b"info_hash", &info),
        ]
        .concat();
        assert_eq!(
            context,
            unhex("0083a27c5b2358ab4dae1b2f5d8f57f10ccccc822a473326f543f239a70aee46347324e84e02d7651a10d08fb3dda739d22d50c53fbfa8122baacd0f9ae5913072ef45baa1f3a4b169e141feb957e48d03f28c837d8904c3d6775308c3d3faa75dd64adfa44e1a1141edf9349959b8f8e5291cbdc56f62b0ed6527d692e85b09a4")
        );
        let secret = extract(&shared, b"secret", b"");
        assert_eq!(
            expand(&secret, b"key", &context, 32),
            unhex("751e346ce8f0ddb2305c8a2a85c70d5cf559c53093656be636b9406d4d7d1b70")
        );
        assert_eq!(
            expand(&secret, b"base_nonce", &context, 12),
            unhex("55ff7a7d739c69f44b25447b")
        );
    }

    #[test]
    fn deterministic_seal_matches_hpke_pq_vector() {
        let ek = crate::keys::machine::decode_ml_kem1024_ek(&unhex(PQ_PK_R)).unwrap();
        let ikm_e: [u8; 32] = unhex(PQ_IKM_E).try_into().unwrap();
        // HPKE uses only the ML-KEM key; any ML-DSA key completes the type.
        let signing = crate::keys::identity::ml_dsa87_from_seed(&[1u8; 32]);
        let vk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa87> = signing.as_ref();
        let recipient = MachinePublicKey {
            ml_dsa: vk.clone(),
            ml_kem: ek,
        };
        let encapsulated = recipient.encapsulate_with_m(&ikm_e).unwrap();
        assert_eq!(
            encapsulated.0.expose_raw().to_vec(),
            unhex(PQ_SHARED_SECRET)
        );
        let envelope = seal_encapsulated(
            encapsulated,
            &unhex(PQ_INFO),
            &unhex(PQ_AAD_0),
            &unhex(PQ_PT),
        )
        .unwrap();
        assert_eq!(envelope.enc().ciphertext(), unhex(PQ_ENC).as_slice());
        assert_eq!(envelope.ciphertext(), unhex(PQ_CT_0).as_slice());
    }

    #[test]
    fn export_length_is_checked() {
        let ks = key_schedule(&SUITE, &[7u8; 32], b"").unwrap();
        assert!(matches!(
            ks.export::<8>(&SUITE, b""),
            Err(CryptoError::InvalidKeyDerivation(_))
        ));
        assert!(matches!(
            ks.export::<65>(&SUITE, b""),
            Err(CryptoError::InvalidKeyDerivation(_))
        ));
        assert!(ks.export::<64>(&SUITE, b"").is_ok());
    }
}
