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
//! # What is bound
//!
//! The caller gives an application `context`, which must not be empty
//! (name the protocol and the purpose, for example with a
//! [`Transcript`](crate::Transcript)). zid builds HPKE's `info` from it
//! and from the recipient's version 3 machine fingerprint:
//!
//! ```text
//! info = lp(label) ‖ lp(recipient fingerprint, v3 (49)) ‖ lp(context)
//! ```
//!
//! where `lp(x)` is `x` behind its length as a u32 big-endian, and `label`
//! is `zid:v3:hpke-seal` for `seal` / `open` and `zid:v3:hpke-export` for
//! `send_export` / `receive_export`.
//!
//! The fingerprint covers both of the machine's public keys. HPKE alone
//! binds a ciphertext to the ML-KEM key only, so before 0.8.0 an envelope
//! opened under any machine key that held the same ML-KEM key, whatever
//! its signing key, and under an empty `info` it was bound to no protocol
//! at all. Now an envelope opens only for the machine key it was sealed
//! to, in the context it was sealed for, and a `seal` encapsulation cannot
//! be used as an export or the reverse.
//!
//! # Signed envelopes
//!
//! [`MachineKeyPair::seal_signed`] and [`MachineKeyPair::open_signed`] add
//! the sender. ML-KEM has no authenticated HPKE mode, so the sender signs
//! with its ML-DSA-87 key, and three things tie the signature to the
//! encryption:
//!
//! - `info` holds the fingerprints of both machines and a message id:
//!
//!   ```text
//!   info = lp("zid:v3:hpke-signed") ‖ lp(sender fingerprint)
//!        ‖ lp(recipient fingerprint) ‖ lp(message id (16)) ‖ lp(context)
//!   ```
//!
//!   The keys of the envelope therefore depend on who the sender is.
//!   Someone who replaces the signature with their own gets an envelope
//!   that verifies as theirs and does not decrypt.
//! - The signature, under the signing context
//!   `zid:v3:machine:hpke-envelope`, covers
//!
//!   ```text
//!   lp(version) ‖ lp(message id) ‖ lp(sender fingerprint)
//!     ‖ lp(recipient fingerprint) ‖ lp(context) ‖ lp(aad) ‖ lp(enc)
//!     ‖ lp(ciphertext)
//!   ```
//!
//! - The recipient checks the signature first and decapsulates only when
//!   it holds.
//!
//! The message id is 16 bytes from the OS generator, new for every
//! envelope. zid keeps no state and cannot refuse a replay; the id is the
//! value for the caller to remember (see [`OpenedEnvelope`]).
//!
//! # Interoperation
//!
//! `enc` is the raw ML-KEM-1024 ciphertext and the recipient's public key
//! is its raw ML-KEM-1024 encapsulation key
//! ([`MachinePublicKey::ml_kem_bytes`]), so any implementation of this
//! suite interoperates when it passes the `info` above and the same `aad`.
//! The test vectors of draft-ietf-hpke-pq (appendix A.3) and Wycheproof
//! pin the construction under it.
//!
//! # What it does not give
//!
//! HPKE base mode gives confidentiality and integrity of the plaintext for
//! the holder of the recipient's decapsulation key, bound to `info` and
//! `aad`. The recipient learns nothing about the sender. A sender who must
//! be known signs the envelope (or a transcript naming it) under a
//! [`SigningContext`](crate::SigningContext). Authenticate the recipient's
//! full public key (through its
//! [`MachineCertificate`](crate::MachineCertificate)) before sealing to it.
//! There is no forward secrecy, signed or not: whoever later gets the
//! recipient's key opens every envelope sealed to it. A signed envelope is
//! not deniable: the signature proves to anyone that the sender made it.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, AeadInOut, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha384;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::fingerprint::Fingerprint;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::machine::{MachineKeyPair, MachinePublicKey};
use crate::ops::context::SigningContext;
use crate::ops::encapsulation::{
    EncapBundle, KemAlgorithm, SharedSecret, MAX_DERIVED_KEY_LEN, MIN_DERIVED_KEY_LEN,
    ML_KEM_1024_CIPHERTEXT_LEN,
};
use crate::ops::signing::{Signature, ML_DSA_87_SIGNATURE_LEN};
use crate::transcript::Transcript;

/// HPKE KEM id of ML-KEM-1024 (IANA HPKE registry, draft-ietf-hpke-pq).
pub const HPKE_KEM_ID: u16 = 0x0042;
/// HPKE KDF id of HKDF-SHA384 (RFC 9180).
pub const HPKE_KDF_ID: u16 = 0x0002;
/// HPKE AEAD id of AES-256-GCM (RFC 9180).
pub const HPKE_AEAD_ID: u16 = 0x0002;
/// Version byte of the [`SealedEnvelope`] encoding: HPKE base mode with
/// ML-KEM-1024, HKDF-SHA384 and AES-256-GCM, with `info` built from the
/// recipient's fingerprint and the application context (see
/// [`HPKE_SEAL_LABEL`]). Version 1 (zid 0.7, `info` passed through) is
/// refused.
pub const SEALED_ENVELOPE_VERSION: u8 = 2;
/// First field of the HPKE `info` of [`MachinePublicKey::seal`] and
/// [`MachineKeyPair::open`]:
///
/// ```text
/// info = lp(label) ‖ lp(recipient fingerprint, v3 (49)) ‖ lp(context)
/// ```
///
/// where `lp(x)` is `x` behind its length as a u32 big-endian, the
/// fingerprint is [`MachinePublicKey::fingerprint`] of the recipient
/// (it covers both of the machine's public keys) and `context` is the
/// caller's, not empty. Another HPKE implementation of the suite
/// interoperates when it passes this `info`.
pub const HPKE_SEAL_LABEL: &str = "zid:v3:hpke-seal";
/// First field of the HPKE `info` of [`MachinePublicKey::send_export`] and
/// [`MachineKeyPair::receive_export`], laid out like the one of
/// [`HPKE_SEAL_LABEL`]. The two labels keep an envelope's encapsulation
/// from being used as an export and the reverse.
pub const HPKE_EXPORT_LABEL: &str = "zid:v3:hpke-export";
/// AES-256-GCM tag length in bytes; every sealed ciphertext is the
/// plaintext plus this.
pub const AES_256_GCM_TAG_LEN: usize = 16;

/// Version byte of the [`SignedEnvelope`] encoding.
pub const SIGNED_ENVELOPE_VERSION: u8 = 1;
/// First field of the HPKE `info` of [`MachineKeyPair::seal_signed`] and
/// [`MachineKeyPair::open_signed`]:
///
/// ```text
/// info = lp(label) ‖ lp(sender fingerprint, v3 (49))
///      ‖ lp(recipient fingerprint, v3 (49)) ‖ lp(message id (16))
///      ‖ lp(context)
/// ```
pub const HPKE_SIGNED_LABEL: &str = "zid:v3:hpke-signed";
/// Purpose of the machine signing context of a [`SignedEnvelope`]
/// (`zid:v3:machine:hpke-envelope`).
pub const SIGNED_ENVELOPE_PURPOSE: &str = "hpke-envelope";
/// Length in bytes of the message id of a [`SignedEnvelope`].
pub const MESSAGE_ID_LEN: usize = 16;

/// Length of a tagged ML-DSA-87 signature.
const SIGNATURE_FIELD_LEN: usize = 1 + ML_DSA_87_SIGNATURE_LEN;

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
                "exported secret length must be 32 to 64 bytes",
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

/// HPKE's `info` for `recipient` and the application `context` under
/// `label`: `lp(label) ‖ lp(recipient fingerprint) ‖ lp(context)`.
///
/// Fails with [`CryptoError::InvalidKeyDerivation`] for an empty context.
fn bound_info(
    label: &str,
    recipient: &MachinePublicKey,
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if context.is_empty() {
        return Err(CryptoError::InvalidKeyDerivation(
            "HPKE application context must not be empty",
        ));
    }
    Ok(Transcript::from_fields(&[
        label.as_bytes(),
        recipient.fingerprint().as_bytes(),
        context,
    ])?
    .into_bytes())
}

/// An HPKE single-shot ciphertext: the KEM output `enc` and the AEAD
/// ciphertext (plaintext plus a 16-byte tag).
///
/// Encoded as `version (1) ‖ enc (1568) ‖ ciphertext`, version
/// [`SEALED_ENVELOPE_VERSION`]. To exchange the two parts with another
/// HPKE implementation, use [`enc`](Self::enc) (whose
/// [`ciphertext`](EncapBundle::ciphertext) is HPKE's `enc`),
/// [`ciphertext`](Self::ciphertext) and [`from_parts`](Self::from_parts);
/// the other side builds the `info` of [`HPKE_SEAL_LABEL`].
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

/// `SealBase` after the encapsulation, with HPKE's `info` as given.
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

/// `OpenBase` with HPKE's `info` as given.
fn open_with_info(
    recipient: &MachineKeyPair,
    info: &[u8],
    aad: &[u8],
    envelope: &SealedEnvelope,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let shared = recipient.decapsulate(&envelope.enc)?;
    key_schedule(&SUITE, shared.expose_raw(), info)?.open(aad, &envelope.ciphertext)
}

/// `OpenBase` on the raw parts another implementation exchanges, with
/// HPKE's `info` as given, for the published vectors in
/// `standard_vectors`.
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
    open_with_info(recipient, info, aad, &envelope)
}

impl MachinePublicKey {
    /// HPKE `SealBase(pkR, info, aad, pt)` to this key's ML-KEM-1024 key,
    /// with ML-KEM-1024 (HPKE KEM `0x0042`), HKDF-SHA384 (`0x0002`) and
    /// AES-256-GCM (`0x0002`), single shot (sequence number 0).
    ///
    /// `context` names the application's protocol and purpose and must not
    /// be empty. HPKE's `info` is built from it and this key's fingerprint
    /// (see [`HPKE_SEAL_LABEL`]), so the envelope opens only for this
    /// machine key and this context. `aad` is authenticated but not
    /// encrypted. The recipient must pass the same `context` and `aad` to
    /// [`MachineKeyPair::open`].
    ///
    /// Anonymous: the envelope says nothing about the sender. Authenticate
    /// this public key before sealing to it.
    ///
    /// Fails with [`CryptoError::InvalidKeyDerivation`] for an empty
    /// `context`.
    pub fn seal(
        &self,
        context: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<SealedEnvelope, CryptoError> {
        let info = bound_info(HPKE_SEAL_LABEL, self, context)?;
        seal_encapsulated(self.encapsulate()?, &info, aad, plaintext)
    }

    /// HPKE `SendExport(pkR, info, exporter_context, N)`: a fresh `N`-byte
    /// secret shared with the holder of this key, and the bundle that
    /// carries it. The recipient gets the same secret from
    /// [`MachineKeyPair::receive_export`].
    ///
    /// `context` is bound with this key's fingerprint like in
    /// [`seal`](Self::seal), under another label, and must not be empty.
    /// `exporter_context` tells apart several secrets of one bundle and
    /// may be empty.
    ///
    /// Fails with [`CryptoError::InvalidKeyDerivation`] for an empty
    /// `context` or unless `N` is between 32 and 64.
    pub fn send_export<const N: usize>(
        &self,
        context: &[u8],
        exporter_context: &[u8],
    ) -> Result<(EncapBundle, Zeroizing<[u8; N]>), CryptoError> {
        let info = bound_info(HPKE_EXPORT_LABEL, self, context)?;
        let (shared, enc) = self.encapsulate()?;
        let secret = key_schedule(&SUITE, shared.expose_raw(), &info)?
            .export::<N>(&SUITE, exporter_context)?;
        Ok((enc, secret))
    }
}

impl MachineKeyPair {
    /// HPKE `OpenBase(enc, skR, info, aad, ct)`: decrypt an envelope made
    /// by [`MachinePublicKey::seal`] to this key pair (or by any
    /// implementation of the suite that builds the same `info`).
    ///
    /// Fails with [`CryptoError::CapabilityDenied`] without the
    /// [`ENCRYPT`](crate::MachineKeyCapabilities::ENCRYPT) capability,
    /// with [`CryptoError::InvalidKeyDerivation`] for an empty `context`,
    /// and with [`CryptoError::DecryptionFailed`] when the envelope was
    /// made for another machine key (another ML-KEM key or another signing
    /// key), another `context` or `aad`, or was changed. The plaintext is
    /// zeroized on drop.
    pub fn open(
        &self,
        context: &[u8],
        aad: &[u8],
        envelope: &SealedEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.require(MachineKeyCapabilities::ENCRYPT, "ENCRYPT")?;
        let info = bound_info(HPKE_SEAL_LABEL, &self.public_key(), context)?;
        open_with_info(self, &info, aad, envelope)
    }

    /// HPKE `ReceiveExport(enc, skR, info, exporter_context, N)`: the
    /// secret of [`MachinePublicKey::send_export`].
    ///
    /// Fails with [`CryptoError::CapabilityDenied`] without the
    /// [`ENCRYPT`](crate::MachineKeyCapabilities::ENCRYPT) capability and
    /// with [`CryptoError::InvalidKeyDerivation`] for an empty `context`.
    /// **A wrong bundle is not an error**: ML-KEM's implicit rejection
    /// yields an unrelated secret. Confirm the secret (for example with an
    /// AEAD or a MAC under it) before relying on it.
    pub fn receive_export<const N: usize>(
        &self,
        enc: &EncapBundle,
        context: &[u8],
        exporter_context: &[u8],
    ) -> Result<Zeroizing<[u8; N]>, CryptoError> {
        self.require(MachineKeyCapabilities::ENCRYPT, "ENCRYPT")?;
        let info = bound_info(HPKE_EXPORT_LABEL, &self.public_key(), context)?;
        let shared = self.decapsulate(enc)?;
        key_schedule(&SUITE, shared.expose_raw(), &info)?.export::<N>(&SUITE, exporter_context)
    }
}

/// An HPKE single-shot ciphertext with its sender: a message id, the KEM
/// output `enc`, the sender's ML-DSA-87 signature and the AEAD ciphertext
/// (plaintext plus a 16-byte tag). Made by
/// [`MachineKeyPair::seal_signed`], opened by
/// [`MachineKeyPair::open_signed`].
///
/// Encoded as
/// `version (1) ‖ message id (16) ‖ enc (1568) ‖ signature (4628) ‖ ciphertext`,
/// version [`SIGNED_ENVELOPE_VERSION`]. The signature is zid's
/// [`Signature`] encoding, with its algorithm byte.
///
/// Nothing in it is authenticated until `open_signed` returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEnvelope {
    message_id: [u8; MESSAGE_ID_LEN],
    enc: EncapBundle,
    signature: Signature,
    ciphertext: Vec<u8>,
}

impl SignedEnvelope {
    /// Shortest encoding: version, message id, `enc`, signature and an
    /// empty plaintext's tag.
    pub const MIN_ENCODED_LEN: usize =
        1 + MESSAGE_ID_LEN + ML_KEM_1024_CIPHERTEXT_LEN + SIGNATURE_FIELD_LEN + AES_256_GCM_TAG_LEN;

    /// The message id the envelope claims. **Not authenticated** until
    /// [`MachineKeyPair::open_signed`] returns the same value: use it
    /// before that only to skip work, never to record a message as seen.
    pub fn message_id(&self) -> &[u8; MESSAGE_ID_LEN] {
        &self.message_id
    }

    /// Encode (see the type's docs).
    pub fn to_bytes(&self) -> Vec<u8> {
        let enc = self.enc.ciphertext();
        let signature = self.signature.to_bytes();
        let mut out = Vec::with_capacity(
            1 + MESSAGE_ID_LEN + enc.len() + signature.len() + self.ciphertext.len(),
        );
        out.push(SIGNED_ENVELOPE_VERSION);
        out.extend_from_slice(&self.message_id);
        out.extend_from_slice(enc);
        out.extend_from_slice(&signature);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode strictly: known version, at least
    /// [`MIN_ENCODED_LEN`](Self::MIN_ENCODED_LEN) bytes, and a well-formed
    /// ML-DSA-87 signature. Decoding does not verify.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let too_short = || CryptoError::InvalidLength {
            what: "signed envelope",
            expected: Self::MIN_ENCODED_LEN,
            got: bytes.len(),
        };
        let (&version, rest) = bytes.split_first().ok_or_else(too_short)?;
        if version != SIGNED_ENVELOPE_VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                kind: "signed envelope",
                id: version,
            });
        }
        if bytes.len() < Self::MIN_ENCODED_LEN {
            return Err(too_short());
        }
        let (message_id, rest) = rest
            .split_first_chunk::<MESSAGE_ID_LEN>()
            .ok_or_else(too_short)?;
        let (enc, rest) = rest
            .split_at_checked(ML_KEM_1024_CIPHERTEXT_LEN)
            .ok_or_else(too_short)?;
        let (signature, ciphertext) = rest
            .split_at_checked(SIGNATURE_FIELD_LEN)
            .ok_or_else(too_short)?;
        Ok(Self {
            message_id: *message_id,
            enc: EncapBundle::new(KemAlgorithm::MlKem1024, enc.to_vec())?,
            signature: Signature::from_bytes(signature)?,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

/// What [`MachineKeyPair::open_signed`] returns: the plaintext, and the
/// message id the sender signed.
///
/// # Replays
///
/// zid keeps no state, so it opens the same envelope as often as it is
/// given. To refuse replays, remember **the sender's fingerprint together
/// with the message id** of every envelope you accept, for as long as you
/// would accept it again, and refuse a pair you have seen. Key the record
/// on both: another sender can choose to reuse an id it has observed, and
/// a record keyed on the id alone would then refuse the first sender's
/// message. Put a counter in `aad` or the plaintext if order matters; the
/// id carries none.
pub struct OpenedEnvelope {
    /// The id of this message, authenticated.
    pub message_id: [u8; MESSAGE_ID_LEN],
    /// The plaintext, zeroized on drop.
    pub plaintext: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for OpenedEnvelope {
    /// Never prints the plaintext.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenedEnvelope")
            .field("message_id", &self.message_id)
            .finish_non_exhaustive()
    }
}

/// HPKE's `info` of a signed envelope.
fn signed_info(
    sender: &Fingerprint,
    recipient: &Fingerprint,
    message_id: &[u8; MESSAGE_ID_LEN],
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if context.is_empty() {
        return Err(CryptoError::InvalidKeyDerivation(
            "HPKE application context must not be empty",
        ));
    }
    Ok(Transcript::from_fields(&[
        HPKE_SIGNED_LABEL.as_bytes(),
        sender.as_bytes(),
        recipient.as_bytes(),
        message_id,
        context,
    ])?
    .into_bytes())
}

/// What the sender of a signed envelope signs.
fn signed_message(
    message_id: &[u8; MESSAGE_ID_LEN],
    sender: &Fingerprint,
    recipient: &Fingerprint,
    context: &[u8],
    aad: &[u8],
    enc: &EncapBundle,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    Ok(Transcript::from_fields(&[
        &[SIGNED_ENVELOPE_VERSION],
        message_id,
        sender.as_bytes(),
        recipient.as_bytes(),
        context,
        aad,
        enc.ciphertext(),
        ciphertext,
    ])?
    .into_bytes())
}

fn signed_envelope_context() -> Result<SigningContext, CryptoError> {
    SigningContext::machine(SIGNED_ENVELOPE_PURPOSE)
}

/// [`MachineKeyPair::seal_signed`] after the message id is drawn and the
/// encapsulation is made.
fn seal_signed_encapsulated(
    sender: &MachineKeyPair,
    recipient: &MachinePublicKey,
    context: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    message_id: [u8; MESSAGE_ID_LEN],
    encapsulated: (SharedSecret, EncapBundle),
) -> Result<SignedEnvelope, CryptoError> {
    let sender_fingerprint = sender.public_key().fingerprint();
    let recipient_fingerprint = recipient.fingerprint();
    let info = signed_info(
        &sender_fingerprint,
        &recipient_fingerprint,
        &message_id,
        context,
    )?;
    let (shared, enc) = encapsulated;
    let ciphertext = key_schedule(&SUITE, shared.expose_raw(), &info)?.seal(aad, plaintext)?;
    let message = signed_message(
        &message_id,
        &sender_fingerprint,
        &recipient_fingerprint,
        context,
        aad,
        &enc,
        &ciphertext,
    )?;
    let signature = sender.sign(&signed_envelope_context()?, &message)?;
    Ok(SignedEnvelope {
        message_id,
        enc,
        signature,
        ciphertext,
    })
}

impl MachineKeyPair {
    /// Encrypt `plaintext` to `recipient` and sign the envelope as this
    /// machine: HPKE as in [`MachinePublicKey::seal`], with both machines'
    /// fingerprints and a fresh message id in `info`, and an ML-DSA-87
    /// signature over the envelope under `zid:v3:machine:hpke-envelope`.
    ///
    /// `context` names the application's protocol and purpose and must not
    /// be empty; `aad` is authenticated but not encrypted. The recipient
    /// passes the same two, and this machine's public key, to
    /// [`open_signed`](Self::open_signed).
    ///
    /// What it does not give: forward secrecy (a later compromise of the
    /// recipient's key opens the envelope), replay protection inside zid
    /// (see [`OpenedEnvelope`]) and deniability (the signature proves
    /// authorship to anyone). Authenticate `recipient` before sealing to
    /// it.
    ///
    /// Fails with [`CryptoError::CapabilityDenied`] without the
    /// [`SIGN`](MachineKeyCapabilities::SIGN) capability, and with
    /// [`CryptoError::InvalidKeyDerivation`] for an empty `context`.
    pub fn seal_signed(
        &self,
        recipient: &MachinePublicKey,
        context: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<SignedEnvelope, CryptoError> {
        self.require(MachineKeyCapabilities::SIGN, "SIGN")?;
        if context.is_empty() {
            return Err(CryptoError::InvalidKeyDerivation(
                "HPKE application context must not be empty",
            ));
        }
        let mut message_id = [0u8; MESSAGE_ID_LEN];
        getrandom::fill(&mut message_id)
            .map_err(|e| CryptoError::RandomnessUnavailable(e.to_string()))?;
        seal_signed_encapsulated(
            self,
            recipient,
            context,
            aad,
            plaintext,
            message_id,
            recipient.encapsulate()?,
        )
    }

    /// Open an envelope that `sender` made for this machine with
    /// [`seal_signed`](Self::seal_signed): check the sender's signature,
    /// and only then decapsulate and decrypt.
    ///
    /// `sender` is the machine key the caller expects the envelope to be
    /// from, already authenticated (through its
    /// [`MachineCertificate`](crate::MachineCertificate), which must grant
    /// `SIGN`). zid does not look the sender up.
    ///
    /// Returns the plaintext and the message id; **read [`OpenedEnvelope`]
    /// on replays**.
    ///
    /// Fails with:
    ///
    /// - [`CryptoError::CapabilityDenied`] without the
    ///   [`ENCRYPT`](MachineKeyCapabilities::ENCRYPT) capability;
    /// - [`CryptoError::InvalidKeyDerivation`] for an empty `context`;
    /// - [`CryptoError::SignatureVerifyFailed`] when the envelope was not
    ///   signed by `sender`, was made for another recipient, `context` or
    ///   `aad`, or was changed;
    /// - [`CryptoError::DecryptionFailed`] when the signature is
    ///   `sender`'s but the envelope was encrypted as another sender's
    ///   (someone replaced the signature with their own).
    pub fn open_signed(
        &self,
        sender: &MachinePublicKey,
        context: &[u8],
        aad: &[u8],
        envelope: &SignedEnvelope,
    ) -> Result<OpenedEnvelope, CryptoError> {
        self.require(MachineKeyCapabilities::ENCRYPT, "ENCRYPT")?;
        let sender_fingerprint = sender.fingerprint();
        let recipient_fingerprint = self.public_key().fingerprint();
        let info = signed_info(
            &sender_fingerprint,
            &recipient_fingerprint,
            &envelope.message_id,
            context,
        )?;
        let message = signed_message(
            &envelope.message_id,
            &sender_fingerprint,
            &recipient_fingerprint,
            context,
            aad,
            &envelope.enc,
            &envelope.ciphertext,
        )?;
        sender.verify(&signed_envelope_context()?, &message, &envelope.signature)?;

        let shared = self.decapsulate(&envelope.enc)?;
        let plaintext =
            key_schedule(&SUITE, shared.expose_raw(), &info)?.open(aad, &envelope.ciphertext)?;
        Ok(OpenedEnvelope {
            message_id: envelope.message_id,
            plaintext,
        })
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

    /// The recipient of the draft vector: its 64-byte ML-KEM seed `d ‖ z`
    /// as zid's KEM seed, and the ML-DSA key of `vector_public_key`.
    const PQ_SK_R: &str = "73a9ffe155d39edcc023b11171ad6cf541ff85eff68c33b521ba25cbb1b7079bf848b63f5b8ca53f809255b51f1bef24b342d706a77cb460981e16b2ce737552";
    /// `(exporter_context, exported_value)` of the draft vector, `L = 32`.
    const PQ_EXPORTS: [(&str, &str); 5] = [
        (PQ_EXPORT_CONTEXT_0, PQ_EXPORT_0),
        (
            "70736575646f72616e646f6d31",
            "b9074bc3442b61a9d528f26685d741a37b7fae652c726a69f2f4a8d75c2dbfcb",
        ),
        (
            "70736575646f72616e646f6d32",
            "c324cc1566312c5ed6d24d96a6c318efcf735828dacd615a2bcfb1a287d4f6d2",
        ),
        (
            "70736575646f72616e646f6d33",
            "d5678af261a32206a4171563145aee2b1ff2265a4ca02c2d736c575872eaee64",
        ),
        (
            "70736575646f72616e646f6d34",
            "e73be02bb01d7c3ac63ef11e04bda6e3d6a7de507f89574f803236c8c954dc3f",
        ),
    ];

    fn vector_pair() -> MachineKeyPair {
        let kem_seed: [u8; 64] = unhex(PQ_SK_R).try_into().unwrap();
        MachineKeyPair::from_derived_seeds(
            &[1u8; 32],
            &kem_seed,
            MachineKeyCapabilities::ENCRYPT,
            0,
        )
    }

    /// The recipient side of the draft vector, with HPKE's `info` as the
    /// vector gives it.
    #[test]
    fn opens_the_hpke_pq_vector() {
        let pair = vector_pair();
        assert_eq!(pair.public_key().ml_kem_bytes(), unhex(PQ_PK_R));
        let plaintext = open_parts(
            &pair,
            &unhex(PQ_ENC),
            &unhex(PQ_INFO),
            &unhex(PQ_AAD_0),
            &unhex(PQ_CT_0),
        )
        .unwrap();
        assert_eq!(*plaintext, unhex(PQ_PT));

        let enc = EncapBundle::new(KemAlgorithm::MlKem1024, unhex(PQ_ENC)).unwrap();
        let shared = pair.decapsulate(&enc).unwrap();
        let ks = key_schedule(&SUITE, shared.expose_raw(), &unhex(PQ_INFO)).unwrap();
        for (context, expected) in PQ_EXPORTS {
            assert_eq!(
                ks.export::<32>(&SUITE, &unhex(context)).unwrap().to_vec(),
                unhex(expected),
                "context {context}"
            );
        }
    }

    /// The `info` zid builds, byte for byte.
    #[test]
    fn bound_info_layout() {
        let recipient = vector_pair().public_key();
        let fingerprint = recipient.fingerprint();
        assert_eq!(fingerprint.as_bytes().len(), 49);
        assert_eq!(fingerprint.as_bytes()[0], 3);
        for (label, literal) in [
            (HPKE_SEAL_LABEL, &b"zid:v3:hpke-seal"[..]),
            (HPKE_EXPORT_LABEL, &b"zid:v3:hpke-export"[..]),
        ] {
            let expected = [
                &(literal.len() as u32).to_be_bytes()[..],
                literal,
                &[0, 0, 0, 49],
                fingerprint.as_bytes(),
                &[0, 0, 0, 7],
                b"context",
            ]
            .concat();
            assert_eq!(bound_info(label, &recipient, b"context").unwrap(), expected);
        }
        assert!(matches!(
            bound_info(HPKE_SEAL_LABEL, &recipient, b""),
            Err(CryptoError::InvalidKeyDerivation(_))
        ));
        // Another signing key with the same ML-KEM key is another recipient.
        let kem_seed: [u8; 64] = unhex(PQ_SK_R).try_into().unwrap();
        let other = MachineKeyPair::from_derived_seeds(
            &[2u8; 32],
            &kem_seed,
            MachineKeyCapabilities::ENCRYPT,
            0,
        )
        .public_key();
        assert_eq!(other.ml_kem_bytes(), recipient.ml_kem_bytes());
        assert_ne!(
            bound_info(HPKE_SEAL_LABEL, &other, b"context").unwrap(),
            bound_info(HPKE_SEAL_LABEL, &recipient, b"context").unwrap()
        );
    }

    /// Known answer for envelope version 2: the draft vector's recipient
    /// key, encapsulation randomness, `aad` and plaintext, sealed in the
    /// context `zid-kat:hpke`. The ciphertext was recorded once from zid
    /// 0.8.0 and recomputed outside zid (HKDF-SHA384 and AES-256-GCM in
    /// Python, from the vector's shared secret and the `info` below).
    /// `enc` is the draft vector's, since `info` does not enter the
    /// encapsulation.
    #[test]
    fn version_2_seal_known_answer() {
        const CT: &str = "94191d029293fdb2a5f439201e3d041352000416a912b822dc9f1b51c1d7eb1893a681fcbdfadae95cc83336f81bcbdaedd838a347b2757383b66bbbe6fa2b089b23d56e945fd9382370";
        // v3 fingerprint of the recipient: ML-DSA-87 key of seed 0x01 * 32
        // and the vector's ML-KEM-1024 key.
        const RECIPIENT: &str = "03529061b13d5e09ea4b9c7c1719f21f6719f7f84fde9d8d59150f6becd8e916322df0367ccfa0e9d1e9f136a912667fb6";
        let pair = vector_pair();
        let recipient = pair.public_key();
        assert_eq!(recipient.fingerprint().as_bytes(), unhex(RECIPIENT));
        // `info`, written out.
        let literal_info = [
            &[0, 0, 0, 16][..],
            b"zid:v3:hpke-seal",
            &[0, 0, 0, 49],
            &unhex(RECIPIENT),
            &[0, 0, 0, 12],
            b"zid-kat:hpke",
        ]
        .concat();
        let ikm_e: [u8; 32] = unhex(PQ_IKM_E).try_into().unwrap();
        let info = bound_info(HPKE_SEAL_LABEL, &recipient, b"zid-kat:hpke").unwrap();
        assert_eq!(info, literal_info);
        let envelope = seal_encapsulated(
            recipient.encapsulate_with_m(&ikm_e).unwrap(),
            &info,
            &unhex(PQ_AAD_0),
            &unhex(PQ_PT),
        )
        .unwrap();
        assert_eq!(envelope.enc().ciphertext(), unhex(PQ_ENC).as_slice());
        assert_eq!(envelope.ciphertext(), unhex(CT).as_slice());
        assert_ne!(envelope.ciphertext(), unhex(PQ_CT_0).as_slice());

        let bytes = envelope.to_bytes();
        assert_eq!(bytes[0], 2);
        let decoded = SealedEnvelope::from_bytes(&bytes).unwrap();
        assert_eq!(
            *pair
                .open(b"zid-kat:hpke", &unhex(PQ_AAD_0), &decoded)
                .unwrap(),
            unhex(PQ_PT)
        );
    }

    /// `seal` and `send_export` put different labels in `info`: an
    /// envelope made under the export label, for the same recipient and
    /// context, does not open.
    #[test]
    fn seal_and_export_are_separated() {
        let pair = vector_pair();
        let recipient = pair.public_key();
        let ikm_e: [u8; 32] = unhex(PQ_IKM_E).try_into().unwrap();
        let seal = |label: &str| {
            let info = bound_info(label, &recipient, b"context").unwrap();
            seal_encapsulated(
                recipient.encapsulate_with_m(&ikm_e).unwrap(),
                &info,
                b"",
                b"payload",
            )
            .unwrap()
        };
        assert_eq!(
            pair.open(b"context", b"", &seal(HPKE_SEAL_LABEL))
                .unwrap()
                .as_slice(),
            b"payload"
        );
        assert!(matches!(
            pair.open(b"context", b"", &seal(HPKE_EXPORT_LABEL)),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    /// A version 1 envelope (zid 0.7: `info` passed through) is refused by
    /// its version byte, and its parts do not open as version 2 with the
    /// old `info` as the context.
    #[test]
    fn version_1_envelopes_do_not_open() {
        let pair = vector_pair();
        let v1 = SealedEnvelope::from_parts(
            EncapBundle::new(KemAlgorithm::MlKem1024, unhex(PQ_ENC)).unwrap(),
            unhex(PQ_CT_0),
        )
        .unwrap();
        let mut bytes = v1.to_bytes();
        bytes[0] = 1;
        assert!(matches!(
            SealedEnvelope::from_bytes(&bytes),
            Err(CryptoError::UnknownAlgorithm {
                kind: "sealed envelope",
                id: 1
            })
        ));
        assert!(matches!(
            pair.open(&unhex(PQ_INFO), &unhex(PQ_AAD_0), &v1),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    fn signed_sender() -> MachineKeyPair {
        MachineKeyPair::from_derived_seeds(&[3u8; 32], &[4u8; 64], MachineKeyCapabilities::SIGN, 0)
    }

    const MESSAGE_ID: [u8; MESSAGE_ID_LEN] = *b"zid-kat-message1";

    /// The `info` and the signed message of a signed envelope, byte for
    /// byte.
    #[test]
    fn signed_envelope_layouts() {
        let sender = signed_sender().public_key().fingerprint();
        let recipient = vector_pair().public_key().fingerprint();
        assert_ne!(sender, recipient);
        let info = signed_info(&sender, &recipient, &MESSAGE_ID, b"context").unwrap();
        assert_eq!(
            info,
            [
                &[0, 0, 0, 18][..],
                b"zid:v3:hpke-signed",
                &[0, 0, 0, 49],
                sender.as_bytes(),
                &[0, 0, 0, 49],
                recipient.as_bytes(),
                &[0, 0, 0, 16],
                b"zid-kat-message1",
                &[0, 0, 0, 7],
                b"context",
            ]
            .concat()
        );
        assert!(matches!(
            signed_info(&sender, &recipient, &MESSAGE_ID, b""),
            Err(CryptoError::InvalidKeyDerivation(_))
        ));
        // Sender and recipient are not interchangeable.
        assert_ne!(
            info,
            signed_info(&recipient, &sender, &MESSAGE_ID, b"context").unwrap()
        );

        let enc = EncapBundle::new(KemAlgorithm::MlKem1024, unhex(PQ_ENC)).unwrap();
        let message = signed_message(
            &MESSAGE_ID,
            &sender,
            &recipient,
            b"context",
            b"aad",
            &enc,
            b"ciphertext and tag",
        )
        .unwrap();
        assert_eq!(
            message,
            [
                &[0, 0, 0, 1, 1][..],
                &[0, 0, 0, 16],
                b"zid-kat-message1",
                &[0, 0, 0, 49],
                sender.as_bytes(),
                &[0, 0, 0, 49],
                recipient.as_bytes(),
                &[0, 0, 0, 7],
                b"context",
                &[0, 0, 0, 3],
                b"aad",
                &1568u32.to_be_bytes(),
                &unhex(PQ_ENC),
                &[0, 0, 0, 18],
                b"ciphertext and tag",
            ]
            .concat()
        );
        assert_eq!(
            signed_envelope_context().unwrap().as_bytes(),
            b"zid:v3:machine:hpke-envelope"
        );
    }

    /// Known answer for a signed envelope: the draft vector's recipient
    /// key, encapsulation randomness, `aad` and plaintext, a fixed message
    /// id and a fixed sender, in the context `zid-kat:hpke`. The
    /// ciphertext was recorded once from zid 0.8.0 and recomputed outside
    /// zid like the one of `version_2_seal_known_answer`. The signature is
    /// hedged, so only its verification is checked.
    #[test]
    fn signed_envelope_known_answer() {
        const CT: &str = "5f467cb7d39112870856545fb620c53f9ac3c0d0e5d8407c972963b75b14cdd69555fa760258eb497e1b382ba694a08b58ca4d4e0d628b3379fa2b2a68f6afc3c83be666593eb4de2733";
        // v3 fingerprint of the sender: ML-DSA-87 key of seed 0x03 * 32
        // and ML-KEM-1024 key of seed 0x04 * 64.
        const SENDER: &str = "03f5b756932fc4eea1e1cfdf8509a4d221ad7546de4171bb48e915a1028eaa7257c5caa8cbe947bbb6ebe1cec2bd3608f9";
        let sender = signed_sender();
        let pair = vector_pair();
        assert_eq!(sender.public_key().fingerprint().as_bytes(), unhex(SENDER));
        let ikm_e: [u8; 32] = unhex(PQ_IKM_E).try_into().unwrap();
        let envelope = seal_signed_encapsulated(
            &sender,
            &pair.public_key(),
            b"zid-kat:hpke",
            &unhex(PQ_AAD_0),
            &unhex(PQ_PT),
            MESSAGE_ID,
            pair.public_key().encapsulate_with_m(&ikm_e).unwrap(),
        )
        .unwrap();
        assert_eq!(envelope.enc.ciphertext(), unhex(PQ_ENC).as_slice());
        assert_eq!(envelope.ciphertext, unhex(CT));

        let bytes = envelope.to_bytes();
        assert_eq!(
            bytes.len(),
            SignedEnvelope::MIN_ENCODED_LEN + unhex(PQ_PT).len()
        );
        assert_eq!(SignedEnvelope::MIN_ENCODED_LEN, 6229);
        assert_eq!(bytes[0], 1);
        assert_eq!(&bytes[1..17], b"zid-kat-message1");
        assert_eq!(&bytes[17..1585], unhex(PQ_ENC).as_slice());
        assert_eq!(&bytes[1585..6213], envelope.signature.to_bytes().as_slice());
        assert_eq!(&bytes[6213..], unhex(CT).as_slice());

        let decoded = SignedEnvelope::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, envelope);
        let opened = pair
            .open_signed(
                &sender.public_key(),
                b"zid-kat:hpke",
                &unhex(PQ_AAD_0),
                &decoded,
            )
            .unwrap();
        assert_eq!(opened.message_id, MESSAGE_ID);
        assert_eq!(*opened.plaintext, unhex(PQ_PT));
        let shown = format!("{opened:?}");
        assert!(shown.starts_with("OpenedEnvelope { message_id: ["));
        assert!(!shown.contains("plaintext"));
    }

    /// The parts of a signed envelope are not a plain envelope, and the
    /// reverse: the labels in `info` differ.
    #[test]
    fn signed_and_plain_envelopes_are_separated() {
        let sender = signed_sender();
        let pair = vector_pair();
        let signed = sender
            .seal_signed(&pair.public_key(), b"context", b"", b"payload")
            .unwrap();
        let as_plain =
            SealedEnvelope::from_parts(signed.enc.clone(), signed.ciphertext.clone()).unwrap();
        assert!(matches!(
            pair.open(b"context", b"", &as_plain),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn export_length_is_checked() {
        let ks = key_schedule(&SUITE, &[7u8; 32], b"").unwrap();
        assert!(matches!(
            ks.export::<16>(&SUITE, b""),
            Err(CryptoError::InvalidKeyDerivation(_))
        ));
        assert!(matches!(
            ks.export::<31>(&SUITE, b""),
            Err(CryptoError::InvalidKeyDerivation(_))
        ));
        assert!(ks.export::<32>(&SUITE, b"").is_ok());
        assert!(matches!(
            ks.export::<65>(&SUITE, b""),
            Err(CryptoError::InvalidKeyDerivation(_))
        ));
        assert!(ks.export::<64>(&SUITE, b"").is_ok());
    }
}
