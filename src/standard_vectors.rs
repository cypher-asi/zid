//! Published ML-KEM-1024, ML-DSA-87 and HPKE test vectors, run through the
//! functions ZID itself calls.
//!
//! `tests/known_answers.rs` pins ZID's own outputs; these check the
//! primitives underneath against two outside sources:
//!
//! - NIST ACVP (`usnistgov/ACVP-Server`, `gen-val/json-files`): key
//!   generation, encapsulation, encapsulation-key checks and signature
//!   verification.
//! - Wycheproof (`C2SP/wycheproof`, `testvectors_v1`): the same, with many
//!   malformed and edge-case inputs, and HPKE base mode with ML-KEM-1024.
//!
//! The files in `tests/vectors/standard/` are converted from the upstream
//! JSON by `tests/vectors/tools/convert_standard_vectors.py`; each one
//! names its source commit and the SHA-256 of the source file.
//!
//! These are unit tests, not integration tests, because the vectors need a
//! caller-chosen encapsulation message `m` and arbitrary ML-DSA context
//! strings, which the public API does not accept on purpose.
//!
//! **These tests gate every change of the `ml-kem` and `ml-dsa` pins.** A
//! failure after a dependency update means the new release computes
//! something else or accepts something it should refuse: do not update.
//!
//! Not covered: signing known answers. ZID signs hedged only, so its
//! signatures cannot be compared with fixed bytes; that the hedged path
//! produces signatures the standard verifier accepts is checked in
//! `ops::signing`.

use std::collections::HashMap;

use ml_dsa::MlDsa87;

use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::identity::ml_dsa87_from_seed;
use crate::keys::machine::{decode_ml_kem1024_ek, KemEncapKey, MachineKeyPair, MachinePublicKey};
use crate::ops::encapsulation::{EncapBundle, KemAlgorithm};
use crate::ops::signing::{
    decode_ml_dsa87_vk, encode_ml_dsa87_vk, verify_ml_dsa87, Signature, SignatureAlgorithm,
};

/// One test case: its own fields over those of its group.
struct Case(HashMap<&'static str, &'static str>);

impl Case {
    fn text(&self, key: &str) -> &'static str {
        self.0
            .get(key)
            .copied()
            .unwrap_or_else(|| panic!("case {:?} has no field {key}", self.0.get("id")))
    }

    fn bytes(&self, key: &str) -> Vec<u8> {
        let text = self.text(key);
        assert!(
            text.len().is_multiple_of(2),
            "{}: odd hex in {key}",
            self.label()
        );
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(pair, 16)
                    .unwrap_or_else(|_| panic!("{}: bad hex in {key}", self.label()))
            })
            .collect()
    }

    fn array<const N: usize>(&self, key: &str) -> [u8; N] {
        self.bytes(key)
            .try_into()
            .unwrap_or_else(|_| panic!("{}: {key} is not {N} bytes", self.label()))
    }

    fn is(&self, key: &str, value: &str) -> bool {
        self.text(key) == value
    }

    /// Wycheproof `result`: `valid` and `acceptable` must be accepted (ZID
    /// has no limit that an `acceptable` case in these files exercises),
    /// `invalid` must be refused.
    fn expects_success(&self) -> bool {
        match self.text("result") {
            "valid" | "acceptable" => true,
            "invalid" => false,
            other => panic!("{}: unknown result {other}", self.label()),
        }
    }

    fn label(&self) -> String {
        format!(
            "case {} ({} {})",
            self.text("id"),
            self.0.get("flags").copied().unwrap_or(""),
            self.0.get("comment").copied().unwrap_or(""),
        )
    }
}

/// Parse the line format written by the converter and check the number of
/// cases, so a truncated or misparsed file cannot pass by testing nothing.
fn cases(text: &'static str, expected: usize) -> Vec<Case> {
    let mut group: HashMap<&'static str, &'static str> = HashMap::new();
    let mut out = Vec::new();
    for record in text.split("\n\n") {
        let mut fields = HashMap::new();
        for line in record.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once(" =")
                .unwrap_or_else(|| panic!("not a `key = value` line: {line:.40}"));
            assert!(
                fields.insert(key, value.trim_start()).is_none(),
                "duplicate field {key}"
            );
        }
        if fields.is_empty() {
            continue;
        }
        if fields.get("kind") == Some(&"group") {
            fields.remove("kind");
            group = fields;
            continue;
        }
        let mut merged = group.clone();
        merged.extend(fields);
        out.push(Case(merged));
    }
    assert_eq!(out.len(), expected, "number of cases in the vector file");
    out
}

/// A machine key pair with the ML-KEM-1024 key of `seed` (`d ‖ z`). The
/// vectors do not involve the ML-DSA key; a fixed one completes the type.
fn kem_pair(seed: &[u8; 64]) -> MachineKeyPair {
    MachineKeyPair::from_derived_seeds(&[1u8; 32], seed, MachineKeyCapabilities::ENCRYPT, 0)
}

/// A machine public key around `ek`, with a fixed ML-DSA key.
fn kem_recipient(ek: KemEncapKey) -> MachinePublicKey {
    let signing = ml_dsa87_from_seed(&[1u8; 32]);
    let vk: &ml_dsa::VerifyingKey<MlDsa87> = signing.as_ref();
    MachinePublicKey {
        ml_dsa: vk.clone(),
        ml_kem: ek,
    }
}

/// ZID's whole ML-DSA-87 verification path on raw inputs: strict key
/// decoding, strict signature decoding, then verification under `ctx`.
fn ml_dsa_verifies(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(key) = decode_ml_dsa87_vk(pk) else {
        return false;
    };
    let tagged = [&[SignatureAlgorithm::MlDsa87.id()], sig].concat();
    let Ok(sig) = Signature::from_bytes(&tagged) else {
        return false;
    };
    verify_ml_dsa87(&key, ctx, msg, &sig).is_ok()
}

mod acvp {
    use super::*;

    #[test]
    fn ml_kem_1024_key_generation() {
        let text = include_str!("../tests/vectors/standard/acvp_mlkem1024_keygen.txt");
        for case in cases(text, 25) {
            let seed = [case.bytes("d"), case.bytes("z")].concat();
            let pair = kem_pair(&seed.try_into().expect("d and z are 32 bytes each"));
            assert_eq!(
                pair.public_key().ml_kem_bytes(),
                case.bytes("ek"),
                "{}",
                case.label()
            );
        }
    }

    #[test]
    fn ml_kem_1024_encapsulation() {
        let text = include_str!("../tests/vectors/standard/acvp_mlkem1024_encap.txt");
        for case in cases(text, 25) {
            let ek = decode_ml_kem1024_ek(&case.bytes("ek")).expect("valid key");
            let (secret, bundle) = kem_recipient(ek)
                .encapsulate_with_m(&case.array("m"))
                .unwrap();
            assert_eq!(bundle.ciphertext(), case.bytes("c"), "{}", case.label());
            assert_eq!(
                secret.expose_raw().to_vec(),
                case.bytes("k"),
                "{}",
                case.label()
            );
        }
    }

    #[test]
    fn ml_kem_1024_encapsulation_key_check() {
        let text = include_str!("../tests/vectors/standard/acvp_mlkem1024_ek_check.txt");
        let mut refused = 0;
        for case in cases(text, 10) {
            let accepted = decode_ml_kem1024_ek(&case.bytes("ek")).is_ok();
            assert_eq!(
                accepted,
                case.is("passed", "true"),
                "case {} ({})",
                case.text("id"),
                case.text("reason")
            );
            refused += usize::from(!accepted);
        }
        assert!(refused > 0, "the file has keys that must be refused");
    }

    #[test]
    fn ml_dsa_87_key_generation() {
        let text = include_str!("../tests/vectors/standard/acvp_mldsa87_keygen.txt");
        for case in cases(text, 25) {
            let key = ml_dsa87_from_seed(&case.array("seed"));
            let vk: &ml_dsa::VerifyingKey<MlDsa87> = key.as_ref();
            assert_eq!(encode_ml_dsa87_vk(vk), case.bytes("pk"), "{}", case.label());
        }
    }

    #[test]
    fn ml_dsa_87_signature_verification() {
        let text = include_str!("../tests/vectors/standard/acvp_mldsa87_sigver.txt");
        let mut accepted = 0;
        for case in cases(text, 15) {
            let ok = ml_dsa_verifies(
                &case.bytes("pk"),
                &case.bytes("context"),
                &case.bytes("message"),
                &case.bytes("signature"),
            );
            assert_eq!(
                ok,
                case.is("passed", "true"),
                "case {} ({})",
                case.text("id"),
                case.text("reason")
            );
            accepted += usize::from(ok);
        }
        assert!(
            accepted > 0 && accepted < 15,
            "both outcomes occur: {accepted}"
        );
    }
}

mod wycheproof {
    use super::*;

    #[test]
    fn ml_kem_1024_key_generation_from_seed() {
        let text = include_str!("../tests/vectors/standard/wycheproof_mlkem1024_keygen_seed.txt");
        for case in cases(text, 100) {
            assert!(case.expects_success());
            let pair = kem_pair(&case.array("seed"));
            assert_eq!(
                pair.public_key().ml_kem_bytes(),
                case.bytes("ek"),
                "{}",
                case.label()
            );
        }
    }

    /// Decapsulation, including ciphertexts that must hit implicit
    /// rejection and still give the published secret. A seed or ciphertext
    /// of the wrong length never reaches ML-KEM: ZID's types refuse it.
    #[test]
    fn ml_kem_1024_decapsulation() {
        let text = include_str!("../tests/vectors/standard/wycheproof_mlkem1024_decaps.txt");
        let mut decapsulated = 0;
        for case in cases(text, 202) {
            let Ok(seed) = <[u8; 64]>::try_from(case.bytes("seed")) else {
                assert!(!case.expects_success(), "{}", case.label());
                continue;
            };
            let pair = kem_pair(&seed);
            if !case.is("ek", "") {
                assert_eq!(
                    pair.public_key().ml_kem_bytes(),
                    case.bytes("ek"),
                    "{}",
                    case.label()
                );
            }
            let Ok(bundle) = EncapBundle::new(KemAlgorithm::MlKem1024, case.bytes("c")) else {
                assert!(!case.expects_success(), "{}", case.label());
                continue;
            };
            assert!(case.expects_success(), "{}", case.label());
            let secret = pair.decapsulate(&bundle).unwrap();
            assert_eq!(
                secret.expose_raw().to_vec(),
                case.bytes("K"),
                "{}",
                case.label()
            );
            decapsulated += 1;
        }
        assert_eq!(decapsulated, 162);
    }

    /// Encapsulation with a fixed `m`, and encapsulation keys that must be
    /// refused: wrong length, or a coefficient not reduced modulo q.
    #[test]
    fn ml_kem_1024_encapsulation() {
        let text = include_str!("../tests/vectors/standard/wycheproof_mlkem1024_encaps.txt");
        let mut encapsulated = 0;
        for case in cases(text, 269) {
            let Ok(ek) = decode_ml_kem1024_ek(&case.bytes("ek")) else {
                assert!(!case.expects_success(), "{}", case.label());
                continue;
            };
            assert!(case.expects_success(), "{}", case.label());
            let (secret, bundle) = kem_recipient(ek)
                .encapsulate_with_m(&case.array("m"))
                .unwrap();
            assert_eq!(bundle.ciphertext(), case.bytes("c"), "{}", case.label());
            assert_eq!(
                secret.expose_raw().to_vec(),
                case.bytes("K"),
                "{}",
                case.label()
            );
            encapsulated += 1;
        }
        assert_eq!(encapsulated, 133);
    }

    /// Signature verification: valid signatures at the boundaries of every
    /// range check, and signatures, hints, contexts and keys that must be
    /// refused.
    #[test]
    fn ml_dsa_87_verification() {
        let text = include_str!("../tests/vectors/standard/wycheproof_mldsa87_verify.txt");
        let mut accepted = 0;
        for case in cases(text, 241) {
            let ok = ml_dsa_verifies(
                &case.bytes("pk"),
                &case.bytes("ctx"),
                &case.bytes("msg"),
                &case.bytes("sig"),
            );
            assert_eq!(ok, case.expects_success(), "{}", case.label());
            accepted += usize::from(ok);
        }
        assert_eq!(accepted, 71);
    }

    /// HPKE sender side: `SetupBaseS` with the encapsulation randomness
    /// `ikmE`, then `Seal` at sequence number 0.
    #[test]
    fn hpke_seal() {
        let text = include_str!("../tests/vectors/standard/wycheproof_hpke_mlkem1024_encap.txt");
        let mut sealed = 0;
        for case in cases(text, 22) {
            check_suite(&case);
            let Ok(ek) = decode_ml_kem1024_ek(&case.bytes("pkRm")) else {
                assert!(!case.expects_success(), "{}", case.label());
                continue;
            };
            assert!(case.expects_success(), "{}", case.label());
            let encapsulated = kem_recipient(ek)
                .encapsulate_with_m(&case.array("ikmE"))
                .unwrap();
            let envelope = crate::ops::hpke::seal_encapsulated(
                encapsulated,
                &case.bytes("info"),
                &case.bytes("aad"),
                &case.bytes("pt"),
            )
            .unwrap();
            assert_eq!(
                envelope.enc().ciphertext(),
                case.bytes("enc"),
                "{}",
                case.label()
            );
            assert_eq!(envelope.ciphertext(), case.bytes("ct"), "{}", case.label());
            sealed += 1;
        }
        assert_eq!(sealed, 2);
    }

    /// HPKE recipient side: `SetupBaseR` from the recipient seed and `enc`,
    /// then `Open` at sequence number 0.
    #[test]
    fn hpke_open() {
        let text = include_str!("../tests/vectors/standard/wycheproof_hpke_mlkem1024_decrypt.txt");
        let mut opened = 0;
        for case in cases(text, 45) {
            check_suite(&case);
            let pair = kem_pair(&case.array("skRm"));
            assert_eq!(
                pair.public_key().ml_kem_bytes(),
                case.bytes("pkRm"),
                "{}",
                case.label()
            );
            let plaintext = crate::ops::hpke::open_parts(
                &pair,
                &case.bytes("enc"),
                &case.bytes("info"),
                &case.bytes("aad"),
                &case.bytes("ct"),
            );
            match plaintext {
                Ok(plaintext) => {
                    assert!(case.expects_success(), "{}", case.label());
                    assert_eq!(plaintext.to_vec(), case.bytes("pt"), "{}", case.label());
                    opened += 1;
                }
                Err(_) => assert!(!case.expects_success(), "{}", case.label()),
            }
        }
        assert_eq!(opened, 25);
    }

    fn check_suite(case: &Case) {
        assert_eq!(case.text("kem_id"), crate::HPKE_KEM_ID.to_string());
        assert_eq!(case.text("kdf_id"), crate::HPKE_KDF_ID.to_string());
        assert_eq!(case.text("aead_id"), crate::HPKE_AEAD_ID.to_string());
    }
}
