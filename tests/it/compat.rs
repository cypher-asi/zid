//! Known-answer tests: derived keys, signatures and encapsulations must stay
//! compatible with zid 0.2 (ml-dsa 0.0.4, ml-kem 0.2) and zero-id.
//!
//! `fixtures/kat_v0_2.txt` was generated with zid 0.2.0 (commit 346a9f4,
//! ml-dsa 0.0.4, ml-kem 0.2) before the dependency upgrade. Never regenerate it with the current code:
//! a failure here means derivation or the wire format changed.

use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::{EncapBundle, HybridSignature, IdentityId, MachineId, MachineKeyPair};

use crate::{sign_encrypt, IDENTITY, MACHINE};

const KAT: &str = include_str!("fixtures/kat_v0_2.txt");
const MESSAGE: &[u8] = b"zid known-answer test";

fn kat(name: &str) -> Vec<u8> {
    let line = KAT
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("missing vector {name}"));
    hex::decode(line).unwrap()
}

#[test]
fn identity_keys_match_v0_2() {
    let isk = derive_identity_signing_key_from_seed([0x42; 32], IDENTITY).unwrap();
    let vk = isk.verifying_key();
    assert_eq!(vk.ed25519_bytes().to_vec(), kat("identity_ed25519"));
    assert_eq!(isk.ed25519_public_bytes().to_vec(), kat("identity_ed25519"));
    assert_eq!(vk.ml_dsa_bytes(), kat("identity_ml_dsa"));
}

#[test]
fn identity_signature_from_v0_2_still_verifies() {
    let vk = derive_identity_signing_key_from_seed([0x42; 32], IDENTITY)
        .unwrap()
        .verifying_key();
    let sig = HybridSignature::from_bytes(&kat("identity_signature")).unwrap();
    assert!(vk.verify(MESSAGE, &sig).is_ok());
    assert!(vk.verify(b"other", &sig).is_err());
}

#[test]
fn machine_keys_match_v0_2() {
    let mk =
        derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 1, sign_encrypt()).unwrap();
    let pk = mk.public_key();
    assert_eq!(pk.ed25519_bytes().to_vec(), kat("machine_ed25519"));
    assert_eq!(pk.x25519_bytes().to_vec(), kat("machine_x25519"));
    assert_eq!(pk.ml_dsa_bytes(), kat("machine_ml_dsa"));
    assert_eq!(pk.ml_kem_bytes(), kat("machine_ml_kem"));
}

#[test]
fn machine_signature_from_v0_2_still_verifies() {
    let pk = derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 1, sign_encrypt())
        .unwrap()
        .public_key();
    let sig = HybridSignature::from_bytes(&kat("machine_signature")).unwrap();
    assert!(pk.verify(MESSAGE, &sig).is_ok());
}

fn kem_parties() -> (MachineKeyPair, MachineKeyPair) {
    let caps = sign_encrypt();
    let sender = derive_machine_keypair_from_seed(
        [0xAA; 32],
        IdentityId::new([1; 16]),
        MachineId::new([0x0A; 16]),
        1,
        caps,
    )
    .unwrap();
    let recipient = derive_machine_keypair_from_seed(
        [0xBB; 32],
        IdentityId::new([2; 16]),
        MachineId::new([0x0B; 16]),
        1,
        caps,
    )
    .unwrap();
    (sender, recipient)
}

#[test]
fn encapsulation_from_v0_2_decapsulates_to_same_secret() {
    let (sender, recipient) = kem_parties();
    let bundle = EncapBundle::from_bytes(&kat("encap_bundle")).unwrap();
    let ss = recipient
        .decapsulate(&bundle, &sender.public_key())
        .unwrap();
    assert_eq!(ss.as_bytes().to_vec(), kat("encap_shared_secret"));
}

/// A tampered ciphertext decapsulates to `J(z || c)` (ML-KEM implicit
/// rejection), so this pins the `z` half of the ML-KEM seed, which the
/// public key and honest decapsulation never exercise.
#[test]
fn tampered_encapsulation_matches_v0_2_implicit_rejection() {
    let (sender, recipient) = kem_parties();
    let mut bytes = kat("encap_bundle");
    bytes[32] ^= 0x01;
    let bundle = EncapBundle::from_bytes(&bytes).unwrap();
    let ss = recipient
        .decapsulate(&bundle, &sender.public_key())
        .unwrap();
    assert_eq!(ss.as_bytes().to_vec(), kat("encap_tampered_shared_secret"));
}
