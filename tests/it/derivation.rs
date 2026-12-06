use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::{derive_identity_signing_key, derive_machine_keypair, NeuralKey};

use crate::{sign_encrypt, IDENTITY, MACHINE};

#[test]
fn identity_derivation_is_deterministic() {
    let a = derive_identity_signing_key_from_seed([0x42; 32], IDENTITY).unwrap();
    let b = derive_identity_signing_key_from_seed([0x42; 32], IDENTITY).unwrap();
    assert_eq!(a.verifying_key(), b.verifying_key());
}

#[test]
fn machine_derivation_is_deterministic() {
    let a =
        derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 1, sign_encrypt()).unwrap();
    let b =
        derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 1, sign_encrypt()).unwrap();
    assert_eq!(a.public_key(), b.public_key());
}

#[test]
fn epoch_machine_and_identity_each_change_every_key() {
    let base = derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 1, sign_encrypt())
        .unwrap()
        .public_key();
    let variants = [
        derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 2, sign_encrypt()),
        derive_machine_keypair_from_seed(
            [0x77; 32],
            IDENTITY,
            zid::MachineId::new([9; 16]),
            1,
            sign_encrypt(),
        ),
        derive_machine_keypair_from_seed(
            [0x77; 32],
            zid::IdentityId::new([9; 16]),
            MACHINE,
            1,
            sign_encrypt(),
        ),
    ];
    for variant in variants {
        let pk = variant.unwrap().public_key();
        assert_ne!(pk.ed25519_bytes(), base.ed25519_bytes());
        assert_ne!(pk.x25519_bytes(), base.x25519_bytes());
        assert_ne!(pk.ml_dsa_bytes(), base.ml_dsa_bytes());
        assert_ne!(pk.ml_kem_bytes(), base.ml_kem_bytes());
    }
}

#[test]
fn testkit_matches_public_derivation() {
    let nk = NeuralKey::from_bytes([0x42; 32]);
    let isk = derive_identity_signing_key(&nk, IDENTITY).unwrap();
    let from_seed = derive_identity_signing_key_from_seed([0x42; 32], IDENTITY).unwrap();
    assert_eq!(isk.verifying_key(), from_seed.verifying_key());

    let mk = derive_machine_keypair(&nk, IDENTITY, MACHINE, 3, sign_encrypt()).unwrap();
    let mk_seed =
        derive_machine_keypair_from_seed([0x42; 32], IDENTITY, MACHINE, 3, sign_encrypt()).unwrap();
    assert_eq!(mk.public_key(), mk_seed.public_key());
    assert_eq!(mk.epoch(), 3);
    assert_eq!(mk.capabilities(), sign_encrypt());
}

#[test]
fn generated_neural_keys_derive_distinct_identities() {
    let a = NeuralKey::generate().unwrap();
    let b = NeuralKey::generate().unwrap();
    let ka = derive_identity_signing_key(&a, IDENTITY).unwrap();
    let kb = derive_identity_signing_key(&b, IDENTITY).unwrap();
    assert_ne!(ka.verifying_key(), kb.verifying_key());
}
