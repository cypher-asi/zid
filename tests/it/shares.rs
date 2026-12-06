use zid::{
    derive_machine_keypair_from_shares, generate_identity, shamir_combine, shamir_split,
    sign_with_shares, verify_shares, IdentityId, MachineId, ShamirShare,
};

use crate::sign_encrypt;

#[test]
fn generate_and_verify_shares() {
    let id = IdentityId::new([0x01; 16]);
    let bundle = generate_identity(3, 5, id, &mut rand::thread_rng()).unwrap();
    assert_eq!(bundle.shares.len(), 5);
    assert_eq!(bundle.threshold, 3);
    let info = verify_shares(&bundle.shares[0..3], id).unwrap();
    assert_eq!(info.verifying_key, bundle.verifying_key);
    #[cfg(feature = "did")]
    assert_eq!(info.did, bundle.did);
}

#[test]
fn share_hex_round_trip_recovers_identity() {
    let id = IdentityId::new([0x02; 16]);
    let bundle = generate_identity(2, 3, id, &mut rand::thread_rng()).unwrap();
    let recovered: Vec<ShamirShare> = bundle
        .shares
        .iter()
        .map(|s| ShamirShare::from_hex(&s.to_hex()).unwrap())
        .collect();
    let info = verify_shares(&recovered[1..], id).unwrap();
    assert_eq!(info.verifying_key, bundle.verifying_key);
}

#[test]
fn sign_with_shares_verifies() {
    let id = IdentityId::new([0x03; 16]);
    let bundle = generate_identity(2, 3, id, &mut rand::thread_rng()).unwrap();
    let sig = sign_with_shares(&bundle.shares[0..2], id, b"shares-based signing").unwrap();
    assert!(bundle
        .verifying_key
        .verify(b"shares-based signing", &sig)
        .is_ok());
}

#[test]
fn machine_keypair_from_shares_signs() {
    let id = IdentityId::new([0x04; 16]);
    let bundle = generate_identity(2, 3, id, &mut rand::thread_rng()).unwrap();
    let kp = derive_machine_keypair_from_shares(
        &bundle.shares[0..2],
        id,
        MachineId::new([0x0A; 16]),
        1,
        sign_encrypt(),
    )
    .unwrap();
    let sig = kp.sign(b"machine test").unwrap();
    assert!(kp.public_key().verify(b"machine test", &sig).is_ok());
}

#[test]
fn different_share_subsets_give_the_same_machine_key() {
    let id = IdentityId::new([0x05; 16]);
    let bundle = generate_identity(2, 3, id, &mut rand::thread_rng()).unwrap();
    let derive = |shares: &[ShamirShare]| {
        derive_machine_keypair_from_shares(shares, id, MachineId::new([1; 16]), 1, sign_encrypt())
            .unwrap()
            .public_key()
    };
    assert_eq!(derive(&bundle.shares[0..2]), derive(&bundle.shares[1..3]));
}

#[test]
fn low_level_split_and_combine() {
    let secret = [0x5Au8; 32];
    let shares = shamir_split(&secret, 4, 2, &mut rand::thread_rng()).unwrap();
    assert_eq!(*shamir_combine(&shares[2..]).unwrap(), secret);
}

#[test]
fn bad_parameters_and_inputs_rejected() {
    let id = IdentityId::new([0x01; 16]);
    let mut rng = rand::thread_rng();
    assert!(generate_identity(0, 5, id, &mut rng).is_err());
    assert!(generate_identity(5, 3, id, &mut rng).is_err());
    assert!(ShamirShare::from_hex("").is_err());
    assert!(ShamirShare::from_hex("not-valid-hex!").is_err());
    assert!(ShamirShare::from_hex("00aabb").is_err());
    assert!(verify_shares(&[], id).is_err());
}
