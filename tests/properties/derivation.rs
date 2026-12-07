//! Derivation separation: every input of a derivation changes its output.

use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::{
    derive_identity_signing_key, derive_machine_keypair, IdentityId, MachineId,
    MachineKeyCapabilities, MachinePublicKey, NeuralKey,
};

use crate::{capabilities, config, distinct_pair, epoch, fail, id_bytes, root_key, Tier};

/// The inputs of one machine key derivation.
#[derive(Clone, Copy, Debug)]
struct MachineInputs {
    root: [u8; 32],
    identity: [u8; 16],
    machine: [u8; 16],
    epoch: u64,
}

impl MachineInputs {
    fn public_key(self) -> Result<MachinePublicKey, TestCaseError> {
        let nk = NeuralKey::from_bytes(&self.root);
        let pair = derive_machine_keypair(
            &nk,
            IdentityId::new(self.identity),
            MachineId::new(self.machine),
            self.epoch,
            MachineKeyCapabilities::FULL_DEVICE,
        )
        .map_err(fail)?;
        Ok(pair.public_key())
    }
}

fn machine_inputs() -> impl Strategy<Value = MachineInputs> {
    (root_key(), id_bytes(), id_bytes(), epoch()).prop_map(|(root, identity, machine, epoch)| {
        MachineInputs {
            root,
            identity,
            machine,
            epoch,
        }
    })
}

fn identity_fingerprint(
    root: [u8; 32],
    identity: [u8; 16],
) -> Result<zid::Fingerprint, TestCaseError> {
    let nk = NeuralKey::from_bytes(&root);
    let key = derive_identity_signing_key(&nk, IdentityId::new(identity)).map_err(fail)?;
    Ok(key.fingerprint())
}

/// Two machine public keys share neither key nor fingerprint.
fn assert_machine_keys_differ(
    a: &MachinePublicKey,
    b: &MachinePublicKey,
) -> Result<(), TestCaseError> {
    prop_assert_ne!(a.ml_dsa_bytes(), b.ml_dsa_bytes(), "ML-DSA keys are equal");
    prop_assert_ne!(a.ml_kem_bytes(), b.ml_kem_bytes(), "ML-KEM keys are equal");
    prop_assert_ne!(a.fingerprint(), b.fingerprint(), "fingerprints are equal");
    Ok(())
}

proptest! {
    #![proptest_config(config(Tier::Keys))]

    #[test]
    fn identity_derivation_is_deterministic_and_matches_testkit(
        root in root_key(),
        identity in id_bytes(),
    ) {
        let id = IdentityId::new(identity);
        let nk = NeuralKey::from_bytes(&root);
        let first = derive_identity_signing_key(&nk, id).map_err(fail)?.verifying_key();
        let second = derive_identity_signing_key(&nk, id).map_err(fail)?.verifying_key();
        let testkit = derive_identity_signing_key_from_seed(&root, id)
            .map_err(fail)?
            .verifying_key();
        prop_assert_eq!(&first, &second);
        prop_assert_eq!(&first, &testkit);
    }

    #[test]
    fn distinct_root_keys_give_distinct_identity_fingerprints(
        (root_a, root_b) in distinct_pair(root_key()),
        identity in id_bytes(),
    ) {
        prop_assert_ne!(identity_fingerprint(root_a, identity)?, identity_fingerprint(root_b, identity)?);
    }

    #[test]
    fn distinct_identity_ids_give_distinct_identity_fingerprints(
        root in root_key(),
        (id_a, id_b) in distinct_pair(id_bytes()),
    ) {
        prop_assert_ne!(identity_fingerprint(root, id_a)?, identity_fingerprint(root, id_b)?);
    }

    #[test]
    fn machine_derivation_is_deterministic_and_matches_testkit(
        inputs in machine_inputs(),
        caps in capabilities(),
    ) {
        let nk = NeuralKey::from_bytes(&inputs.root);
        let identity = IdentityId::new(inputs.identity);
        let machine = MachineId::new(inputs.machine);
        let first = derive_machine_keypair(&nk, identity, machine, inputs.epoch, caps)
            .map_err(fail)?
            .public_key();
        let second = derive_machine_keypair(&nk, identity, machine, inputs.epoch, caps)
            .map_err(fail)?
            .public_key();
        let testkit =
            derive_machine_keypair_from_seed(&inputs.root, identity, machine, inputs.epoch, caps)
                .map_err(fail)?
                .public_key();
        prop_assert_eq!(&first, &second);
        prop_assert_eq!(&first, &testkit);
    }

    #[test]
    fn distinct_root_keys_give_distinct_machine_keys(
        inputs in machine_inputs(),
        (root_a, root_b) in distinct_pair(root_key()),
    ) {
        let a = MachineInputs { root: root_a, ..inputs }.public_key()?;
        let b = MachineInputs { root: root_b, ..inputs }.public_key()?;
        assert_machine_keys_differ(&a, &b)?;
    }

    #[test]
    fn distinct_identity_ids_give_distinct_machine_keys(
        inputs in machine_inputs(),
        (id_a, id_b) in distinct_pair(id_bytes()),
    ) {
        let a = MachineInputs { identity: id_a, ..inputs }.public_key()?;
        let b = MachineInputs { identity: id_b, ..inputs }.public_key()?;
        assert_machine_keys_differ(&a, &b)?;
    }

    #[test]
    fn distinct_machine_ids_give_distinct_machine_keys(
        inputs in machine_inputs(),
        (machine_a, machine_b) in distinct_pair(id_bytes()),
    ) {
        let a = MachineInputs { machine: machine_a, ..inputs }.public_key()?;
        let b = MachineInputs { machine: machine_b, ..inputs }.public_key()?;
        assert_machine_keys_differ(&a, &b)?;
    }

    #[test]
    fn distinct_epochs_give_distinct_machine_keys(
        inputs in machine_inputs(),
        (epoch_a, epoch_b) in distinct_pair(epoch()),
    ) {
        let a = MachineInputs { epoch: epoch_a, ..inputs }.public_key()?;
        let b = MachineInputs { epoch: epoch_b, ..inputs }.public_key()?;
        assert_machine_keys_differ(&a, &b)?;
    }

    /// The identity id and the machine id are separate fields of the KDF
    /// input: exchanging them is a different machine.
    #[test]
    fn swapped_identity_and_machine_ids_give_distinct_machine_keys(
        inputs in machine_inputs(),
        (id_a, id_b) in distinct_pair(id_bytes()),
    ) {
        let a = MachineInputs { identity: id_a, machine: id_b, ..inputs }.public_key()?;
        let b = MachineInputs { identity: id_b, machine: id_a, ..inputs }.public_key()?;
        assert_machine_keys_differ(&a, &b)?;
    }

    /// Role separation: the identity key and a machine key derived from the
    /// same root key and identity id are different keys.
    #[test]
    fn identity_fingerprint_differs_from_machine_fingerprint(inputs in machine_inputs()) {
        let machine = inputs.public_key()?;
        let identity = identity_fingerprint(inputs.root, inputs.identity)?;
        prop_assert_ne!(machine.fingerprint(), identity);
    }

    /// Capabilities are policy, not key material: they change neither the
    /// keys, nor the encoding, nor the fingerprint (proposal 11 moves them into a
    /// certificate). The key pair reports back the capabilities and epoch
    /// it was derived with.
    #[test]
    fn capabilities_do_not_change_key_material(
        inputs in machine_inputs(),
        (caps_a, caps_b) in distinct_pair(capabilities()),
    ) {
        let nk = NeuralKey::from_bytes(&inputs.root);
        let identity = IdentityId::new(inputs.identity);
        let machine = MachineId::new(inputs.machine);
        let pair_a = derive_machine_keypair(&nk, identity, machine, inputs.epoch, caps_a)
            .map_err(fail)?;
        let pair_b = derive_machine_keypair(&nk, identity, machine, inputs.epoch, caps_b)
            .map_err(fail)?;
        let (a, b) = (pair_a.public_key(), pair_b.public_key());
        prop_assert_eq!(a.ml_dsa_bytes(), b.ml_dsa_bytes());
        prop_assert_eq!(a.ml_kem_bytes(), b.ml_kem_bytes());
        prop_assert_eq!(a.to_bytes(), b.to_bytes());
        prop_assert_eq!(a.fingerprint(), b.fingerprint());
        prop_assert_eq!(a.fingerprint(), b.fingerprint());
        prop_assert_eq!(pair_a.capabilities(), caps_a);
        prop_assert_eq!(pair_b.capabilities(), caps_b);
        prop_assert_eq!(pair_a.epoch(), inputs.epoch);
        prop_assert_eq!(pair_b.epoch(), inputs.epoch);
    }
}
