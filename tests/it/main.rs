//! Integration tests for zid.

use zid::{IdentityId, MachineId, MachineKeyCapabilities};

mod compat;
mod derivation;
#[cfg(feature = "did")]
mod dids;
mod encapsulation;
mod encodings;
#[cfg(feature = "shamir")]
mod shares;
mod signatures;

/// Identity id shared by the derivation tests and the known-answer vectors.
pub(crate) const IDENTITY: IdentityId = IdentityId::new([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
]);

/// Machine id shared by the derivation tests and the known-answer vectors.
pub(crate) const MACHINE: MachineId = MachineId::new([
    0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0,
]);

pub(crate) fn sign_encrypt() -> MachineKeyCapabilities {
    MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT
}
