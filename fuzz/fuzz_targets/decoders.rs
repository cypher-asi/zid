//! Every strict decoder of zid on the same input.
//!
//! No decoder may panic, whatever the bytes. One that accepts must give
//! the same bytes back when the value is encoded again: zid's encodings
//! have one form per value, so a decoder that accepts a second form (a
//! padded length, an unknown bit, trailing bytes) fails here.

#![no_main]

use libfuzzer_sys::fuzz_target;
use zid::{
    EncapBundle, Fingerprint, IdentityVerifyingKey, MachineCertificate, MachinePublicKey,
    SealedEnvelope, ShamirShare, Signature, SignedEnvelope,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = Fingerprint::from_bytes(data) {
        assert_eq!(value.as_bytes(), data, "Fingerprint");
    }
    if let Ok(value) = IdentityVerifyingKey::from_bytes(data) {
        assert_eq!(value.to_bytes(), data, "IdentityVerifyingKey");
    }
    if let Ok(value) = MachinePublicKey::from_bytes(data) {
        assert_eq!(value.to_bytes(), data, "MachinePublicKey");
    }
    if let Ok(value) = MachineCertificate::from_bytes(data) {
        assert_eq!(value.to_bytes(), data, "MachineCertificate");
    }
    if let Ok(value) = Signature::from_bytes(data) {
        assert_eq!(value.to_bytes(), data, "Signature");
    }
    if let Ok(value) = EncapBundle::from_bytes(data) {
        assert_eq!(value.to_bytes(), data, "EncapBundle");
    }
    if let Ok(value) = SealedEnvelope::from_bytes(data) {
        assert_eq!(value.to_bytes(), data, "SealedEnvelope");
    }
    if let Ok(value) = SignedEnvelope::from_bytes(data) {
        assert_eq!(value.to_bytes(), data, "SignedEnvelope");
    }
    if let Ok(value) = ShamirShare::from_bytes(data) {
        assert_eq!(value.to_bytes().as_slice(), data, "ShamirShare");
    }
});
