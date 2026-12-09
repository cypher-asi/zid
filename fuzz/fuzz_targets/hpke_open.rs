//! `MachineKeyPair::open`, `decapsulate` and `receive_export` on any
//! bytes, with a fixed recipient key.
//!
//! None may panic. An envelope that opens must give a plaintext 16 bytes
//! (the AES-256-GCM tag) shorter than its ciphertext. Decapsulation has
//! no failure for a well-formed bundle (ML-KEM rejects implicitly), so it
//! must succeed, and give the same secret both times.

#![no_main]

use libfuzzer_sys::fuzz_target;
use zid::{EncapBundle, SealedEnvelope, AES_256_GCM_TAG_LEN};
use zid_fuzz::{fixture, AAD, CONTEXT};

fuzz_target!(|data: &[u8]| {
    let recipient = &fixture().recipient;

    if let Ok(envelope) = SealedEnvelope::from_bytes(data) {
        if let Ok(plaintext) = recipient.open(CONTEXT, AAD, &envelope) {
            assert_eq!(
                plaintext.len() + AES_256_GCM_TAG_LEN,
                envelope.ciphertext().len()
            );
        }
    }

    if let Ok(bundle) = EncapBundle::from_bytes(data) {
        let first = recipient.decapsulate(&bundle).expect("implicit rejection");
        let second = recipient.decapsulate(&bundle).expect("implicit rejection");
        assert_eq!(first.expose_raw(), second.expose_raw());
        let exported = recipient
            .receive_export::<32>(&bundle, CONTEXT, b"")
            .expect("an export of 32 bytes");
        let again = recipient
            .receive_export::<32>(&bundle, CONTEXT, b"")
            .expect("an export of 32 bytes");
        assert_eq!(*exported, *again);
    }
});
