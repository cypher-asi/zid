//! `MachineKeyPair::open_signed` on any bytes, with a fixed sender and
//! recipient.
//!
//! It must not panic. Only an envelope the sender signed can open; the
//! fuzzer has the sender's public key only, so an input that opens and is
//! not one of the seed envelopes would be a forged ML-DSA-87 signature.
//! What is checked on success is the length of the plaintext.

#![no_main]

use libfuzzer_sys::fuzz_target;
use zid::SignedEnvelope;
use zid_fuzz::{fixture, AAD, CONTEXT};

/// `version ‖ message id (16) ‖ enc (1568) ‖ signature (1 + 4627) ‖ tag (16)`.
const OVERHEAD: usize = 1 + 16 + 1568 + 4628 + 16;

fuzz_target!(|data: &[u8]| {
    let fixture = fixture();
    let Ok(envelope) = SignedEnvelope::from_bytes(data) else {
        return;
    };
    if let Ok(opened) =
        fixture
            .recipient
            .open_signed(&fixture.sender_public, CONTEXT, AAD, &envelope)
    {
        assert_eq!(opened.plaintext.len() + OVERHEAD, data.len());
    }
    // The recipient's own key is not the sender's: this must never open.
    assert!(fixture
        .recipient
        .open_signed(&fixture.recipient_public, CONTEXT, AAD, &envelope)
        .is_err());
});
