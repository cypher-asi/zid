//! Seal, encode, decode and open, plain and signed, with a context,
//! associated data and plaintext taken from the input.
//!
//! What was sealed must open to the same plaintext. An empty context must
//! be refused. Nothing may open after one bit of the encoding is flipped,
//! or under another context or other associated data.

#![no_main]

use libfuzzer_sys::fuzz_target;
use zid::{CryptoError, SealedEnvelope, SignedEnvelope};
use zid_fuzz::{fixture, Input};

/// Flip one bit of `encoded`, chosen by `position` and `bit`.
fn flip(encoded: &[u8], position: u64, bit: u8) -> Vec<u8> {
    let mut changed = encoded.to_vec();
    let index = (position % changed.len() as u64) as usize;
    changed[index] ^= 1 << (bit % 8);
    changed
}

fuzz_target!(|data: &[u8]| {
    let fixture = fixture();
    let mut input = Input(data);
    let signed = input.byte() & 1 == 1;
    let position = input.u64();
    let bit = input.byte();
    let context_len = usize::from(input.byte() % 48);
    let aad_len = usize::from(input.byte() % 48);
    let context = input.bytes(context_len);
    let aad = input.bytes(aad_len);
    let plaintext = input.rest();
    let other_context = [context, b"!"].concat();
    let other_aad = [aad, b"!"].concat();

    if signed {
        let sealed = fixture
            .sender
            .seal_signed(&fixture.recipient_public, context, aad, plaintext);
        if context.is_empty() {
            assert!(matches!(sealed, Err(CryptoError::InvalidKeyDerivation(_))));
            return;
        }
        let encoded = sealed.expect("seal_signed").to_bytes();
        let open = |bytes: &[u8], context: &[u8], aad: &[u8]| {
            let envelope = SignedEnvelope::from_bytes(bytes)?;
            fixture
                .recipient
                .open_signed(&fixture.sender_public, context, aad, &envelope)
        };
        let opened = open(&encoded, context, aad).expect("open_signed");
        assert_eq!(opened.plaintext.as_slice(), plaintext);
        assert_eq!(opened.message_id, encoded[1..17]);
        assert!(open(&flip(&encoded, position, bit), context, aad).is_err());
        assert!(open(&encoded, &other_context, aad).is_err());
        assert!(open(&encoded, context, &other_aad).is_err());
    } else {
        let sealed = fixture.recipient_public.seal(context, aad, plaintext);
        if context.is_empty() {
            assert!(matches!(sealed, Err(CryptoError::InvalidKeyDerivation(_))));
            return;
        }
        let encoded = sealed.expect("seal").to_bytes();
        let open = |bytes: &[u8], context: &[u8], aad: &[u8]| {
            let envelope = SealedEnvelope::from_bytes(bytes)?;
            fixture.recipient.open(context, aad, &envelope)
        };
        let opened = open(&encoded, context, aad).expect("open");
        assert_eq!(opened.as_slice(), plaintext);
        assert!(open(&flip(&encoded, position, bit), context, aad).is_err());
        assert!(open(&encoded, &other_context, aad).is_err());
        assert!(open(&encoded, context, &other_aad).is_err());
    }
});
