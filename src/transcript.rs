//! Unambiguous byte transcripts for signed or authenticated messages.
//!
//! A [`Transcript`] is a sequence of fields, each written as `lp(x)`: its
//! length as a u32 big-endian, then the bytes. The same rule ZID uses for
//! its own formats (see [`SharedSecret::derive_key`](crate::SharedSecret::derive_key)).
//! Two different field lists never encode to the same bytes, so a
//! signature or an AEAD over a transcript cannot be reinterpreted with
//! fields split differently.
//!
//! Put a protocol name and version in the first field and the purpose in
//! the next; sign the result under a [`SigningContext`](crate::SigningContext)
//! naming the same purpose, or pass it as HPKE `info` or `aad`.

use crate::error::CryptoError;

/// A length-prefixed list of fields (`lp(f1) ‖ lp(f2) ‖ …`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Transcript {
    bytes: Vec<u8>,
}

impl Transcript {
    /// An empty transcript.
    pub fn new() -> Self {
        Self::default()
    }

    /// A transcript of `fields`, in order.
    ///
    /// Fails like [`push`](Self::push).
    pub fn from_fields(fields: &[&[u8]]) -> Result<Self, CryptoError> {
        let mut transcript = Self::new();
        for field in fields {
            transcript.push(field)?;
        }
        Ok(transcript)
    }

    /// Append `field` behind its length.
    ///
    /// Fails with [`CryptoError::InvalidLength`] when the field is longer
    /// than `u32::MAX` bytes, which its length prefix cannot state.
    pub fn push(&mut self, field: &[u8]) -> Result<&mut Self, CryptoError> {
        let len = u32::try_from(field.len()).map_err(|_| CryptoError::InvalidLength {
            what: "transcript field",
            expected: u32::MAX as usize,
            got: field.len(),
        })?;
        self.bytes.reserve(4 + field.len());
        self.bytes.extend_from_slice(&len.to_be_bytes());
        self.bytes.extend_from_slice(field);
        Ok(self)
    }

    /// The encoded transcript.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The encoded transcript, by value.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl AsRef<[u8]> for Transcript {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_length_prefixed_big_endian() {
        let t = Transcript::from_fields(&[b"ab", b"", b"c"]).unwrap();
        assert_eq!(
            t.as_bytes(),
            [0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0, 0, 0, 0, 1, b'c']
        );
        assert_eq!(Transcript::new().as_bytes(), b"");
    }

    #[test]
    fn push_chains_and_matches_from_fields() {
        let mut t = Transcript::new();
        t.push(b"zero-auth/v1").unwrap().push(b"login").unwrap();
        assert_eq!(
            t,
            Transcript::from_fields(&[b"zero-auth/v1", b"login"]).unwrap()
        );
        assert_eq!(t.clone().into_bytes(), t.as_ref());
    }

    #[test]
    fn different_splits_encode_differently() {
        let joined = Transcript::from_fields(&[b"ab", b"c"]).unwrap();
        let split = Transcript::from_fields(&[b"a", b"bc"]).unwrap();
        assert_ne!(joined, split);
    }
}
