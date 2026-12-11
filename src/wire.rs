//! Encoding helpers for the version 3 formats: fingerprint inputs, the
//! [`MachinePublicKey`](crate::MachinePublicKey) version 2 encoding and the
//! [`MachineCertificate`](crate::MachineCertificate).
//!
//! The rules these formats share (proposal 11, and review note N1):
//!
//! - an algorithm or version byte comes before each key;
//! - a field whose length depends on an algorithm or a version is written
//!   as `lp(x)`: its length as a u32 big-endian, then the bytes;
//! - fixed-width ids and integers have no length prefix, and integers are
//!   big-endian.
//!
//! [`Reader`] decodes these layouts without panicking or indexing into
//! outside data: every read returns an error when the input runs short.

use crate::error::CryptoError;

/// `len` as a u32 big-endian.
///
/// Saturates at `u32::MAX`. Every field ZID writes is a key, a fingerprint
/// or a signature of at most a few KiB, so the bound is never reached; a
/// field that long could not be stored in these formats anyway.
pub(crate) fn len_prefix(len: usize) -> [u8; 4] {
    u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes()
}

/// Append `lp(bytes)` to `out`.
pub(crate) fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&len_prefix(bytes.len()));
    out.extend_from_slice(bytes);
}

/// A strict reader over an encoded value.
///
/// Callers check the exact total length first and report it as
/// [`CryptoError::InvalidLength`]; a reader error after that means the
/// layout inside is wrong, reported as [`CryptoError::InvalidEncoding`]
/// with the name given to [`Reader::new`].
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
    what: &'static str,
}

impl<'a> Reader<'a> {
    /// Read `bytes`, naming them `what` in errors.
    pub(crate) fn new(bytes: &'a [u8], what: &'static str) -> Self {
        Self { rest: bytes, what }
    }

    fn malformed(&self) -> CryptoError {
        CryptoError::InvalidEncoding(self.what)
    }

    /// The next `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], CryptoError> {
        let (head, tail) = self
            .rest
            .split_at_checked(n)
            .ok_or_else(|| self.malformed())?;
        self.rest = tail;
        Ok(head)
    }

    /// The next byte.
    pub(crate) fn byte(&mut self) -> Result<u8, CryptoError> {
        let [b] = self.array::<1>()?;
        Ok(b)
    }

    /// The next `N` bytes as an array.
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        let bytes = self.take(N)?;
        bytes.try_into().map_err(|_| self.malformed())
    }

    /// The next `lp(x)` field, whose length must be `expected`.
    pub(crate) fn field(&mut self, expected: usize) -> Result<&'a [u8], CryptoError> {
        let len = u32::from_be_bytes(self.array()?);
        if usize::try_from(len).ok() != Some(expected) {
            return Err(self.malformed());
        }
        self.take(expected)
    }

    /// Fail unless every byte was read.
    pub(crate) fn finish(self) -> Result<(), CryptoError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(self.malformed())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_field_prefixes_big_endian_length() {
        let mut out = vec![9];
        push_field(&mut out, b"abc");
        assert_eq!(out, [9, 0, 0, 0, 3, b'a', b'b', b'c']);
        assert_eq!(len_prefix(0x0102_0304), [1, 2, 3, 4]);
    }

    #[test]
    fn reader_reads_every_kind_of_field() {
        let mut bytes = vec![7];
        push_field(&mut bytes, b"key");
        bytes.extend_from_slice(&0xA1B2u16.to_be_bytes());
        let mut r = Reader::new(&bytes, "test");
        assert_eq!(r.byte().unwrap(), 7);
        assert_eq!(r.field(3).unwrap(), b"key");
        assert_eq!(r.array::<2>().unwrap(), [0xA1, 0xB2]);
        assert!(r.finish().is_ok());
    }

    #[test]
    fn reader_refuses_short_input_wrong_lengths_and_leftovers() {
        assert!(Reader::new(&[], "t").byte().is_err());
        assert!(Reader::new(&[1, 2], "t").array::<3>().is_err());

        let mut bytes = Vec::new();
        push_field(&mut bytes, b"key");
        assert!(matches!(
            Reader::new(&bytes, "t").field(4),
            Err(CryptoError::InvalidEncoding("t"))
        ));
        assert!(Reader::new(&bytes[..6], "t").field(3).is_err());

        let mut r = Reader::new(&[1, 2], "t");
        r.byte().unwrap();
        assert!(r.finish().is_err());
    }
}
