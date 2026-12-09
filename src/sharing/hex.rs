//! Hexadecimal encoding of shares, without tables or data-dependent
//! branches.
//!
//! A share in hex is as secret as the share. A general-purpose hex crate
//! may look digits up in a table (an index that depends on the secret),
//! grow its output buffer while decoding (leaving parts of the share in
//! memory it has released) and quote the offending character in its error.
//! This codec does none of that:
//!
//! - **No table, no branch on a digit.** Each character is mapped by
//!   arithmetic on the whole byte; an invalid character sets a flag and
//!   decoding goes on to the end, so the position of a bad character does
//!   not show in how long decoding takes. Only the outcome (valid or not)
//!   and the input length, both of which the caller learns anyway, decide a
//!   branch.
//! - **No allocation while decoding.** The caller passes the output
//!   buffer, which it owns and zeroizes. Encoding writes into one string
//!   allocated at its final size inside a `Zeroizing`.
//! - **Errors carry no input.** [`HexError`] says only which rule was
//!   broken.
//!
//! As in `gf256`, constant time is a property of the source: the compiler
//! is free to choose other instructions. `docs/security-review-post-quantum.md`
//! records which builds were disassembled.
//!
//! Encoding is lowercase. Decoding accepts both cases, like the `hex`
//! crate that zid used through 0.7.0, and nothing else: no whitespace, no
//! prefix.

use zeroize::Zeroizing;

/// Why a string was not decoded. Carries nothing of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HexError {
    /// The text is not exactly two characters per output byte.
    Length,
    /// A character is not one of `0-9`, `a-f`, `A-F`.
    Character,
}

/// Encode `bytes` as lowercase hex in a string that is zeroized on drop.
pub(crate) fn encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &byte in bytes {
        out.push(char::from(encode_nibble(byte >> 4)));
        out.push(char::from(encode_nibble(byte & 0x0f)));
    }
    out
}

/// Decode `text` into `out`, which must be exactly half as long.
///
/// On error `out` holds partly decoded data: the caller must treat it as
/// secret and zeroize it, as it does on success.
pub(crate) fn decode(text: &[u8], out: &mut [u8]) -> Result<(), HexError> {
    if text.len() != out.len() * 2 {
        return Err(HexError::Length);
    }
    // Stays non-negative as long as every character was a hex digit.
    let mut invalid = 0i16;
    for (byte, pair) in out.iter_mut().zip(text.chunks_exact(2)) {
        let &[high, low] = pair else {
            return Err(HexError::Length);
        };
        let high = decode_nibble(high);
        let low = decode_nibble(low);
        invalid |= high | low;
        // The low byte; for a valid pair the high byte is zero.
        let [value, _] = ((high << 4) | low).to_le_bytes();
        *byte = value;
    }
    if invalid < 0 {
        return Err(HexError::Character);
    }
    Ok(())
}

/// The lowercase hex digit of `nibble` (0 to 15).
fn encode_nibble(nibble: u8) -> u8 {
    let n = i16::from(nibble);
    // `(9 - n) >> 8` is all ones when n > 9: add the gap from '9' to 'a'.
    let [digit, _] = (n + 0x30 + (((9 - n) >> 8) & 0x27)).to_le_bytes();
    digit
}

/// The value (0 to 15) of hex digit `c`, or -1 if `c` is not a hex digit.
///
/// For each of the three ranges, `(low - 1 - c) & (c - high - 1)` is
/// negative exactly when `low <= c <= high`; shifting right by 8 turns
/// that into all ones or zero, which then selects `c - low + base + 1`.
/// Starting from -1, at most one range adds its value. All operands stay
/// within `i16` for every `c` in `0..=255`.
fn decode_nibble(c: u8) -> i16 {
    let c = i16::from(c);
    let mut value = -1i16;
    // '0'..='9' are 0x30..=0x39 and map to 0..=9.
    value += (((0x2f - c) & (c - 0x3a)) >> 8) & (c - 0x2f);
    // 'A'..='F' are 0x41..=0x46 and map to 10..=15.
    value += (((0x40 - c) & (c - 0x47)) >> 8) & (c - 0x36);
    // 'a'..='f' are 0x61..=0x66 and map to 10..=15.
    value += (((0x60 - c) & (c - 0x67)) >> 8) & (c - 0x56);
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The definition, written with a table and branches.
    fn reference_value(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }

    #[test]
    fn decode_nibble_matches_the_definition_for_every_byte() {
        for c in 0..=u8::MAX {
            let expected = reference_value(c).map_or(-1, i16::from);
            assert_eq!(decode_nibble(c), expected, "byte {c:#04x}");
        }
    }

    #[test]
    fn encode_nibble_matches_the_definition_for_every_nibble() {
        for n in 0..16u8 {
            assert_eq!(encode_nibble(n), b"0123456789abcdef"[usize::from(n)]);
        }
    }

    #[test]
    fn every_byte_round_trips_in_both_cases() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        let text = encode(&bytes);
        assert_eq!(text.len(), 512);
        assert!(text.starts_with("000102030405060708090a0b0c0d0e0f10"));
        assert!(text.ends_with("fdfeff"));

        let mut back = [0u8; 256];
        decode(text.as_bytes(), &mut back).unwrap();
        assert_eq!(back.to_vec(), bytes);

        let mut back = [0u8; 256];
        decode(text.to_uppercase().as_bytes(), &mut back).unwrap();
        assert_eq!(back.to_vec(), bytes);
    }

    #[test]
    fn encode_allocates_exactly_once() {
        let text = encode(&[0xabu8; 38]);
        assert_eq!(text.len(), 76);
        assert_eq!(text.capacity(), 76);
    }

    #[test]
    fn every_invalid_character_is_refused_at_every_position() {
        let valid = *b"00ff";
        for position in 0..valid.len() {
            for c in 0..=u8::MAX {
                let mut text = valid;
                text[position] = c;
                let mut out = [0u8; 2];
                let result = decode(&text, &mut out);
                if reference_value(c).is_some() {
                    assert_eq!(result, Ok(()));
                } else {
                    assert_eq!(result, Err(HexError::Character), "byte {c:#04x}");
                }
            }
        }
    }

    #[test]
    fn length_must_match_the_output_exactly() {
        let mut out = [0u8; 2];
        for text in ["", "0", "00", "000", "00000", "000000"] {
            assert_eq!(decode(text.as_bytes(), &mut out), Err(HexError::Length));
        }
        assert_eq!(decode(b"0000", &mut out), Ok(()));
        assert_eq!(decode(b"", &mut []), Ok(()));
    }

    #[test]
    fn whitespace_and_prefixes_are_refused() {
        let mut out = [0u8; 2];
        for text in [" 0ff", "0ff ", "0x0f", "0f\n0", "0f 0"] {
            assert_eq!(
                decode(text.as_bytes(), &mut out),
                Err(HexError::Character),
                "{text:?}"
            );
        }
    }
}
