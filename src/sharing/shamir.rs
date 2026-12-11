//! Shamir secret sharing: split a 32-byte secret into threshold shares.
//!
//! The arithmetic is ZID's own, over GF(2^8) (see `super::gf256`); it
//! replaced the `shamir-vault` crate. Invariants:
//!
//! - **Constant time on secrets.** Secret bytes (the secret, the polynomial
//!   coefficients and the share values) only go through `gf256::mul` and
//!   xor. Branches and loop bounds depend on public values only: the share
//!   count, the threshold and the x-coordinates.
//! - **Random coefficients from the OS.** [`split`] fills the polynomial
//!   coefficients with `getrandom`, the same source as the root key, so no
//!   caller RNG can make them predictable (proposal 8). A failing OS RNG is
//!   [`CryptoError::RandomnessUnavailable`].
//! - **Zeroized.** The coefficients and the rebuilt secret live in
//!   `Zeroizing` buffers, and shares are zeroized on drop, on every path
//!   including errors. `combine` reads share values in place. Shares are
//!   not `Clone`, and [`ShamirShare::to_hex`] returns a zeroizing string,
//!   so every copy of a share is one the caller made on purpose.
//! - **No panics on outside data.** Decoding and combining return
//!   `CryptoError`.
//! - **x = 0 is never a share.** The secret is the polynomial's value at 0,
//!   so a share at x = 0 would choose the recovered secret on its own.
//!   Decoding refuses it, and so does `combine`.
//!
//! One encoding, 38 bytes: `0x01 ‖ x ‖ y (32) ‖ checksum (4)`. The
//! checksum is the first 4 bytes of
//! `SHA-512("zid:shamir-share:v1" ‖ 0x01 ‖ x ‖ y)`. It catches mistyped or
//! damaged shares, not deliberate changes: whoever alters a share can
//! recompute it. The 34-byte shares of ZID 0.4.0 (`index ‖ y ‖ x`, no
//! checksum) are refused since 0.9.0.

use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::gf256;
use super::hex::{self, HexError};
use crate::error::CryptoError;

/// Bytes in the shared secret, and in each share's value.
const SECRET_LEN: usize = 32;
/// The version byte that starts a share.
const VERSION_1: u8 = 1;
/// Bytes of truncated SHA-512 at the end of a share.
const CHECKSUM_LEN: usize = 4;
/// `version ‖ x ‖ y ‖ checksum`.
const SHARE_LEN: usize = 2 + SECRET_LEN + CHECKSUM_LEN;
/// Hex characters of a share.
const HEX_SHARE_LEN: usize = 2 * SHARE_LEN;
/// Domain separation for the share checksum.
const CHECKSUM_DOMAIN: &[u8] = b"zid:shamir-share:v1";
/// One share alone must never recover the secret.
const MIN_THRESHOLD: usize = 2;
/// The non-zero elements of GF(2^8).
const MAX_SHARES: usize = 255;

/// Opaque Shamir share with a 1-based index. Hex-serializable for UI display.
/// The share data is zeroized on drop.
///
/// Not `Clone`: to copy a share, encode and decode it
/// (`ShamirShare::from_bytes(&share.to_bytes())`), which keeps every copy
/// in a zeroizing buffer.
///
/// Shares made by [`split`] are numbered 1, 2, 3… and the number is the
/// share's x-coordinate.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ShamirShare {
    x: u8,
    y: [u8; SECRET_LEN],
}

impl ShamirShare {
    /// The 1-based share index, which is the share's x-coordinate.
    pub fn index(&self) -> u8 {
        self.x
    }

    /// Encode this share as its 38 raw bytes,
    /// `0x01 ‖ x ‖ y (32) ‖ checksum (4)`.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut raw = Zeroizing::new(Vec::with_capacity(SHARE_LEN));
        raw.push(VERSION_1);
        raw.push(self.x);
        raw.extend_from_slice(&self.y);
        raw.extend_from_slice(&checksum(self.x, &self.y));
        raw
    }

    /// Encode this share as a hex string of [`to_bytes`](Self::to_bytes),
    /// in a buffer that is zeroized on drop.
    pub fn to_hex(&self) -> Zeroizing<String> {
        hex::encode(self.to_bytes().as_slice())
    }

    /// Decode a share from raw bytes produced by [`to_bytes`](Self::to_bytes).
    ///
    /// Accepts exactly 38 bytes. Refuses any other length (the 34-byte
    /// shares of ZID 0.4.0 included), an x-coordinate of 0, an unknown
    /// version and a wrong checksum.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SHARE_LEN {
            return Err(recovery_error(format!(
                "share must be {SHARE_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let (&version, rest) = bytes.split_first().ok_or_else(|| length_error(bytes))?;
        if version != VERSION_1 {
            return Err(recovery_error(format!("unknown share version {version}")));
        }
        let (&x, rest) = rest.split_first().ok_or_else(|| length_error(bytes))?;
        let (y, stored) = rest
            .split_first_chunk::<SECRET_LEN>()
            .ok_or_else(|| length_error(bytes))?;
        let share = Self { x, y: *y };
        if !bool::from(checksum(share.x, &share.y).ct_eq(stored)) {
            return Err(recovery_error(
                "share checksum does not match: the share is mistyped or damaged".into(),
            ));
        }
        share.require_non_zero_x()?;
        Ok(share)
    }

    /// Decode a share from a hex string produced by [`to_hex`](Self::to_hex).
    ///
    /// Accepts exactly 76 hex characters, in either case, with no
    /// whitespace or prefix. The share is decoded into one fixed buffer
    /// that is zeroized on every path, without tables or branches on the
    /// digits, and no error quotes the input.
    pub fn from_hex(h: &str) -> Result<Self, CryptoError> {
        if h.len() != HEX_SHARE_LEN {
            return Err(recovery_error(format!(
                "share must be {HEX_SHARE_LEN} hex characters, got {}",
                h.len()
            )));
        }
        let mut raw = Zeroizing::new([0u8; SHARE_LEN]);
        hex::decode(h.as_bytes(), raw.as_mut_slice()).map_err(|e| {
            recovery_error(match e {
                HexError::Length => "share has the wrong number of hex characters".into(),
                HexError::Character => "share has a character that is not a hex digit".into(),
            })
        })?;
        Self::from_bytes(raw.as_slice())
    }

    /// The share at `x` with value `y`, as `split` would make it. Refuses
    /// x = 0. For the `testkit` feature and the unit tests, which need
    /// shares with chosen values.
    #[cfg(any(test, feature = "testkit"))]
    pub(crate) fn from_point(x: u8, y: &[u8; SECRET_LEN]) -> Result<Self, CryptoError> {
        let share = Self { x, y: *y };
        share.require_non_zero_x()?;
        Ok(share)
    }

    fn require_non_zero_x(&self) -> Result<(), CryptoError> {
        if self.x == 0 {
            return Err(recovery_error("share x-coordinate must not be 0".into()));
        }
        Ok(())
    }
}

impl core::fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShamirShare")
            .field("index", &self.x)
            .finish_non_exhaustive()
    }
}
/// Split a 32-byte secret into `total` shares with `threshold` required for reconstruction.
///
/// Requires `2 <= threshold <= total <= 255`. The shares are numbered 1 to
/// `total`, and share `i` is the polynomial's value at x = `i`. The
/// `threshold - 1` random coefficients per secret byte come from the OS RNG
/// (`getrandom`).
///
/// Fails with [`CryptoError::ShamirSplitFailed`] for bad parameters and
/// [`CryptoError::RandomnessUnavailable`] when the OS RNG fails.
pub fn split(
    secret: &[u8; 32],
    total: usize,
    threshold: usize,
) -> Result<Vec<ShamirShare>, CryptoError> {
    split_with(secret, total, threshold, |coefficients| {
        getrandom::fill(coefficients).map_err(|e| CryptoError::RandomnessUnavailable(e.to_string()))
    })
}

/// [`split`] with the coefficients written by `fill`, which receives the
/// zeroizing coefficient buffer only after the parameters were checked.
/// The one place that evaluates the polynomials; `fill` decides where the
/// randomness comes from (the OS for [`split`], a seed for the `testkit`
/// split and the unit tests).
pub(crate) fn split_with(
    secret: &[u8; 32],
    total: usize,
    threshold: usize,
    fill: impl FnOnce(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<Vec<ShamirShare>, CryptoError> {
    if threshold < MIN_THRESHOLD {
        return Err(split_error(format!(
            "threshold ({threshold}) must be at least {MIN_THRESHOLD}"
        )));
    }
    if threshold > total {
        return Err(split_error(format!(
            "threshold ({threshold}) must be <= total ({total})"
        )));
    }
    let last_x = u8::try_from(total)
        .map_err(|_| split_error(format!("total ({total}) must be <= {MAX_SHARES}")))?;

    // Coefficient of degree k for every secret byte, in block k - 1.
    let mut coefficients = Zeroizing::new(vec![0u8; SECRET_LEN * (threshold - 1)]);
    fill(&mut coefficients)?;

    Ok((1..=last_x)
        .map(|x| {
            let mut share = ShamirShare {
                x,
                y: [0u8; SECRET_LEN],
            };
            evaluate(secret, &coefficients, x, &mut share.y);
            share
        })
        .collect())
}

/// Combine threshold-or-more shares back into a 32-byte secret.
///
/// Requires at least two shares with distinct, non-zero x-coordinates.
/// Fewer than `threshold` shares give a wrong secret, not an error: shares
/// do not record their threshold.
pub fn combine(shares: &[ShamirShare]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    check_combinable(shares)?;
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    for (i, share) in shares.iter().enumerate() {
        let basis = lagrange_basis_at_zero(shares, i, share.x);
        for (byte, &y) in secret.iter_mut().zip(share.y.iter()) {
            *byte ^= gf256::mul(y, basis);
        }
    }
    Ok(secret)
}

/// Write the value at `x` of the polynomials with constant terms `secret`
/// and higher coefficients `coefficients` (one 32-byte block per degree,
/// lowest first) into `y`, by Horner's rule.
fn evaluate(secret: &[u8; SECRET_LEN], coefficients: &[u8], x: u8, y: &mut [u8; SECRET_LEN]) {
    y.fill(0);
    // `split` passes whole blocks, so the remainder is empty.
    let (blocks, _) = coefficients.as_chunks::<SECRET_LEN>();
    for block in blocks.iter().rev() {
        for (value, &coefficient) in y.iter_mut().zip(block) {
            *value = gf256::mul(*value, x) ^ coefficient;
        }
    }
    for (value, &constant) in y.iter_mut().zip(secret) {
        *value = gf256::mul(*value, x) ^ constant;
    }
}

/// Refuse share sets that cannot be interpolated at 0. Positions in the
/// errors are 1-based places in `shares`, not share indices.
fn check_combinable(shares: &[ShamirShare]) -> Result<(), CryptoError> {
    if shares.len() < MIN_THRESHOLD {
        return Err(recovery_error(format!(
            "at least {MIN_THRESHOLD} shares are required, got {}",
            shares.len()
        )));
    }
    if shares.len() > MAX_SHARES {
        return Err(recovery_error(format!(
            "at most {MAX_SHARES} shares can be combined, got {}",
            shares.len()
        )));
    }
    for (i, share) in shares.iter().enumerate() {
        let position = i + 1;
        if share.x == 0 {
            return Err(recovery_error(format!(
                "share {position} has x-coordinate 0"
            )));
        }
        if let Some(earlier) = shares.iter().take(i).position(|other| other.x == share.x) {
            return Err(recovery_error(format!(
                "shares {} and {position} have the same x-coordinate",
                earlier + 1
            )));
        }
    }
    Ok(())
}

/// The Lagrange basis polynomial of share `i` at 0:
/// the product over the other shares `j` of `x_j / (x_i + x_j)`.
/// Uses only the public x-coordinates; `check_combinable` has made the
/// denominators non-zero.
fn lagrange_basis_at_zero(shares: &[ShamirShare], i: usize, x_i: u8) -> u8 {
    let mut numerator = 1u8;
    let mut denominator = 1u8;
    for (j, other) in shares.iter().enumerate() {
        if j != i {
            numerator = gf256::mul(numerator, other.x);
            denominator = gf256::mul(denominator, x_i ^ other.x);
        }
    }
    gf256::mul(numerator, gf256::inv(denominator))
}

/// The version 1 checksum of a share at `x` with value `y`.
fn checksum(x: u8, y: &[u8; SECRET_LEN]) -> [u8; CHECKSUM_LEN] {
    let mut digest = Sha512::new()
        .chain_update(CHECKSUM_DOMAIN)
        .chain_update([VERSION_1, x])
        .chain_update(y)
        .finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    for (byte, &digest_byte) in out.iter_mut().zip(digest.iter()) {
        *byte = digest_byte;
    }
    digest.as_mut_slice().zeroize();
    out
}

fn split_error(detail: String) -> CryptoError {
    CryptoError::ShamirSplitFailed(detail)
}

fn recovery_error(detail: String) -> CryptoError {
    CryptoError::ShamirRecoveryFailed(detail)
}

fn length_error(bytes: &[u8]) -> CryptoError {
    recovery_error(format!("share has the wrong length: {} bytes", bytes.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fills with SplitMix64 from a fixed seed: a deterministic stand-in
    /// for the OS RNG, so the tests need no RNG crate.
    fn test_fill(seed: u64) -> impl FnOnce(&mut [u8]) -> Result<(), CryptoError> {
        move |dest| {
            let mut state = seed;
            for chunk in dest.chunks_mut(8) {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                let bytes = (z ^ (z >> 31)).to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    /// A deterministic split for the tests.
    fn test_split(
        secret: &[u8; 32],
        total: usize,
        threshold: usize,
    ) -> Result<Vec<ShamirShare>, CryptoError> {
        split_with(secret, total, threshold, test_fill(7))
    }

    /// A copy made the way callers must make one: through the encoding.
    fn copy(share: &ShamirShare) -> ShamirShare {
        ShamirShare::from_bytes(&share.to_bytes()).unwrap()
    }

    fn secret() -> [u8; 32] {
        core::array::from_fn(|i| u8::try_from(i).unwrap().wrapping_mul(37) ^ 0xa5)
    }

    /// A share with any x, with a valid checksum.
    fn share_bytes(x: u8, y: &[u8; 32]) -> Vec<u8> {
        let mut raw = vec![VERSION_1, x];
        raw.extend_from_slice(y);
        raw.extend_from_slice(&checksum(x, y));
        raw
    }

    /// A ZID 0.4.0 share: `index ‖ y ‖ x`, no checksum.
    fn zid_0_4_0_bytes(index: u8, y: &[u8; 32], x: u8) -> Vec<u8> {
        let mut raw = vec![index];
        raw.extend_from_slice(y);
        raw.push(x);
        raw
    }

    #[test]
    fn split_and_combine_round_trip() {
        let secret = secret();
        let shares = test_split(&secret, 5, 3).unwrap();
        assert_eq!(shares.len(), 5);
        assert_eq!(*combine(&shares[0..3]).unwrap(), secret);
        assert_eq!(*combine(&shares[2..5]).unwrap(), secret);
        assert_eq!(*combine(&shares).unwrap(), secret);
        let reordered = [copy(&shares[4]), copy(&shares[0]), copy(&shares[2])];
        assert_eq!(*combine(&reordered).unwrap(), secret);
    }

    #[test]
    fn every_threshold_subset_of_255_shares_recovers() {
        let secret = secret();
        let shares = test_split(&secret, 255, 2).unwrap();
        assert_eq!(shares.len(), 255);
        for pair in shares.windows(2) {
            assert_eq!(*combine(pair).unwrap(), secret);
        }
        assert_eq!(*combine(&shares).unwrap(), secret);
    }

    #[test]
    fn below_threshold_gives_another_secret() {
        let secret = secret();
        let shares = test_split(&secret, 5, 3).unwrap();
        assert_ne!(*combine(&shares[..2]).unwrap(), secret);
    }

    #[test]
    fn split_numbers_shares_by_x() {
        let shares = test_split(&secret(), 4, 2).unwrap();
        for (i, share) in shares.iter().enumerate() {
            let number = u8::try_from(i + 1).unwrap();
            assert_eq!(share.index(), number);
            let raw = share.to_bytes();
            assert_eq!(raw.len(), SHARE_LEN);
            assert_eq!(raw[0], VERSION_1);
            assert_eq!(raw[1], number);
        }
    }

    #[test]
    fn split_rejects_bad_parameters() {
        let secret = secret();
        for (total, threshold) in [(5, 0), (5, 1), (3, 5), (256, 3), (0, 0), (1, 1)] {
            for result in [
                split(&secret, total, threshold),
                test_split(&secret, total, threshold),
            ] {
                assert!(
                    matches!(result, Err(CryptoError::ShamirSplitFailed(_))),
                    "total {total} threshold {threshold}"
                );
            }
        }
        assert_eq!(split(&secret, 255, 255).unwrap().len(), 255);
        assert_eq!(split(&secret, 2, 2).unwrap().len(), 2);
    }

    #[test]
    fn split_reports_rng_failure() {
        let failing = |_: &mut [u8]| Err(CryptoError::RandomnessUnavailable("test".into()));
        assert!(matches!(
            split_with(&secret(), 3, 2, failing),
            Err(CryptoError::RandomnessUnavailable(_))
        ));
    }

    /// The OS-RNG split recovers the secret, and two splits of the same
    /// secret differ (fresh coefficients each time).
    #[test]
    fn os_rng_split_recovers_and_is_fresh() {
        let secret = secret();
        let a = split(&secret, 3, 2).unwrap();
        let b = split(&secret, 3, 2).unwrap();
        assert_eq!(*combine(&a[..2]).unwrap(), secret);
        assert_eq!(*combine(&b[1..]).unwrap(), secret);
        assert_ne!(*a[0].to_bytes(), *b[0].to_bytes());
    }

    /// The fill sees exactly `threshold - 1` blocks of 32 bytes, and only
    /// after the parameters were accepted.
    #[test]
    fn fill_gets_one_block_per_coefficient() {
        let cases = [
            (5, 4, Some(3 * SECRET_LEN)),
            (2, 2, Some(SECRET_LEN)),
            (3, 5, None),
        ];
        for (total, threshold, expected) in cases {
            let mut seen = None;
            let result = split_with(&secret(), total, threshold, |c: &mut [u8]| {
                seen = Some(c.len());
                Ok(())
            });
            assert_eq!(result.is_ok(), expected.is_some());
            assert_eq!(seen, expected, "total {total} threshold {threshold}");
        }
    }

    #[test]
    fn combine_rejects_too_few_shares() {
        let shares = test_split(&secret(), 3, 2).unwrap();
        for subset in [&shares[..0], &shares[..1]] {
            assert!(matches!(
                combine(subset),
                Err(CryptoError::ShamirRecoveryFailed(_))
            ));
        }
    }

    #[test]
    fn combine_rejects_duplicate_x() {
        let shares = test_split(&secret(), 3, 2).unwrap();
        let duplicate = [copy(&shares[0]), copy(&shares[1]), copy(&shares[0])];
        assert!(combine(&duplicate).is_err());
    }

    #[test]
    fn share_bytes_and_hex_round_trip() {
        let shares = test_split(&[0xFFu8; 32], 3, 2).unwrap();
        for share in &shares {
            let raw = share.to_bytes();
            let decoded = ShamirShare::from_bytes(&raw).unwrap();
            assert_eq!(decoded.index(), share.index());
            assert_eq!(*decoded.to_bytes(), *raw);
            let from_hex = ShamirShare::from_hex(&share.to_hex()).unwrap();
            assert_eq!(*from_hex.to_bytes(), *raw);
        }
    }

    #[test]
    fn every_length_but_38_is_refused() {
        for len in (0..=64usize).filter(|&len| len != SHARE_LEN) {
            let raw = vec![1u8; len];
            assert!(ShamirShare::from_bytes(&raw).is_err(), "length {len}");
        }
    }

    /// The 34-byte shares of ZID 0.4.0 are refused since 0.9.0, in bytes
    /// and in hex, however valid they were.
    #[test]
    fn zid_0_4_0_shares_are_refused() {
        let raw = zid_0_4_0_bytes(1, &[0x5au8; 32], 1);
        let message = recovery_message(ShamirShare::from_bytes(&raw));
        assert_eq!(message, "share must be 38 bytes, got 34");
        let text = hex::encode(&raw);
        let message = recovery_message(ShamirShare::from_hex(&text));
        assert_eq!(message, "share must be 76 hex characters, got 68");
    }

    #[test]
    fn x_zero_is_refused() {
        let y = [0xa5u8; 32];
        assert!(ShamirShare::from_bytes(&share_bytes(1, &y)).is_ok());
        assert!(ShamirShare::from_bytes(&share_bytes(0, &y)).is_err());
        assert!(ShamirShare::from_point(0, &y).is_err());
    }

    /// `from_point` makes the share that decoding the same point makes.
    #[test]
    fn from_point_matches_the_encoding() {
        let y = [0x3cu8; 32];
        let share = ShamirShare::from_point(9, &y).unwrap();
        assert_eq!(*share.to_bytes(), share_bytes(9, &y));
        assert_eq!(share.index(), 9);
    }

    #[test]
    fn every_bit_flip_of_a_share_is_refused() {
        let shares = test_split(&secret(), 3, 2).unwrap();
        for share in &shares {
            let raw = share.to_bytes();
            for byte in 0..raw.len() {
                for bit in 0..8 {
                    let mut damaged = raw.to_vec();
                    damaged[byte] ^= 1 << bit;
                    assert!(
                        ShamirShare::from_bytes(&damaged).is_err(),
                        "byte {byte} bit {bit}"
                    );
                }
            }
        }
    }

    #[test]
    fn unknown_version_is_refused() {
        let mut raw = share_bytes(3, &[1u8; 32]);
        raw[0] = 2;
        assert!(ShamirShare::from_bytes(&raw).is_err());
    }

    #[test]
    fn from_hex_rejects_bad_input() {
        assert!(ShamirShare::from_hex("").is_err());
        assert!(ShamirShare::from_hex("zzzz").is_err());
        assert!(ShamirShare::from_hex("01").is_err());
        assert!(ShamirShare::from_hex("00ff").is_err());
    }

    fn recovery_message(result: Result<ShamirShare, CryptoError>) -> String {
        match result {
            Err(CryptoError::ShamirRecoveryFailed(message)) => message,
            other => panic!("expected a recovery error, got {other:?}"),
        }
    }

    #[test]
    fn from_hex_accepts_both_cases() {
        let shares = test_split(&secret(), 3, 2).unwrap();
        let text = shares[0].to_hex();
        assert_eq!(text.len(), HEX_SHARE_LEN);
        assert_eq!(*text, text.to_lowercase());
        let upper = ShamirShare::from_hex(&text.to_uppercase()).unwrap();
        assert_eq!(*upper.to_bytes(), *shares[0].to_bytes());
    }

    #[test]
    fn from_hex_refuses_every_other_length() {
        let text = "01".repeat(64);
        for len in (0..=128usize).filter(|&len| len != HEX_SHARE_LEN) {
            let message = recovery_message(ShamirShare::from_hex(&text[..len]));
            assert!(
                message.contains("hex characters"),
                "length {len}: {message}"
            );
        }
    }

    /// An error must not repeat any of the share: a bad character and the
    /// digits around it stay out of the message.
    #[test]
    fn from_hex_errors_do_not_quote_the_input() {
        let shares = test_split(&secret(), 3, 2).unwrap();
        let good = shares[1].to_hex();
        for (position, bad) in [(0usize, 'g'), (11, 'Z'), (40, ' '), (75, '!')] {
            let mut text = good.to_string();
            text.replace_range(position..=position, &bad.to_string());
            let message = recovery_message(ShamirShare::from_hex(&text));
            assert_eq!(message, "share has a character that is not a hex digit");
        }
        // Non-ASCII input of the right byte length is refused the same way.
        let multibyte = "é".repeat(HEX_SHARE_LEN / 2);
        assert_eq!(multibyte.len(), HEX_SHARE_LEN);
        let message = recovery_message(ShamirShare::from_hex(&multibyte));
        assert_eq!(message, "share has a character that is not a hex digit");
    }

    #[test]
    fn debug_does_not_show_share_value() {
        let share = ShamirShare::from_point(7, &[0xabu8; 32]).unwrap();
        let debug = format!("{share:?}");
        assert!(!debug.contains("171"), "{debug}");
        assert!(!debug.to_lowercase().contains("ab"), "{debug}");
    }
}
