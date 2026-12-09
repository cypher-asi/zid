//! Shamir secret sharing: split a 32-byte secret into threshold shares.
//!
//! The arithmetic is zid's own, over GF(2^8) (see `super::gf256`); it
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
//! Two encodings, told apart by their length:
//!
//! | Encoding | Layout | Bytes |
//! | --- | --- | --- |
//! | Version 1 (made by `split`) | `0x01 ‖ x ‖ y (32) ‖ checksum (4)` | 38 |
//! | Legacy (zid 0.4.0) | `index ‖ y (32) ‖ x` | 34 |
//!
//! The checksum is the first 4 bytes of
//! `SHA-512("zid:shamir-share:v1" ‖ 0x01 ‖ x ‖ y)`. It catches mistyped or
//! damaged shares, not deliberate changes: whoever alters a share can
//! recompute it. Legacy shares have no checksum. Their index byte is kept
//! only so they re-encode unchanged; the mathematics uses x, so a legacy
//! index identifies nothing.

use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::gf256;
use super::hex::{self, HexError};
use crate::error::CryptoError;

/// Bytes in the shared secret, and in each share's value.
const SECRET_LEN: usize = 32;
/// `index ‖ y ‖ x`.
const LEGACY_LEN: usize = 1 + SECRET_LEN + 1;
/// The version byte that starts a version 1 share.
const VERSION_1: u8 = 1;
/// Bytes of truncated SHA-512 at the end of a version 1 share.
const CHECKSUM_LEN: usize = 4;
/// `version ‖ x ‖ y ‖ checksum`.
const VERSION_1_LEN: usize = 2 + SECRET_LEN + CHECKSUM_LEN;
/// Hex characters of a version 1 share.
const HEX_VERSION_1_LEN: usize = 2 * VERSION_1_LEN;
/// Hex characters of a legacy share.
const HEX_LEGACY_LEN: usize = 2 * LEGACY_LEN;
/// Domain separation for the share checksum.
const CHECKSUM_DOMAIN: &[u8] = b"zid:shamir-share:v1";
/// One share alone must never recover the secret.
const MIN_THRESHOLD: usize = 2;
/// The non-zero elements of GF(2^8).
const MAX_SHARES: usize = 255;

/// How a share is written by [`ShamirShare::to_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    /// zid 0.4.0: `index ‖ y ‖ x`, no checksum.
    Legacy,
    /// `0x01 ‖ x ‖ y ‖ checksum`.
    Version1,
}

/// Opaque Shamir share with a 1-based index. Hex-serializable for UI display.
/// The share data is zeroized on drop.
///
/// Not `Clone`: to copy a share, encode and decode it
/// (`ShamirShare::from_bytes(&share.to_bytes())`), which keeps every copy
/// in a zeroizing buffer.
///
/// Shares made by [`split`] are numbered 1, 2, 3… and the number is the
/// share's x-coordinate. Shares from zid 0.4.0 still decode; their index is
/// an arbitrary non-zero label that recovery does not read.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ShamirShare {
    index: u8,
    x: u8,
    y: [u8; SECRET_LEN],
    #[zeroize(skip)]
    encoding: Encoding,
}

impl ShamirShare {
    /// The 1-based share index.
    pub fn index(&self) -> u8 {
        self.index
    }

    /// Encode this share as raw bytes: 38 bytes for shares made by
    /// [`split`], or the 34 bytes a zid 0.4.0 share was decoded from.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut raw = Zeroizing::new(Vec::with_capacity(VERSION_1_LEN));
        match self.encoding {
            Encoding::Legacy => {
                raw.push(self.index);
                raw.extend_from_slice(&self.y);
                raw.push(self.x);
            }
            Encoding::Version1 => {
                raw.push(VERSION_1);
                raw.push(self.x);
                raw.extend_from_slice(&self.y);
                raw.extend_from_slice(&checksum(self.x, &self.y));
            }
        }
        raw
    }

    /// Encode this share as a hex string of [`to_bytes`](Self::to_bytes),
    /// in a buffer that is zeroized on drop.
    pub fn to_hex(&self) -> Zeroizing<String> {
        hex::encode(self.to_bytes().as_slice())
    }

    /// Decode a share from raw bytes produced by [`to_bytes`](Self::to_bytes).
    ///
    /// Accepts exactly 38 bytes (version 1, checksum checked) or 34 bytes
    /// (zid 0.4.0). Refuses any other length, a zero index, an x-coordinate
    /// of 0, an unknown version and a wrong checksum.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.len() {
            VERSION_1_LEN => Self::decode_version_1(bytes),
            LEGACY_LEN => Self::decode_legacy(bytes),
            len => Err(recovery_error(format!(
                "share must be {VERSION_1_LEN} or {LEGACY_LEN} bytes, got {len}"
            ))),
        }
    }

    /// Decode a share from a hex string produced by [`to_hex`](Self::to_hex).
    ///
    /// Accepts exactly 76 hex characters (version 1) or 68 (zid 0.4.0), in
    /// either case, with no whitespace or prefix. The share is decoded
    /// into one fixed buffer that is zeroized on every path, without
    /// tables or branches on the digits, and no error quotes the input.
    pub fn from_hex(h: &str) -> Result<Self, CryptoError> {
        let len = match h.len() {
            HEX_VERSION_1_LEN => VERSION_1_LEN,
            HEX_LEGACY_LEN => LEGACY_LEN,
            len => {
                return Err(recovery_error(format!(
                "share must be {HEX_VERSION_1_LEN} or {HEX_LEGACY_LEN} hex characters, got {len}"
            )))
            }
        };
        let mut raw = Zeroizing::new([0u8; VERSION_1_LEN]);
        let raw = raw
            .get_mut(..len)
            .ok_or_else(|| length_error(h.as_bytes()))?;
        hex::decode(h.as_bytes(), raw).map_err(|e| {
            recovery_error(match e {
                HexError::Length => "share has the wrong number of hex characters".into(),
                HexError::Character => "share has a character that is not a hex digit".into(),
            })
        })?;
        Self::from_bytes(raw)
    }

    /// `0x01 ‖ x ‖ y ‖ checksum`; the caller has checked the length.
    fn decode_version_1(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&version, rest) = bytes.split_first().ok_or_else(|| length_error(bytes))?;
        if version != VERSION_1 {
            return Err(recovery_error(format!("unknown share version {version}")));
        }
        let (&x, rest) = rest.split_first().ok_or_else(|| length_error(bytes))?;
        let (y, stored) = rest
            .split_first_chunk::<SECRET_LEN>()
            .ok_or_else(|| length_error(bytes))?;
        let share = Self {
            index: x,
            x,
            y: *y,
            encoding: Encoding::Version1,
        };
        if !bool::from(checksum(share.x, &share.y).ct_eq(stored)) {
            return Err(recovery_error(
                "share checksum does not match: the share is mistyped or damaged".into(),
            ));
        }
        share.require_non_zero_x()?;
        Ok(share)
    }

    /// `index ‖ y ‖ x`; the caller has checked the length.
    fn decode_legacy(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&index, rest) = bytes.split_first().ok_or_else(|| length_error(bytes))?;
        let (y, rest) = rest
            .split_first_chunk::<SECRET_LEN>()
            .ok_or_else(|| length_error(bytes))?;
        let &[x] = rest else {
            return Err(length_error(bytes));
        };
        if index == 0 {
            return Err(recovery_error("share index must not be 0".into()));
        }
        let share = Self {
            index,
            x,
            y: *y,
            encoding: Encoding::Legacy,
        };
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
            .field("index", &self.index)
            .field("encoding", &self.encoding)
            .finish()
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
                index: x,
                x,
                y: [0u8; SECRET_LEN],
                encoding: Encoding::Version1,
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

    /// A version 1 share with any x, with a valid checksum.
    fn version_1_bytes(x: u8, y: &[u8; 32]) -> Vec<u8> {
        let mut raw = vec![VERSION_1, x];
        raw.extend_from_slice(y);
        raw.extend_from_slice(&checksum(x, y));
        raw
    }

    fn legacy_bytes(index: u8, y: &[u8; 32], x: u8) -> Vec<u8> {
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
            assert_eq!(raw.len(), VERSION_1_LEN);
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
    fn every_length_but_34_and_38_is_refused() {
        for len in 0..=64usize {
            if len == LEGACY_LEN || len == VERSION_1_LEN {
                continue;
            }
            let raw = vec![1u8; len];
            assert!(ShamirShare::from_bytes(&raw).is_err(), "length {len}");
        }
    }

    #[test]
    fn x_zero_is_refused_in_both_encodings() {
        let y = [0xa5u8; 32];
        assert!(ShamirShare::from_bytes(&version_1_bytes(1, &y)).is_ok());
        assert!(ShamirShare::from_bytes(&version_1_bytes(0, &y)).is_err());
        assert!(ShamirShare::from_bytes(&legacy_bytes(9, &y, 1)).is_ok());
        assert!(ShamirShare::from_bytes(&legacy_bytes(9, &y, 0)).is_err());
    }

    #[test]
    fn legacy_zero_index_is_refused() {
        assert!(ShamirShare::from_bytes(&legacy_bytes(0, &[3u8; 32], 5)).is_err());
    }

    #[test]
    fn every_bit_flip_of_a_version_1_share_is_refused() {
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
        let mut raw = version_1_bytes(3, &[1u8; 32]);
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
    fn from_hex_accepts_both_cases_and_both_encodings() {
        let shares = test_split(&secret(), 3, 2).unwrap();
        let text = shares[0].to_hex();
        assert_eq!(text.len(), HEX_VERSION_1_LEN);
        assert_eq!(*text, text.to_lowercase());
        let upper = ShamirShare::from_hex(&text.to_uppercase()).unwrap();
        assert_eq!(*upper.to_bytes(), *shares[0].to_bytes());

        let legacy = ShamirShare::from_bytes(&legacy_bytes(7, &[0x5au8; 32], 3)).unwrap();
        let text = legacy.to_hex();
        assert_eq!(text.len(), HEX_LEGACY_LEN);
        let back = ShamirShare::from_hex(&text).unwrap();
        assert_eq!(*back.to_bytes(), *legacy.to_bytes());
    }

    #[test]
    fn from_hex_refuses_every_other_length() {
        let text = "01".repeat(64);
        for len in 0..=128usize {
            if len == HEX_VERSION_1_LEN || len == HEX_LEGACY_LEN {
                continue;
            }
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
        let multibyte = "é".repeat(HEX_VERSION_1_LEN / 2);
        assert_eq!(multibyte.len(), HEX_VERSION_1_LEN);
        let message = recovery_message(ShamirShare::from_hex(&multibyte));
        assert_eq!(message, "share has a character that is not a hex digit");
    }

    /// Legacy shares carry an index that the mathematics does not read:
    /// relabelling one still recovers the secret, and is documented.
    #[test]
    fn legacy_shares_combine_by_x_not_index() {
        let secret = secret();
        let shares = test_split(&secret, 3, 2).unwrap();
        let relabelled: Vec<ShamirShare> = shares
            .iter()
            .map(|s| ShamirShare::from_bytes(&legacy_bytes(200, &s.y, s.x)).unwrap())
            .collect();
        assert_eq!(*combine(&relabelled[..2]).unwrap(), secret);
        assert_eq!(relabelled[0].to_bytes()[0], 200);
        let mixed = [copy(&shares[0]), copy(&relabelled[2])];
        assert_eq!(*combine(&mixed).unwrap(), secret);
    }

    #[test]
    fn debug_does_not_show_share_value() {
        let share = ShamirShare::from_bytes(&legacy_bytes(4, &[0xabu8; 32], 7)).unwrap();
        let debug = format!("{share:?}");
        assert!(!debug.contains("171"), "{debug}");
        assert!(!debug.to_lowercase().contains("ab"), "{debug}");
    }
}
