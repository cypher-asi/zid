//! Shamir secret sharing: split a 32-byte secret into threshold shares.
//!
//! The arithmetic is zid's own, over GF(2^8) (see `super::gf256`); it
//! replaced the `shamir-vault` crate. Invariants:
//!
//! - **Constant time on secrets.** Secret bytes (the secret, the polynomial
//!   coefficients and the share values) only go through `gf256::mul` and
//!   xor. Branches and loop bounds depend on public values only: the share
//!   count, the threshold and the x-coordinates.
//! - **Zeroized.** The coefficients and the rebuilt secret live in
//!   `Zeroizing` buffers, and shares are zeroized on drop, on every path
//!   including errors. `combine` reads share values in place.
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

use rand_core::RngCore;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::gf256;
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
/// Shares made by [`split`] are numbered 1, 2, 3… and the number is the
/// share's x-coordinate. Shares from zid 0.4.0 still decode; their index is
/// an arbitrary non-zero label that recovery does not read.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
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

    /// Encode this share as a hex string of [`to_bytes`](Self::to_bytes).
    pub fn to_hex(&self) -> String {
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
    pub fn from_hex(h: &str) -> Result<Self, CryptoError> {
        let raw =
            Zeroizing::new(hex::decode(h).map_err(|e| recovery_error(format!("hex decode: {e}")))?);
        Self::from_bytes(&raw)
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
/// `total`, and share `i` is the polynomial's value at x = `i`. `rng`
/// supplies the `threshold - 1` random coefficients per secret byte; it
/// must be a cryptographic RNG.
pub fn split(
    secret: &[u8; 32],
    total: usize,
    threshold: usize,
    rng: &mut dyn RngCore,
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
    rng.try_fill_bytes(&mut coefficients)
        .map_err(|e| split_error(format!("randomness unavailable: {e}")))?;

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
    for block in coefficients.chunks_exact(SECRET_LEN).rev() {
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

    /// SplitMix64: a fixed-seed stand-in for a cryptographic RNG, so the
    /// tests are deterministic and need no RNG crate.
    struct TestRng(u64);

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    /// An RNG whose every fill fails.
    struct FailingRng;

    impl RngCore for FailingRng {
        fn next_u32(&mut self) -> u32 {
            0
        }

        fn next_u64(&mut self) -> u64 {
            0
        }

        fn fill_bytes(&mut self, _dest: &mut [u8]) {}

        fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), rand_core::Error> {
            let code = core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap();
            Err(rand_core::Error::from(code))
        }
    }

    fn rng() -> TestRng {
        TestRng(7)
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
        let shares = split(&secret, 5, 3, &mut rng()).unwrap();
        assert_eq!(shares.len(), 5);
        assert_eq!(*combine(&shares[0..3]).unwrap(), secret);
        assert_eq!(*combine(&shares[2..5]).unwrap(), secret);
        assert_eq!(*combine(&shares).unwrap(), secret);
        let reordered = [shares[4].clone(), shares[0].clone(), shares[2].clone()];
        assert_eq!(*combine(&reordered).unwrap(), secret);
    }

    #[test]
    fn every_threshold_subset_of_255_shares_recovers() {
        let secret = secret();
        let shares = split(&secret, 255, 2, &mut rng()).unwrap();
        assert_eq!(shares.len(), 255);
        for pair in shares.windows(2) {
            assert_eq!(*combine(pair).unwrap(), secret);
        }
        assert_eq!(*combine(&shares).unwrap(), secret);
    }

    #[test]
    fn below_threshold_gives_another_secret() {
        let secret = secret();
        let shares = split(&secret, 5, 3, &mut rng()).unwrap();
        assert_ne!(*combine(&shares[..2]).unwrap(), secret);
    }

    #[test]
    fn split_numbers_shares_by_x() {
        let shares = split(&secret(), 4, 2, &mut rng()).unwrap();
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
        let mut rng = rng();
        for (total, threshold) in [(5, 0), (5, 1), (3, 5), (256, 3), (0, 0), (1, 1)] {
            assert!(
                matches!(
                    split(&secret, total, threshold, &mut rng),
                    Err(CryptoError::ShamirSplitFailed(_))
                ),
                "total {total} threshold {threshold}"
            );
        }
        assert_eq!(split(&secret, 255, 255, &mut rng).unwrap().len(), 255);
        assert_eq!(split(&secret, 2, 2, &mut rng).unwrap().len(), 2);
    }

    #[test]
    fn split_reports_rng_failure() {
        assert!(matches!(
            split(&secret(), 3, 2, &mut FailingRng),
            Err(CryptoError::ShamirSplitFailed(_))
        ));
    }

    #[test]
    fn combine_rejects_too_few_shares() {
        let shares = split(&secret(), 3, 2, &mut rng()).unwrap();
        for subset in [&shares[..0], &shares[..1]] {
            assert!(matches!(
                combine(subset),
                Err(CryptoError::ShamirRecoveryFailed(_))
            ));
        }
    }

    #[test]
    fn combine_rejects_duplicate_x() {
        let shares = split(&secret(), 3, 2, &mut rng()).unwrap();
        let duplicate = [shares[0].clone(), shares[1].clone(), shares[0].clone()];
        assert!(combine(&duplicate).is_err());
    }

    #[test]
    fn share_bytes_and_hex_round_trip() {
        let shares = split(&[0xFFu8; 32], 3, 2, &mut rng()).unwrap();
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
        let shares = split(&secret(), 3, 2, &mut rng()).unwrap();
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

    /// Legacy shares carry an index that the mathematics does not read:
    /// relabelling one still recovers the secret, and is documented.
    #[test]
    fn legacy_shares_combine_by_x_not_index() {
        let secret = secret();
        let shares = split(&secret, 3, 2, &mut rng()).unwrap();
        let relabelled: Vec<ShamirShare> = shares
            .iter()
            .map(|s| ShamirShare::from_bytes(&legacy_bytes(200, &s.y, s.x)).unwrap())
            .collect();
        assert_eq!(*combine(&relabelled[..2]).unwrap(), secret);
        assert_eq!(relabelled[0].to_bytes()[0], 200);
        let mixed = [shares[0].clone(), relabelled[2].clone()];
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
