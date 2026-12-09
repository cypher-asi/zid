//! Arithmetic in GF(2^8) for Shamir secret sharing.
//!
//! The field is the one AES uses: polynomials over GF(2) modulo
//! `x^8 + x^4 + x^3 + x + 1` (0x11b). It is the field of the
//! `shamir-vault` crate that zid 0.4.0 used, so shares made by 0.4.0 still
//! combine; the tests pin that against `shamir-vault`'s exponent table.
//! Addition is xor and is written at the call sites.
//!
//! Invariants:
//! - No operation indexes a table or branches on an operand. Multiplication
//!   is shift-and-xor with masks; inversion is a fixed chain of
//!   multiplications.
//! - **Secret bytes go in the first argument of [`mul`].** The callers in
//!   `shamir` pass the secret value (a share value, a coefficient, the
//!   running Horner value) as `a` and the public one (an x-coordinate, a
//!   Lagrange basis) as `b`; [`inv`] is only ever given public values. Keep
//!   it that way: see the next point for why the order matters.
//! - Constant time holds for the source, and the compiler may undo it. In
//!   the x86_64 release build of zid 0.7.0 (rustc 1.90) the masks derived
//!   from `b` had been turned into conditional branches on the bits of
//!   `b`, while `a` went through branch-free vector code. Since 0.7.1 both
//!   masks pass through `core::hint::black_box`, which keeps the optimizer
//!   from reasoning about their value; `black_box` is a hint, not a
//!   guarantee, so the argument order above stays the rule. The builds
//!   that were disassembled are listed in
//!   `docs/security-review-post-quantum.md`. `tests/timing.rs` measures
//!   the callers (split, combine, share hex) for a dependence on the
//!   secret bytes; the daily workflow runs it.

use core::hint::black_box;

/// The low byte of the reduction polynomial 0x11b.
const REDUCTION: u8 = 0x1b;

/// Multiply `a` by `b` in GF(2^8). A secret operand goes in `a`.
pub(crate) fn mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut product = 0u8;
    for _ in 0..8 {
        // All ones when the low bit of `b` is set, else zero.
        let take = black_box((b & 1).wrapping_neg());
        product ^= a & take;
        // All ones when shifting `a` carries out of the top bit.
        let carry = black_box((a >> 7).wrapping_neg());
        a = (a << 1) ^ (REDUCTION & carry);
        b >>= 1;
    }
    product
}

/// The multiplicative inverse of `a` in GF(2^8), with `inv(0) == 0`.
///
/// Computed as `a^254` (the group of non-zero elements has order 255).
/// 254 is `2 + 4 + ... + 128`, so the result is the product of the seven
/// squarings `a^2, a^4, ..., a^128`; the chain does not depend on `a`.
pub(crate) fn inv(a: u8) -> u8 {
    let mut power = a;
    let mut result = 1u8;
    for _ in 0..7 {
        power = mul(power, power);
        result = mul(result, power);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Carry-less product, then long division by 0x11b: the textbook
    /// definition, written independently of `mul`.
    fn reference_mul(a: u8, b: u8) -> u8 {
        let mut wide = 0u16;
        for bit in 0..8 {
            if b & (1 << bit) != 0 {
                wide ^= u16::from(a) << bit;
            }
        }
        for bit in (8..16).rev() {
            if wide & (1 << bit) != 0 {
                wide ^= 0x11b << (bit - 8);
            }
        }
        u8::try_from(wide).unwrap()
    }

    #[test]
    fn mul_matches_reference_for_every_product() {
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                assert_eq!(mul(a, b), reference_mul(a, b), "{a:#04x} * {b:#04x}");
            }
        }
    }

    #[test]
    fn every_non_zero_element_has_its_inverse() {
        assert_eq!(inv(0), 0);
        for a in 1..=u8::MAX {
            assert_eq!(mul(a, inv(a)), 1, "{a:#04x}");
        }
    }

    #[test]
    fn mul_is_commutative_and_has_identity() {
        for a in 0..=u8::MAX {
            assert_eq!(mul(a, 1), a);
            assert_eq!(mul(a, 0), 0);
            for b in 0..=u8::MAX {
                assert_eq!(mul(a, b), mul(b, a));
            }
        }
    }

    /// The first entries of `EXP_TABLE` in `shamir-vault` 1.3 (powers of
    /// the generator 0xe5). Matching them shows this is the field 0.4.0
    /// shares were made in.
    #[test]
    fn powers_of_generator_match_shamir_vault() {
        const EXP_TABLE_START: [u8; 16] = [
            0x01, 0xe5, 0x4c, 0xb5, 0xfb, 0x9f, 0xfc, 0x12, 0x03, 0x34, 0xd4, 0xc4, 0x16, 0xba,
            0x1f, 0x36,
        ];
        let mut power = 1u8;
        for expected in EXP_TABLE_START {
            assert_eq!(power, expected);
            power = mul(power, 0xe5);
        }
    }

    /// 0xe5 generates every non-zero element, as a log/exp table needs.
    #[test]
    fn generator_has_order_255() {
        let mut power = 0xe5u8;
        for exponent in 1..255 {
            assert_ne!(power, 1, "0xe5^{exponent} == 1");
            power = mul(power, 0xe5);
        }
        assert_eq!(power, 1);
    }
}
