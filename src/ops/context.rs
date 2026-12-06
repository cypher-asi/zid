//! Signing contexts: the role and purpose a signature is made for.
//!
//! Every zid signature is pure ML-DSA-87 (FIPS 204 `ML-DSA.Sign`) with a
//! non-empty context string, encoded as
//!
//! ```text
//! "zid:v3:" ‖ role ‖ ":" ‖ purpose
//! ```
//!
//! for example `zid:v3:identity:machine-cert` or
//! `zid:v3:machine:sector-append`. The context is part of what is signed, so
//! a signature made for one role or purpose does not verify for another.
//!
//! Invariants enforced by [`SigningContext::new`]:
//!
//! - the role is one of [`SigningRole`]'s, fixed by zid;
//! - the purpose is non-empty and uses only lowercase ASCII letters, digits
//!   and `-`, `.`, `_`, `:` ([`is_purpose_char`]);
//! - the encoded context is at most [`MAX_SIGNING_CONTEXT_LEN`] bytes, the
//!   FIPS 204 limit.
//!
//! Each key accepts only contexts of its own role: an identity key signs and
//! verifies only `identity` contexts and a machine key only `machine`
//! contexts. A role is never inferred from the key bytes, so even the same
//! ML-DSA key used in both roles cannot carry a signature across.

use crate::error::CryptoError;

/// Prefix of every encoded signing context.
pub const SIGNING_CONTEXT_PREFIX: &str = "zid:v3:";

/// Longest encoded signing context, in bytes (FIPS 204 allows 255).
pub const MAX_SIGNING_CONTEXT_LEN: usize = 255;

/// The kind of key a signature is made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigningRole {
    /// An identity key ([`IdentitySigningKey`](crate::IdentitySigningKey)).
    Identity,
    /// A machine key ([`MachineKeyPair`](crate::MachineKeyPair)).
    Machine,
}

impl SigningRole {
    /// The role as written in a context: `identity` or `machine`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Machine => "machine",
        }
    }
}

impl core::fmt::Display for SigningRole {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A validated signing context, `zid:v3:<role>:<purpose>`.
///
/// Purposes are defined by the protocol that signs; zid fixes only the
/// roles. There is no default context: every signature names one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SigningContext {
    role: SigningRole,
    encoded: String,
}

impl SigningContext {
    /// Build the context for `role` and `purpose`.
    ///
    /// Fails with [`CryptoError::InvalidSigningContext`] when the purpose is
    /// empty, uses a character outside `a-z 0-9 - . _ :`, or makes the
    /// context longer than [`MAX_SIGNING_CONTEXT_LEN`] bytes.
    pub fn new(role: SigningRole, purpose: &str) -> Result<Self, CryptoError> {
        let encoded = format!("{SIGNING_CONTEXT_PREFIX}{role}:{purpose}");
        let max_purpose_len = MAX_SIGNING_CONTEXT_LEN.saturating_sub(prefix_len(role));
        check_purpose(purpose, max_purpose_len).map_err(CryptoError::InvalidSigningContext)?;
        Ok(Self { role, encoded })
    }

    /// An `identity` context for `purpose`.
    pub fn identity(purpose: &str) -> Result<Self, CryptoError> {
        Self::new(SigningRole::Identity, purpose)
    }

    /// A `machine` context for `purpose`.
    pub fn machine(purpose: &str) -> Result<Self, CryptoError> {
        Self::new(SigningRole::Machine, purpose)
    }

    /// The role this context is for.
    pub fn role(&self) -> SigningRole {
        self.role
    }

    /// The purpose part of the context.
    pub fn purpose(&self) -> &str {
        self.encoded
            .get(prefix_len(self.role)..)
            .unwrap_or_default()
    }

    /// The encoded context, as passed to ML-DSA.
    pub fn as_bytes(&self) -> &[u8] {
        self.encoded.as_bytes()
    }

    /// The encoded context bytes, if this context is for `role`.
    pub(crate) fn bytes_for(&self, role: SigningRole) -> Result<&[u8], CryptoError> {
        if self.role == role {
            Ok(self.as_bytes())
        } else {
            Err(CryptoError::InvalidSigningContext(match role {
                SigningRole::Identity => "an identity key needs an identity context",
                SigningRole::Machine => "a machine key needs a machine context",
            }))
        }
    }
}

impl core::fmt::Display for SigningContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.encoded)
    }
}

/// Length of `zid:v3:<role>:`.
fn prefix_len(role: SigningRole) -> usize {
    SIGNING_CONTEXT_PREFIX.len() + role.as_str().len() + 1
}

/// Whether `c` may appear in a purpose.
pub(crate) fn is_purpose_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '_' | ':')
}

/// Check a purpose: non-empty, at most `max_len` bytes, only purpose
/// characters. Returns what is wrong with it.
pub(crate) fn check_purpose(purpose: &str, max_len: usize) -> Result<(), &'static str> {
    if purpose.is_empty() {
        return Err("empty purpose");
    }
    if purpose.len() > max_len {
        return Err("purpose too long");
    }
    if !purpose.chars().all(is_purpose_char) {
        return Err("purpose may use only a-z, 0-9, '-', '.', '_' and ':'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_role_and_purpose() {
        let ctx = SigningContext::identity("machine-cert").unwrap();
        assert_eq!(ctx.as_bytes(), b"zid:v3:identity:machine-cert");
        assert_eq!(ctx.to_string(), "zid:v3:identity:machine-cert");
        assert_eq!(ctx.role(), SigningRole::Identity);
        assert_eq!(ctx.purpose(), "machine-cert");

        let ctx = SigningContext::machine("sector-append:v1").unwrap();
        assert_eq!(ctx.as_bytes(), b"zid:v3:machine:sector-append:v1");
        assert_eq!(ctx.role(), SigningRole::Machine);
        assert_eq!(ctx.purpose(), "sector-append:v1");
    }

    #[test]
    fn rejects_bad_purposes() {
        for purpose in ["", "Login", "log in", "login/1", "é", "a\0b"] {
            assert!(
                matches!(
                    SigningContext::identity(purpose),
                    Err(CryptoError::InvalidSigningContext(_))
                ),
                "{purpose:?} accepted"
            );
        }
    }

    #[test]
    fn length_limit_is_the_whole_context() {
        for role in [SigningRole::Identity, SigningRole::Machine] {
            let longest = "a".repeat(MAX_SIGNING_CONTEXT_LEN - prefix_len(role));
            let ctx = SigningContext::new(role, &longest).unwrap();
            assert_eq!(ctx.as_bytes().len(), MAX_SIGNING_CONTEXT_LEN);
            let too_long = format!("{longest}a");
            assert!(SigningContext::new(role, &too_long).is_err());
        }
    }

    #[test]
    fn bytes_for_checks_role() {
        let ctx = SigningContext::machine("x").unwrap();
        assert_eq!(
            ctx.bytes_for(SigningRole::Machine).unwrap(),
            b"zid:v3:machine:x"
        );
        assert!(matches!(
            ctx.bytes_for(SigningRole::Identity),
            Err(CryptoError::InvalidSigningContext(_))
        ));
    }
}
