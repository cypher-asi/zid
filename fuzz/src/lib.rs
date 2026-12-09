//! What zid's fuzz targets share: fixed keys, a reader for structured
//! inputs, and a second implementation of Shamir recovery to compare with.
//!
//! The keys come from fixed seeds through zid's `testkit`, so a corpus
//! made on one machine means the same on another, and a crash input
//! reproduces anywhere.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::{
    IdentityId, IdentitySigningKey, IdentityVerifyingKey, MachineId, MachineKeyCapabilities,
    MachineKeyPair, MachinePublicKey,
};

/// HPKE application context of every envelope the targets open.
pub const CONTEXT: &[u8] = b"zid-fuzz/v1:envelope";
/// Associated data of every envelope the targets open.
pub const AAD: &[u8] = b"zid-fuzz header";
/// The verifier's clock in `certificate_verify`.
pub const NOW: u64 = 1_800_000_000;

const ROOT_SEED: [u8; 32] = [0x5a; 32];

/// The keys of one identity with two machines.
pub struct Fixture {
    pub identity_id: IdentityId,
    pub identity: IdentitySigningKey,
    pub identity_public: IdentityVerifyingKey,
    /// Signs envelopes. Has `SIGN` and `ENCRYPT`.
    pub sender: MachineKeyPair,
    pub sender_id: MachineId,
    pub sender_public: MachinePublicKey,
    /// Opens envelopes. Has `SIGN` and `ENCRYPT`.
    pub recipient: MachineKeyPair,
    pub recipient_id: MachineId,
    pub recipient_public: MachinePublicKey,
}

/// The fixed keys, derived on first use.
pub fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let identity_id = IdentityId::new([1; 16]);
        let sender_id = MachineId::new([2; 16]);
        let recipient_id = MachineId::new([3; 16]);
        let capabilities = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT;
        let identity = derive_identity_signing_key_from_seed(&ROOT_SEED, identity_id)
            .expect("the fixture identity key");
        let machine = |machine_id| {
            derive_machine_keypair_from_seed(&ROOT_SEED, identity_id, machine_id, 0, capabilities)
                .expect("a fixture machine key")
        };
        let sender = machine(sender_id);
        let recipient = machine(recipient_id);
        Fixture {
            identity_id,
            identity_public: identity.verifying_key(),
            identity,
            sender_id,
            sender_public: sender.public_key(),
            sender,
            recipient_id,
            recipient_public: recipient.public_key(),
            recipient,
        }
    })
}

/// Reads fields off the front of a fuzz input. A field that the input is
/// too short for reads as zeros, so every input is a valid case.
pub struct Input<'a>(pub &'a [u8]);

impl<'a> Input<'a> {
    /// The next `n` bytes, or as many as are left.
    pub fn bytes(&mut self, n: usize) -> &'a [u8] {
        let (head, tail) = self.0.split_at(n.min(self.0.len()));
        self.0 = tail;
        head
    }

    /// The next `N` bytes, padded with zeros.
    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        let head = self.bytes(N);
        out[..head.len()].copy_from_slice(head);
        out
    }

    pub fn byte(&mut self) -> u8 {
        self.array::<1>()[0]
    }

    pub fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.array())
    }

    /// Everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        self.bytes(self.0.len())
    }
}

/// Multiplication in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`, written
/// independently of `zid::sharing::gf256`: bit by bit on a 16-bit product,
/// then reduced. Not constant time, and need not be.
pub fn reference_mul(a: u8, b: u8) -> u8 {
    let mut product = 0u16;
    for bit in 0..8 {
        if b >> bit & 1 == 1 {
            product ^= u16::from(a) << bit;
        }
    }
    for bit in (8..16).rev() {
        if product >> bit & 1 == 1 {
            product ^= 0x11b << (bit - 8);
        }
    }
    product as u8
}

/// The inverse of a non-zero `a`, from a table filled by search on first
/// use.
fn reference_inv(a: u8) -> u8 {
    static INVERSES: OnceLock<[u8; 256]> = OnceLock::new();
    let inverses = INVERSES.get_or_init(|| {
        let mut table = [0u8; 256];
        for a in 1..=255u8 {
            table[usize::from(a)] = (1..=255u8)
                .find(|&candidate| reference_mul(a, candidate) == 1)
                .expect("every non-zero element has an inverse");
        }
        table
    });
    assert_ne!(a, 0, "0 has no inverse");
    inverses[usize::from(a)]
}

/// Lagrange interpolation at 0 of the points `(x, y)`, byte by byte: what
/// `zid::shamir_combine` must return for shares with distinct non-zero x.
pub fn reference_combine(points: &[(u8, [u8; 32])]) -> [u8; 32] {
    let mut secret = [0u8; 32];
    for (i, (x_i, y_i)) in points.iter().enumerate() {
        // The basis polynomial of point i at 0: the product over the other
        // points of x_j / (x_j - x_i). Subtraction is xor.
        let mut basis = 1u8;
        for (j, (x_j, _)) in points.iter().enumerate() {
            if i != j {
                basis = reference_mul(basis, reference_mul(*x_j, reference_inv(x_j ^ x_i)));
            }
        }
        for (byte, y) in secret.iter_mut().zip(y_i) {
            *byte ^= reference_mul(*y, basis);
        }
    }
    secret
}
