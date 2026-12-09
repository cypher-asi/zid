//! Machine certificates and signatures against fixed keys.
//!
//! The first byte picks one of two cases.
//!
//! **Decode and verify.** The rest is decoded as a certificate and as a
//! signature and verified with the fixture's keys. Nothing may panic, and
//! a certificate that verifies must meet every expectation it was
//! verified against.
//!
//! **Issue and verify.** Claims and expectations are read from the input,
//! the fixture's identity issues the certificate, and the result of
//! `verify` (after an encode and decode) must be the one the documented
//! order of checks gives: identity id, machine id, epoch, serial,
//! not-yet-valid, expired, capabilities.

#![no_main]

use libfuzzer_sys::fuzz_target;
use zid::{
    CertificateClaims, CertificateExpectations, CertificateRejection, CryptoError, IdentityId,
    MachineCertificate, MachineId, MachineKeyCapabilities, Signature, SigningContext,
};
use zid_fuzz::{fixture, Input, NOW};

fn decode_case(mut input: Input<'_>) {
    let fixture = fixture();
    let data = input.rest();

    let expected = CertificateExpectations {
        identity_key: &fixture.identity_public,
        machine_key: &fixture.recipient_public,
        identity_id: fixture.identity_id,
        machine_id: fixture.recipient_id,
        min_epoch: 0,
        min_serial: 5,
        now: NOW,
        required_capabilities: MachineKeyCapabilities::ENCRYPT,
    };
    if let Ok(certificate) = MachineCertificate::from_bytes(data) {
        if let Ok(verified) = certificate.verify(&expected) {
            assert_eq!(verified.identity_id(), expected.identity_id);
            assert_eq!(verified.machine_id(), expected.machine_id);
            assert!(verified.serial() >= expected.min_serial);
            assert!(verified.not_before() <= NOW && NOW <= verified.not_after());
            assert!(verified
                .capabilities()
                .contains(expected.required_capabilities));
        }
    }

    if let Ok(signature) = Signature::from_bytes(data) {
        let identity_context = SigningContext::identity("fuzz").expect("a context");
        let machine_context = SigningContext::machine("fuzz").expect("a context");
        let _ = fixture
            .identity_public
            .verify(&identity_context, b"message", &signature);
        let _ = fixture
            .sender_public
            .verify(&machine_context, b"message", &signature);
        // A signature never verifies under the other role's context.
        assert!(fixture
            .identity_public
            .verify(&machine_context, b"message", &signature)
            .is_err());
    }
}

fn issue_case(mut input: Input<'_>) {
    let fixture = fixture();
    let choices = input.byte();
    let other_identity_id = IdentityId::new([0xee; 16]);
    let other_machine_id = MachineId::new([0xee; 16]);
    let claims = CertificateClaims {
        identity_id: if choices & 1 == 0 {
            fixture.identity_id
        } else {
            other_identity_id
        },
        machine_id: if choices & 2 == 0 {
            fixture.recipient_id
        } else {
            other_machine_id
        },
        epoch: input.u64(),
        capabilities: MachineKeyCapabilities::from_bits_truncate(u32::from(input.byte())),
        serial: input.u64(),
        not_before: input.u64(),
        not_after: input.u64(),
    };
    let expected = CertificateExpectations {
        identity_key: &fixture.identity_public,
        machine_key: &fixture.recipient_public,
        identity_id: fixture.identity_id,
        machine_id: fixture.recipient_id,
        min_epoch: input.u64(),
        min_serial: input.u64(),
        now: input.u64(),
        required_capabilities: MachineKeyCapabilities::from_bits_truncate(u32::from(input.byte())),
    };

    let issued = MachineCertificate::issue(&fixture.identity, &fixture.recipient_public, &claims);
    if claims.not_before > claims.not_after {
        assert!(matches!(issued, Err(CryptoError::InvalidEncoding(_))));
        return;
    }
    let encoded = issued.expect("issue").to_bytes();
    assert_eq!(encoded.len(), MachineCertificate::ENCODED_LEN);
    let certificate = MachineCertificate::from_bytes(&encoded).expect("decode what was issued");

    let rejection = if claims.identity_id != expected.identity_id {
        Some(CertificateRejection::IdentityId)
    } else if claims.machine_id != expected.machine_id {
        Some(CertificateRejection::MachineId)
    } else if claims.epoch < expected.min_epoch {
        Some(CertificateRejection::Epoch)
    } else if claims.serial < expected.min_serial {
        Some(CertificateRejection::Serial)
    } else if expected.now < claims.not_before {
        Some(CertificateRejection::NotYetValid)
    } else if expected.now > claims.not_after {
        Some(CertificateRejection::Expired)
    } else if !claims.capabilities.contains(expected.required_capabilities) {
        Some(CertificateRejection::Capabilities)
    } else {
        None
    };
    match (certificate.verify(&expected), rejection) {
        (Ok(verified), None) => assert_eq!(*verified.claims(), claims),
        (Err(CryptoError::CertificateRejected(got)), Some(want)) => assert_eq!(got, want),
        (result, want) => panic!("verify gave {:?}, the checks give {want:?}", result.err()),
    }

    // Another machine key, or another identity key, is a mismatch before
    // any claim is looked at.
    let wrong_machine = CertificateExpectations {
        machine_key: &fixture.sender_public,
        ..expected
    };
    assert!(matches!(
        certificate.verify(&wrong_machine),
        Err(CryptoError::FingerprintMismatch)
    ));
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    if input.byte() & 1 == 0 {
        decode_case(input);
    } else {
        issue_case(input);
    }
});
