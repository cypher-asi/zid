//! Writes the starting corpus of every fuzz target into `fuzz/corpus/`.
//!
//! libFuzzer mutates inputs it has; from nothing it would take very long
//! to build a 4171-byte public key or an envelope that passes a length
//! check. These seeds are valid inputs for each target, made with the
//! fixture keys of `zid_fuzz`, so that mutation starts next to the
//! interesting cases. The corpus is not committed: this program is run
//! before fuzzing (see README.md).
//!
//! ```sh
//! cargo run --manifest-path fuzz/Cargo.toml --locked --example seed_corpus
//! ```

use std::fs;
use std::path::PathBuf;

use zid::testkit::shamir_split_from_seed;
use zid::{
    CertificateClaims, CryptoError, MachineCertificate, MachineKeyCapabilities, SigningContext,
};
use zid_fuzz::{fixture, AAD, CONTEXT, NOW};

/// Write one seed for `target`.
fn seed(target: &str, name: &str, bytes: &[u8]) {
    let directory: PathBuf = [env!("CARGO_MANIFEST_DIR"), "corpus", target]
        .iter()
        .collect();
    fs::create_dir_all(&directory).expect("create the corpus directory");
    fs::write(directory.join(name), bytes).expect("write a seed");
}

/// A seed for a target whose first byte picks a case.
fn case(target: &str, name: &str, selector: u8, parts: &[&[u8]]) {
    let mut bytes = vec![selector];
    for part in parts {
        bytes.extend_from_slice(part);
    }
    seed(target, name, &bytes);
}

/// A share in the encoding without a checksum: `index ‖ y ‖ x`.
fn legacy_share(x: u8, y: u8) -> [u8; 34] {
    let mut bytes = [y; 34];
    bytes[0] = x;
    bytes[33] = x;
    bytes
}

fn main() -> Result<(), CryptoError> {
    let fixture = fixture();
    let identity_context = SigningContext::identity("fuzz")?;
    let machine_context = SigningContext::machine("fuzz")?;

    let identity_signature = fixture.identity.sign(&identity_context, b"message")?;
    let machine_signature = fixture.sender.sign(&machine_context, b"message")?;
    let certificate = |serial: u64, not_after: u64| {
        MachineCertificate::issue(
            &fixture.identity,
            &fixture.recipient_public,
            &CertificateClaims {
                identity_id: fixture.identity_id,
                machine_id: fixture.recipient_id,
                epoch: 0,
                capabilities: MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT,
                serial,
                not_before: NOW - 3_600,
                not_after,
            },
        )
        .map(|certificate| certificate.to_bytes())
    };
    let valid_certificate = certificate(7, NOW + 3_600)?;
    let expired_certificate = certificate(7, NOW - 1)?;
    let retired_certificate = certificate(4, NOW + 3_600)?;

    let sealed = fixture
        .recipient_public
        .seal(CONTEXT, AAD, b"a sealed payload")?;
    let sealed_empty = fixture.recipient_public.seal(CONTEXT, AAD, b"")?;
    let signed =
        fixture
            .sender
            .seal_signed(&fixture.recipient_public, CONTEXT, AAD, b"a signed payload")?;
    let signed_empty = fixture
        .sender
        .seal_signed(&fixture.recipient_public, CONTEXT, AAD, b"")?;
    let (bundle, _) = fixture.recipient_public.send_export::<32>(CONTEXT, b"")?;

    let shares = shamir_split_from_seed(&[7; 32], 5, 3, &[9; 32])?;
    let share = &shares[0];

    // decoders: one valid encoding of every type.
    let target = "decoders";
    seed(
        target,
        "fingerprint_identity",
        fixture.identity_public.fingerprint().as_bytes(),
    );
    seed(
        target,
        "fingerprint_machine",
        fixture.recipient_public.fingerprint().as_bytes(),
    );
    seed(target, "identity_key", &fixture.identity_public.to_bytes());
    seed(target, "machine_key", &fixture.recipient_public.to_bytes());
    seed(target, "certificate", &valid_certificate);
    seed(target, "signature_identity", &identity_signature.to_bytes());
    seed(target, "signature_machine", &machine_signature.to_bytes());
    seed(target, "encap_bundle", &bundle.to_bytes());
    seed(target, "sealed_envelope", &sealed.to_bytes());
    seed(target, "signed_envelope", &signed.to_bytes());
    seed(target, "share", &share.to_bytes());
    seed(target, "share_legacy", &legacy_share(1, 0x33));

    // share_hex: both encodings, and uppercase.
    let target = "share_hex";
    let hex = share.to_hex();
    seed(target, "share", hex.as_bytes());
    seed(
        target,
        "share_uppercase",
        hex.to_ascii_uppercase().as_bytes(),
    );
    seed(
        target,
        "share_legacy",
        format!("01{}01", "3c".repeat(32)).as_bytes(),
    );

    // shamir: 0 = combine 34-byte shares, 1 = split and combine.
    let target = "shamir";
    case(
        target,
        "combine_three",
        0,
        &[
            &legacy_share(1, 0x11),
            &legacy_share(2, 0x22),
            &legacy_share(3, 0x33),
        ],
    );
    case(
        target,
        "combine_duplicate_x",
        0,
        &[&legacy_share(1, 0x11), &legacy_share(1, 0x22)],
    );
    // secret, seed, total, threshold, extra shares, shuffle bytes.
    case(
        target,
        "split_3_of_5",
        1,
        &[&[7; 32], &[9; 32], &[5, 3, 1], &[4, 2, 0, 1]],
    );
    case(target, "split_2_of_2", 1, &[&[1; 32], &[2; 32], &[2, 2, 0]]);
    case(
        target,
        "split_255_of_255",
        1,
        &[&[1; 32], &[2; 32], &[255, 255, 0]],
    );
    case(
        target,
        "split_threshold_1",
        1,
        &[&[1; 32], &[2; 32], &[3, 1, 0]],
    );

    // hpke_open: envelopes and bundles for the fixture recipient.
    let target = "hpke_open";
    seed(target, "sealed", &sealed.to_bytes());
    seed(target, "sealed_empty", &sealed_empty.to_bytes());
    seed(target, "bundle", &bundle.to_bytes());

    // hpke_open_signed: envelopes from the fixture sender.
    let target = "hpke_open_signed";
    seed(target, "signed", &signed.to_bytes());
    seed(target, "signed_empty", &signed_empty.to_bytes());

    // hpke_round_trip: signed?, flip position (8), flip bit, context
    // length, aad length, context, aad, plaintext.
    let target = "hpke_round_trip";
    let position = 1_600u64.to_be_bytes();
    case(
        target,
        "plain",
        0,
        &[&position, &[3, 7, 6], b"context", b"header", b"payload"],
    );
    case(
        target,
        "signed",
        1,
        &[&position, &[3, 7, 6], b"context", b"header", b"payload"],
    );
    case(
        target,
        "plain_empty_context",
        0,
        &[&position, &[0, 0, 0], b"payload"],
    );
    case(
        target,
        "signed_empty_plaintext",
        1,
        &[&position, &[0, 7, 0], b"context"],
    );

    // certificate_verify: 0 = decode and verify, 1 = issue and verify.
    let target = "certificate_verify";
    case(target, "certificate", 0, &[&valid_certificate]);
    case(target, "certificate_expired", 0, &[&expired_certificate]);
    case(target, "certificate_retired", 0, &[&retired_certificate]);
    case(
        target,
        "signature_identity",
        0,
        &[&identity_signature.to_bytes()],
    );
    case(
        target,
        "signature_machine",
        0,
        &[&machine_signature.to_bytes()],
    );
    // ids, epoch, capabilities, serial, not_before, not_after, then the
    // verifier's min_epoch, min_serial, now, required capabilities.
    let n = |value: u64| value.to_be_bytes();
    case(
        target,
        "issue_accepted",
        1,
        &[
            &[0],
            &n(2),
            &[3],
            &n(9),
            &n(100),
            &n(200),
            &n(1),
            &n(5),
            &n(150),
            &[2],
        ],
    );
    case(
        target,
        "issue_expired",
        1,
        &[
            &[0],
            &n(2),
            &[3],
            &n(9),
            &n(100),
            &n(200),
            &n(1),
            &n(5),
            &n(201),
            &[2],
        ],
    );
    case(
        target,
        "issue_other_machine",
        1,
        &[
            &[2],
            &n(2),
            &[3],
            &n(9),
            &n(100),
            &n(200),
            &n(1),
            &n(5),
            &n(150),
            &[2],
        ],
    );
    Ok(())
}
