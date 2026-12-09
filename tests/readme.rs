//! Compiles and runs the Rust examples in `README.md`.
//!
//! `src/` does not include the README as crate docs (0.4.0 copied `src/`
//! from the-grid's `crates/zid`), so its examples are not doctests. Instead
//! each example is copied verbatim into a test below, and
//! `readme_examples_are_compiled`
//! fails when a README example is not found in this file. Edit a README
//! example and its test together.
//!
//! Each test returns `Result` and ends with `Ok(())`, in place of the
//! README's hidden `# Ok::<(), zid::CryptoError>(())` line.

/// The source of this file, searched for each README example.
const THIS_FILE: &str = include_str!("readme.rs");

/// How many `rust` code blocks the README holds. Guards against a fence
/// parser that silently finds nothing.
const README_RUST_BLOCKS: usize = 5;

#[test]
fn readme_identity_keys_and_fingerprints() -> Result<(), zid::CryptoError> {
    use zid::{
        derive_identity_signing_key, Fingerprint, FingerprintVersion, IdentityId, NeuralKey,
        SigningContext,
    };

    let nk = NeuralKey::generate()?;
    let sk = derive_identity_signing_key(&nk, IdentityId::new([1; 16]))?;
    let vk = sk.verifying_key();

    // Every signature names its role and purpose: `zid:v3:identity:login`.
    let ctx = SigningContext::identity("login")?;
    let sig = sk.sign(&ctx, b"hello")?;
    vk.verify(&ctx, b"hello", &sig)?;

    let fingerprint = vk.fingerprint();
    assert_eq!(fingerprint.version(), FingerprintVersion::V3);
    assert_eq!(
        Fingerprint::from_bytes(fingerprint.as_bytes())?,
        sk.fingerprint()
    );

    // Read stored v2 bytes for migration only (0.6.0 is the last release with this).
    let stored = vk.fingerprint_v2();
    let old = Fingerprint::from_bytes(stored.as_bytes())?;
    assert_eq!(old.version(), FingerprintVersion::V2);
    assert!(old == vk.fingerprint_v2());
    Ok(())
}

#[test]
fn readme_machine_keys_certificates_and_encapsulation() -> Result<(), zid::CryptoError> {
    use zid::{
        derive_identity_signing_key, derive_machine_keypair, CertificateClaims,
        CertificateExpectations, EncapBundle, IdentityId, MachineCertificate, MachineId,
        MachineKeyCapabilities, MachinePublicKey, NeuralKey, SigningContext,
    };

    let nk = NeuralKey::generate()?;
    let identity_id = IdentityId::new([1; 16]);
    let machine_id = MachineId::new([2; 16]);
    let identity = derive_identity_signing_key(&nk, identity_id)?;
    let machine = derive_machine_keypair(
        &nk,
        identity_id,
        machine_id,
        0,
        MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT,
    )?;

    // The identity certifies the machine key: which machine it is, its epoch
    // and capabilities, a serial number and the time it is valid for (seconds
    // since the Unix epoch; here from a fixed clock).
    let now = 1_800_000_000;
    let cert = MachineCertificate::issue(
        &identity,
        &machine.public_key(),
        &CertificateClaims {
            identity_id,
            machine_id,
            epoch: machine.epoch(),
            capabilities: machine.capabilities(),
            serial: 1,
            not_before: now,
            not_after: now + 90 * 86_400,
        },
    )?;

    // Publish the public key and the certificate. Before using the machine
    // key, check the certificate against what you expect of it: the identity
    // key you trust, the machine you mean, the lowest epoch and serial you
    // still accept, the time, and the capabilities you are about to rely on.
    let public = MachinePublicKey::from_bytes(&machine.public_key().to_bytes())?;
    let cert = MachineCertificate::from_bytes(&cert.to_bytes())?;
    let verified = cert.verify(&CertificateExpectations {
        identity_key: &identity.verifying_key(),
        machine_key: &public,
        identity_id,
        machine_id,
        min_epoch: 0,
        min_serial: 1,
        now: now + 3_600,
        required_capabilities: MachineKeyCapabilities::ENCRYPT,
    })?;
    assert_eq!(verified.serial(), 1);

    // Anyone can encapsulate to the public key. Get keys from the secret with
    // derive_key, bound to a purpose, the recipient and the bundle.
    let (sender_secret, bundle) = public.encapsulate()?;
    let sender_key = sender_secret.derive_key::<32>("example-envelope", &public, &bundle)?;

    // Only the machine can decapsulate (it needs the ENCRYPT capability).
    let bundle = EncapBundle::from_bytes(&bundle.to_bytes())?;
    let receiver_secret = machine.decapsulate(&bundle)?;
    let receiver_key =
        receiver_secret.derive_key::<32>("example-envelope", &machine.public_key(), &bundle)?;
    assert_eq!(*sender_key, *receiver_key);

    // Machine keys sign too (with SIGN), under machine contexts.
    let ctx = SigningContext::machine("payload")?;
    let sig = machine.sign(&ctx, b"payload")?;
    public.verify(&ctx, b"payload", &sig)?;
    Ok(())
}

#[test]
fn readme_encrypting_to_a_machine_key() -> Result<(), zid::CryptoError> {
    use zid::{
        derive_machine_keypair, IdentityId, MachineId, MachineKeyCapabilities, NeuralKey,
        SealedEnvelope, Transcript,
    };

    let nk = NeuralKey::generate()?;
    let machine = derive_machine_keypair(
        &nk,
        IdentityId::new([1; 16]),
        MachineId::new([2; 16]),
        0,
        MachineKeyCapabilities::FULL_DEVICE,
    )?;
    // Check the machine's certificate before sealing to its public key.
    let public = machine.public_key();

    // Name the protocol and the purpose in the context (it must not be empty).
    // zid binds the envelope to it and to the recipient's fingerprint.
    let context = Transcript::from_fields(&[b"example-protocol/v1", b"backup-delivery"])?;
    let envelope = public.seal(context.as_bytes(), b"request-42", b"secret payload")?;

    let received = SealedEnvelope::from_bytes(&envelope.to_bytes())?;
    let plaintext = machine.open(context.as_bytes(), b"request-42", &received)?;
    assert_eq!(plaintext.as_slice(), b"secret payload");

    // A shared secret without a payload: send the bundle, keep the key.
    let (bundle, sender_key) = public.send_export::<32>(context.as_bytes(), b"session")?;
    let receiver_key = machine.receive_export::<32>(&bundle, context.as_bytes(), b"session")?;
    assert_eq!(*sender_key, *receiver_key);
    Ok(())
}

#[test]
fn readme_signed_envelope() -> Result<(), zid::CryptoError> {
    use zid::{
        derive_machine_keypair, IdentityId, MachineId, MachineKeyCapabilities, NeuralKey,
        SignedEnvelope,
    };

    let nk = NeuralKey::generate()?;
    let identity_id = IdentityId::new([1; 16]);
    let caps = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT;
    let laptop = derive_machine_keypair(&nk, identity_id, MachineId::new([2; 16]), 0, caps)?;
    let phone = derive_machine_keypair(&nk, identity_id, MachineId::new([3; 16]), 0, caps)?;

    // The laptop encrypts to the phone and signs the envelope (it needs SIGN).
    // Check the phone's certificate first.
    let context = b"example-protocol/v1:sync";
    let sealed = laptop.seal_signed(&phone.public_key(), context, b"header", b"secret payload")?;

    // The phone names the sender it expects (after checking the laptop's
    // certificate, which must grant SIGN). The signature is checked first.
    let received = SignedEnvelope::from_bytes(&sealed.to_bytes())?;
    let opened = phone.open_signed(&laptop.public_key(), context, b"header", &received)?;
    assert_eq!(opened.plaintext.as_slice(), b"secret payload");

    // zid does not refuse replays. Remember the sender's fingerprint with the
    // message id, and refuse a pair you have already accepted.
    let seen = (laptop.public_key().fingerprint(), opened.message_id);
    let again = phone.open_signed(&laptop.public_key(), context, b"header", &received)?;
    assert_eq!((laptop.public_key().fingerprint(), again.message_id), seen);
    Ok(())
}

#[cfg(feature = "shamir")]
#[test]
fn readme_shamir_shares() -> Result<(), zid::CryptoError> {
    use zid::{
        generate_identity, sign_with_shares, verify_shares, CryptoError, Fingerprint, IdentityId,
        SigningContext,
    };

    let identity_id = IdentityId::new([1; 16]);
    let bundle = generate_identity(3, 5, identity_id)?;

    // Keep the fingerprint with the shares: recovery checks that the shares give
    // this identity. Any 3 of the 5 shares do; the root secret exists only
    // during the call and is zeroized afterwards.
    let expected = Fingerprint::from_bytes(bundle.fingerprint.as_bytes())?;
    let info = verify_shares(&bundle.shares[..3], identity_id, &expected)?;
    assert_eq!(info.fingerprint, bundle.fingerprint);

    // Too few, mistyped or altered shares give another root secret, and are
    // refused instead of acting for another identity.
    assert!(matches!(
        verify_shares(&bundle.shares[..2], identity_id, &expected),
        Err(CryptoError::FingerprintMismatch)
    ));

    let ctx = SigningContext::identity("login")?;
    let sig = sign_with_shares(&bundle.shares[1..4], identity_id, &expected, &ctx, b"hello")?;
    bundle.verifying_key.verify(&ctx, b"hello", &sig)?;
    Ok(())
}

#[test]
fn readme_examples_are_compiled() {
    let blocks = rust_blocks(include_str!("../README.md"));
    assert_eq!(
        blocks.len(),
        README_RUST_BLOCKS,
        "README.md should hold {README_RUST_BLOCKS} rust code blocks; \
         update README_RUST_BLOCKS and add a test for each new example"
    );
    for block in &blocks {
        let indented = indent(block);
        assert!(
            THIS_FILE.contains(&indented),
            "this README example is not copied verbatim into tests/readme.rs:\n{block}"
        );
    }
}

/// The visible lines of every fenced code block whose info string starts
/// with `rust`, one string per block.
fn rust_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut state = Fence::Outside;
    for line in markdown.lines() {
        let fence = line.trim_start().strip_prefix("```");
        state = match (state, fence) {
            (Fence::Outside, Some(info)) if info.trim().starts_with("rust") => {
                Fence::Rust(Vec::new())
            }
            (Fence::Outside, Some(_)) => Fence::Other,
            (Fence::Outside, None) => Fence::Outside,
            (Fence::Rust(lines), Some(_)) => {
                blocks.push(lines.join("\n"));
                Fence::Outside
            }
            (Fence::Rust(mut lines), None) => {
                if !is_hidden(line) {
                    lines.push(line);
                }
                Fence::Rust(lines)
            }
            (Fence::Other, Some(_)) => Fence::Outside,
            (Fence::Other, None) => Fence::Other,
        };
    }
    blocks
}

/// Where the markdown scanner is relative to fenced code blocks.
enum Fence<'a> {
    /// In prose.
    Outside,
    /// In a `rust` block, holding its visible lines so far.
    Rust(Vec<&'a str>),
    /// In a block of another language.
    Other,
}

/// Rustdoc hides lines that are `#` or start with `# ` from rendered docs.
fn is_hidden(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed == "#" || trimmed.starts_with("# ")
}

/// Indent each non-empty line by four spaces, as in a test function body.
fn indent(block: &str) -> String {
    block
        .lines()
        .map(|line| {
            if line.is_empty() {
                String::new()
            } else {
                format!("    {line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
