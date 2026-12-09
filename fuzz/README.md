# Fuzz targets

Coverage-guided fuzzing of zid with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
(libFuzzer). This directory is a package of its own, with its own
`Cargo.lock`: nothing here is part of zid's dependency graph or of a build
of zid.

## Targets

| Target | Input | What must hold |
| --- | --- | --- |
| `decoders` | Any bytes, given to every `from_bytes` | No panic. What decodes encodes back to the same bytes |
| `share_hex` | Any text, given to `ShamirShare::from_hex` | No panic. What decodes encodes back to the same text in lowercase, and to the bytes the text spells |
| `shamir` | Shares to combine, or a secret and a layout to split | `combine` succeeds exactly for 2 to 255 shares with distinct x and agrees with a second implementation; `split` succeeds exactly for `2 <= threshold <= total`; any `threshold` shares recover the secret |
| `hpke_open` | Any bytes as a sealed envelope and as a KEM bundle, for a fixed recipient | No panic. Decapsulation succeeds and is deterministic |
| `hpke_open_signed` | Any bytes as a signed envelope, for a fixed sender and recipient | No panic. Nothing opens as from another sender |
| `hpke_round_trip` | Context, associated data and plaintext | What is sealed opens to the same plaintext; an empty context is refused; nothing opens after a bit flip, or under another context or other associated data |
| `certificate_verify` | Any bytes as a certificate and as a signature; or claims and expectations | No panic. An issued certificate is accepted or rejected for exactly the reason the documented order of checks gives |

The keys are fixed (`src/lib.rs`), so an input means the same on every
machine. `examples/seed_corpus.rs` writes valid inputs for each target into
`corpus/`, which is not committed.

Not covered: the `serde` implementations (zid has no serialization format
among its dependencies to drive them with), and the key derivation and
signing paths, whose inputs have no structure to mutate; the property
tests in `tests/properties/` cover those.

## Running

```sh
rustup toolchain install nightly
cargo install --locked cargo-fuzz --version 0.13.2
fuzz/run.sh 60                 # every target, 60 seconds each
fuzz/run.sh 600 decoders       # one target
```

A failure stops the run and leaves the input in `artifacts/<target>/`.
Reproduce it with `cargo +nightly fuzz run <target> <file>`. A failure is
a finding: fix it or record it in `docs/security-review-post-quantum.md`,
and add the input as a test in `tests/` so that it runs on every change.

CI runs every target for 30 seconds on every change (`ci.yml`) and for 15
minutes daily (`assurance.yml`), with the nightly toolchain named there.

## Dependencies

The rules of [`docs/dependency-ledger.md`](../docs/dependency-ledger.md)
apply here too, and `deny.toml` in this directory is zid's policy with the
additions below. Every package that `Cargo.lock` here shares with zid's
`Cargo.lock` is locked at the same version, so the code that is fuzzed is
the code that ships. `tests/dependency_ledger.rs` in zid checks that, and
that the table lists exactly the other packages.

These six are tools: they build and drive the fuzz targets on the machine
that fuzzes. Their advisory history and publish dates were checked on
2026-12-09 (RustSec database, 1,630 advisories); their source was not
read.

<!-- fuzz-ledger:begin -->
| Crate | Version | Pulled in by | What it is | History |
| --- | --- | --- | --- | --- |
| `libfuzzer-sys` | 0.4.13 | zid-fuzz | LLVM's libFuzzer (C++ source in the crate, compiled by its build script) and the `fuzz_target!` macro | None |
| `arbitrary` | 1.5.0 | libfuzzer-sys | Turns fuzz input into typed values; the targets here take raw bytes and do not use it | None |
| `cc` | 1.11.3 | libfuzzer-sys (build) | Runs the C++ compiler on libFuzzer. Held: 1.12.0 and 1.13.0 are less than 14 days old | None |
| `find-msvc-tools` | 0.1.15 | cc | Locates the compiler on Windows. Held with `cc`: 0.1.16 and 0.1.17 are less than 14 days old | None |
| `jobserver` | 0.1.35 | cc | Shares cargo's job limit with the compiler processes | None |
| `shlex` | 2.0.1 | cc | Splits compiler flags from environment variables | RUSTSEC-2024-0006 (`quote` and `join` let some characters through unquoted), fixed in 1.3.0; locked version is past it |
<!-- fuzz-ledger:end -->
