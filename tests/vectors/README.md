# Known-answer vectors

Fixed expected bytes for `tests/known_answers.rs`. They were produced once
from zid 0.4.0 (identical to the-grid's `crates/zid` at `ce78353`) with
ml-dsa 0.1.2 and ml-kem 0.3.4. The inputs are listed at the top of
`tests/known_answers.rs` and in each file's `#` header.

Format: `#` lines are comments; the rest is lowercase hex, 64 characters
per line. Whitespace is ignored.

| File | Bytes | Content |
| --- | --- | --- |
| `identity_verifying_key.hex` | 2593 | Tagged identity verifying key |
| `machine_public_key.hex` | 4173 | Versioned machine public key, version 1 (zid 0.4.0, read only since 0.5.0) |
| `encap_bundle.hex` | 1569 | Tagged ML-KEM-1024 ciphertext to the machine key |
| `identity_signature.hex` | 4628 | Tagged signature by the identity key |
| `machine_signature.hex` | 4628 | Tagged signature by the machine key |
| `identity_signature_ctx.hex` | 4628 | Tagged signature by the identity key under `zid:v3:identity:known-answer` (added in 0.5.0) |
| `machine_signature_ctx.hex` | 4628 | Tagged signature by the machine key under `zid:v3:machine:known-answer` (added in 0.5.0) |
| `machine_public_key_v2.hex` | 4171 | Version 2 machine public key: both keys behind their algorithm ids and u32 big-endian lengths (added in 0.5.0) |
| `hpke_pk_r.hex` | 1568 | HPKE recipient ML-KEM-1024 encapsulation key `pkRm` of draft-ietf-hpke-pq-05 A.3 (added in 0.7.0, not produced by zid) |
| `hpke_enc.hex` | 1568 | HPKE `enc` (ML-KEM-1024 ciphertext) of the same vector (added in 0.7.0) |
| `machine_certificate.hex` | 4783 | Machine certificate issued by the identity key for the machine key, signed under `zid:v3:identity:machine-cert` (added in 0.5.0) |

The two `_ctx` files were added for zid 0.5.0, which signs only under a
signing context; they were recorded once from the 0.5.0 code with the same
inputs. The 0.4.0 signatures (empty context) are kept unchanged and must
keep verifying through `verify_legacy`. No earlier file was regenerated.

`machine_public_key_v2.hex` and `machine_certificate.hex` were added for
version 3 identifiers (proposal 11), recorded once from the 0.5.0 code with
the same inputs by a throwaway test that was then deleted. zid 0.5.0 no
longer writes the version 1 encoding of `machine_public_key.hex`; the
known-answer tests read it through `MachinePublicKeyV1` and rebuild it from
the derived keys, so it is still pinned byte for byte. Its keys are the
same as in the version 2 file. The certificate is signed with hedged
ML-DSA, like the signatures, so only its verification and layout are
pinned.

The identity and machine fingerprint vectors are inline hex constants in
`tests/known_answers.rs`: 32 untagged bytes for v2 and 49 bytes (including
`0x03`) for v3. Both are independently recomputed from the pinned keys.

The keys and the encapsulation bundle are deterministic and can be
reproduced from the inputs. The signatures are hedged (randomized), so they
were made once and kept; any valid ML-DSA-87 signature would do, but these
exact bytes must keep decoding and verifying.

**A mismatch is a compatibility break.** Every user's keys, fingerprints or stored
data would change. Fix the code, or introduce a new derivation version on
purpose and keep the old one; never just regenerate these files.

The two `hpke_*.hex` files are not zid outputs: they are copied from the
published HPKE post-quantum test vectors
(<https://github.com/hpkewg/hpke-pq/blob/main/test-vectors.json>, suite
ML-KEM-1024 / HKDF-SHA384 / AES-256-GCM, base mode), with the vector's
small values inline in `src/ops/hpke.rs` and `tests/it/hpke.rs`. A mismatch
there means zid's HPKE no longer interoperates.
