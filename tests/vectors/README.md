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
| `machine_public_key.hex` | 4173 | Versioned machine public key, version 1 (zid 0.4.0; read only from 0.5.0, refused since 0.8.0) |
| `encap_bundle.hex` | 1569 | Tagged ML-KEM-1024 ciphertext to the machine key |
| `identity_signature.hex` | 4628 | Tagged signature by the identity key, empty context (zid 0.4.0; verifies under no context since 0.8.0) |
| `machine_signature.hex` | 4628 | Tagged signature by the machine key, empty context (zid 0.4.0; verifies under no context since 0.8.0) |
| `identity_signature_ctx.hex` | 4628 | Tagged signature by the identity key under `zid:v3:identity:known-answer` (added in 0.5.0) |
| `machine_signature_ctx.hex` | 4628 | Tagged signature by the machine key under `zid:v3:machine:known-answer` (added in 0.5.0) |
| `machine_public_key_v2.hex` | 4171 | Version 2 machine public key: both keys behind their algorithm ids and u32 big-endian lengths (added in 0.5.0) |
| `hpke_pk_r.hex` | 1568 | HPKE recipient ML-KEM-1024 encapsulation key `pkRm` of draft-ietf-hpke-pq-05 A.3 (added in 0.7.0, not produced by zid) |
| `hpke_enc.hex` | 1568 | HPKE `enc` (ML-KEM-1024 ciphertext) of the same vector (added in 0.7.0) |
| `machine_certificate.hex` | 4807 | Machine certificate, version 2, issued by the identity key for the machine key with a serial and a validity, signed under `zid:v3:identity:machine-cert` (replaced in 0.8.0) |
| `sealed_envelope.hex` | 1619 | HPKE envelope version 2 sealed to the machine key in the context `zid-kat:hpke` (added in 0.8.0) |
| `signed_envelope.hex` | 6263 | Signed HPKE envelope from the machine key to the machine key of the next epoch (added in 0.8.0) |
| `machine_certificate_v1.hex` | 4783 | The version 1 machine certificate of 0.5.0, unchanged; refused since 0.8.0 |

The two `_ctx` files were added for zid 0.5.0, which signs only under a
signing context; they were recorded once from the 0.5.0 code with the same
inputs. The 0.4.0 signatures (empty context) are kept unchanged. Until
0.7.1 they had to verify through `verify_legacy`. 0.8.0 removed it: the
known-answer tests now check with `ml-dsa` directly that they are still
valid empty-context signatures, and require that zid verifies them under
no signing context. No earlier file was regenerated.

`machine_public_key_v2.hex` and `machine_certificate.hex` were added for
version 3 identifiers (proposal 11), recorded once from the 0.5.0 code with
the same inputs by a throwaway test that was then deleted. zid 0.5.0 no
longer writes the version 1 encoding of `machine_public_key.hex`, and
0.8.0 no longer reads it (`MachinePublicKeyV1` is removed). The
known-answer tests rebuild it by hand from the derived keys, so it is
still pinned byte for byte and still pins the derived keys to 0.4.0, and
they require that `MachinePublicKey::from_bytes` refuses it. Its keys are
the same as in the version 2 file. The certificate is signed with hedged
ML-DSA, like the signatures, so only its verification and layout are
pinned.

zid 0.8.0 changed the certificate encoding to version 2 (serial,
`not_before`, `not_after`). The 0.5.0 certificate was renamed to
`machine_certificate_v1.hex` without a changed byte, and the known-answer
tests require that it is refused. `machine_certificate.hex` is a new
version 2 certificate for the same keys and ids, issued once by the 0.8.0
code in a throwaway test that was then deleted; the claims are in its
header.

`sealed_envelope.hex` and `signed_envelope.hex` were recorded once from
the 0.8.0 code in a throwaway test that was then deleted. Encapsulation,
the message id and the signature are randomized, so the known-answer tests
pin that the stored bytes decode, verify and decrypt, and where each field
sits. The deterministic part (the HPKE `info` layout and the ciphertext
for fixed encapsulation randomness) is pinned by known answers in
`src/ops/hpke.rs`, whose ciphertexts were recomputed outside zid.

The identity and machine fingerprint vectors are inline hex constants in
`tests/known_answers.rs`: 49 bytes (including `0x03`), independently
recomputed from the pinned keys. The 32-byte version 2 fingerprints that
zid 0.4.0 computed for the same keys are kept as constants too; since
0.8.0 the tests require that they do not decode.

The Shamir shares are inline hex constants in `tests/known_answers.rs`
too. The 2-of-3 split of the root key that zid 0.4.0 made (34 bytes each,
`index ‖ y ‖ x`, no checksum) is kept unchanged; since 0.9.0 the tests
require that it does not decode. Its points are stored again as 38-byte
shares, `0x01 ‖ x ‖ y ‖ checksum`, with the checksum computed outside
zid, and those must recover the pinned root key.

The keys and the encapsulation bundle are deterministic and can be
reproduced from the inputs. The signatures are hedged (randomized), so they
were made once and kept; any valid ML-DSA-87 signature would do, but these
exact bytes must keep decoding, and the ones under a signing context must
keep verifying.

**A mismatch is a compatibility break.** Every user's keys, fingerprints or stored
data would change. Fix the code, or introduce a new derivation version on
purpose and keep the old one; never just regenerate these files.

The two `hpke_*.hex` files are not zid outputs: they are copied from the
published HPKE post-quantum test vectors
(<https://github.com/hpkewg/hpke-pq/blob/main/test-vectors.json>, suite
ML-KEM-1024 / HKDF-SHA384 / AES-256-GCM, base mode), with the vector's
small values inline in `src/ops/hpke.rs` and `tests/it/hpke.rs`. A mismatch
there means zid's HPKE no longer interoperates.

## Published vectors (`standard/`)

`standard/` holds test vectors that zid did not produce: NIST ACVP and
Wycheproof vectors for ML-KEM-1024, ML-DSA-87 and HPKE base mode with
ML-KEM-1024 / HKDF-SHA384 / AES-256-GCM. `src/standard_vectors.rs` runs
them through the functions zid itself calls (added in 0.7.1).

| File | Cases | Checks |
| --- | --- | --- |
| `acvp_mlkem1024_keygen.txt` | 25 | seed `d ‖ z` gives the encapsulation key |
| `acvp_mlkem1024_encap.txt` | 25 | key and `m` give the ciphertext and shared secret |
| `acvp_mlkem1024_ek_check.txt` | 10 | encapsulation keys that must be accepted or refused |
| `acvp_mldsa87_keygen.txt` | 25 | seed gives the verifying key |
| `acvp_mldsa87_sigver.txt` | 15 | signatures with a context that must verify or fail |
| `wycheproof_mlkem1024_keygen_seed.txt` | 100 | seed gives the encapsulation key |
| `wycheproof_mlkem1024_decaps.txt` | 202 | decapsulation, implicit rejection, wrong lengths |
| `wycheproof_mlkem1024_encaps.txt` | 269 | encapsulation, unreduced and wrong-length keys |
| `wycheproof_mldsa87_verify.txt` | 241 | boundary signatures, bad hints, norms, contexts, keys |
| `wycheproof_hpke_mlkem1024_encap.txt` | 22 | HPKE sender side with fixed `ikmE` |
| `wycheproof_hpke_mlkem1024_decrypt.txt` | 45 | HPKE recipient side, altered `enc`, ciphertext, `info`, `aad` |

Sources, pinned by commit in `tools/convert_standard_vectors.py` and named
with the SHA-256 of the source file in each file's header:

- <https://github.com/usnistgov/ACVP-Server> at `c719d09ba78c58c8a2083f0967c23fafb2e088bc`,
  `gen-val/json-files/*/internalProjection.json`.
- <https://github.com/C2SP/wycheproof> at `c0cfeee0654850a5f407628a00381e6e685227cd`,
  `testvectors_v1/`.

The converter keeps only the ML-KEM-1024 and ML-DSA-87 groups, drops
fields zid has no use for (expanded private keys, DER encodings) and
rewrites the JSON as `key = value` lines so the tests need no JSON
parser. It changes no value. To refresh from a newer upstream commit,
change the two commit ids in the script and run it with `--fetch`.

**These tests gate every change of the `ml-kem` and `ml-dsa` pins**: run
them before and after, and do not update if one fails.

Not covered by published vectors: signing known answers (zid signs hedged
only, so its signatures are not reproducible), the ACVP pre-hash and
internal-interface groups (zid does not offer them), and Wycheproof's HPKE
multi-message sequences (zid is single shot).
