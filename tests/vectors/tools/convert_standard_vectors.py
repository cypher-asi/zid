#!/usr/bin/env python3
"""Convert published ML-KEM-1024, ML-DSA-87 and HPKE test vectors to the
line format that ZID's tests read.

Not part of the build or of CI. Run it by hand to refresh
`tests/vectors/standard/` from a new upstream commit:

    python3 tests/vectors/tools/convert_standard_vectors.py --fetch /tmp/zid-vectors

The sources are pinned by commit below. The script downloads the JSON
files (with `--fetch`), keeps only the ML-KEM-1024, ML-DSA-87 and
ML-KEM-1024 HPKE cases, drops fields ZID cannot use (expanded private
keys, DER encodings) and writes one text file per source file.

Output format: `#` lines are comments. Records are separated by one empty
line. Every other line is `key = value`. A record whose first line is
`kind = group` holds fields shared by the test records that follow it,
until the next group.
"""

import argparse
import hashlib
import json
import pathlib
import urllib.request

WYCHEPROOF = "https://raw.githubusercontent.com/C2SP/wycheproof"
WYCHEPROOF_COMMIT = "c0cfeee0654850a5f407628a00381e6e685227cd"
ACVP = "https://raw.githubusercontent.com/usnistgov/ACVP-Server"
ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"

OUT = pathlib.Path(__file__).resolve().parent.parent / "standard"


def wycheproof(name):
    return (
        f"wp_{name}.json",
        f"{WYCHEPROOF}/{WYCHEPROOF_COMMIT}/testvectors_v1/{name}.json",
    )


def acvp(name):
    return (
        f"acvp_{name}.json",
        f"{ACVP}/{ACVP_COMMIT}/gen-val/json-files/{name}/internalProjection.json",
    )


def load(directory, source, fetch):
    filename, url = source
    path = pathlib.Path(directory) / filename
    if fetch or not path.exists():
        with urllib.request.urlopen(url, timeout=120) as response:
            path.write_bytes(response.read())
    raw = path.read_bytes()
    return json.loads(raw), url, hashlib.sha256(raw).hexdigest()


def write(name, url, digest, title, records):
    lines = [
        f"# {title}",
        f"# Source: {url}",
        f"# SHA-256 of the source file: {digest}",
        "# Converted by tests/vectors/tools/convert_standard_vectors.py; do not edit.",
        "",
    ]
    tests = 0
    for record in records:
        for key, value in record:
            value = str(value)
            assert "\n" not in value and " = " not in key
            lines.append(f"{key} = {value}".rstrip())
        lines.append("")
        tests += record[0] != ("kind", "group")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text("\n".join(lines))
    print(f"{name}: {tests} cases")


def groups(data, **wanted):
    for group in data["testGroups"]:
        if all(group.get(key) == value for key, value in wanted.items()):
            yield group


def flags(test):
    return ",".join(test.get("flags", []))


def lower(value):
    return value.lower()


def convert(directory, fetch):
    data, url, digest = load(directory, acvp("ML-KEM-keyGen-FIPS203"), fetch)
    write(
        "acvp_mlkem1024_keygen.txt", url, digest,
        "NIST ACVP ML-KEM-keyGen-FIPS203, parameter set ML-KEM-1024: (d, z) -> ek.",
        [
            [("id", t["tcId"]), ("d", lower(t["d"])), ("z", lower(t["z"])), ("ek", lower(t["ek"]))]
            for g in groups(data, parameterSet="ML-KEM-1024")
            for t in g["tests"]
        ],
    )

    data, url, digest = load(directory, acvp("ML-KEM-encapDecap-FIPS203"), fetch)
    write(
        "acvp_mlkem1024_encap.txt", url, digest,
        "NIST ACVP ML-KEM-encapDecap-FIPS203, ML-KEM-1024 encapsulation: (ek, m) -> (c, k).",
        [
            [("id", t["tcId"]), ("ek", lower(t["ek"])), ("m", lower(t["m"])),
             ("c", lower(t["c"])), ("k", lower(t["k"]))]
            for g in groups(data, parameterSet="ML-KEM-1024", function="encapsulation")
            for t in g["tests"]
        ],
    )
    write(
        "acvp_mlkem1024_ek_check.txt", url, digest,
        "NIST ACVP ML-KEM-encapDecap-FIPS203, ML-KEM-1024 encapsulation key check.",
        [
            [("id", t["tcId"]), ("passed", str(t["testPassed"]).lower()),
             ("reason", t["reason"]), ("ek", lower(t["ek"]))]
            for g in groups(data, parameterSet="ML-KEM-1024", function="encapsulationKeyCheck")
            for t in g["tests"]
        ],
    )

    data, url, digest = load(directory, acvp("ML-DSA-keyGen-FIPS204"), fetch)
    write(
        "acvp_mldsa87_keygen.txt", url, digest,
        "NIST ACVP ML-DSA-keyGen-FIPS204, parameter set ML-DSA-87: seed -> pk.",
        [
            [("id", t["tcId"]), ("seed", lower(t["seed"])), ("pk", lower(t["pk"]))]
            for g in groups(data, parameterSet="ML-DSA-87")
            for t in g["tests"]
        ],
    )

    data, url, digest = load(directory, acvp("ML-DSA-sigVer-FIPS204"), fetch)
    write(
        "acvp_mldsa87_sigver.txt", url, digest,
        "NIST ACVP ML-DSA-sigVer-FIPS204, ML-DSA-87, external interface, pure (no pre-hash).",
        [
            [("id", t["tcId"]), ("passed", str(t["testPassed"]).lower()),
             ("reason", t["reason"]), ("pk", lower(t["pk"])),
             ("message", lower(t["message"])), ("context", lower(t["context"])),
             ("signature", lower(t["signature"]))]
            for g in groups(data, parameterSet="ML-DSA-87", signatureInterface="external",
                            preHash="pure")
            for t in g["tests"]
        ],
    )

    data, url, digest = load(directory, wycheproof("mlkem_1024_keygen_seed_test"), fetch)
    write(
        "wycheproof_mlkem1024_keygen_seed.txt", url, digest,
        "Wycheproof mlkem_1024_keygen_seed_test: seed (d ‖ z) -> ek.",
        [
            [("id", t["tcId"]), ("result", t["result"]), ("seed", t["seed"]), ("ek", t["ek"])]
            for g in groups(data, parameterSet="ML-KEM-1024")
            for t in g["tests"]
        ],
    )

    data, url, digest = load(directory, wycheproof("mlkem_1024_test"), fetch)
    write(
        "wycheproof_mlkem1024_decaps.txt", url, digest,
        "Wycheproof mlkem_1024_test: seed -> ek, then decapsulate c -> K.",
        [
            [("id", t["tcId"]), ("result", t["result"]), ("flags", flags(t)),
             ("comment", t.get("comment", "")), ("seed", t["seed"]),
             ("ek", t.get("ek", "")), ("c", t["c"]), ("K", t["K"])]
            for g in groups(data, parameterSet="ML-KEM-1024")
            for t in g["tests"]
        ],
    )

    data, url, digest = load(directory, wycheproof("mlkem_1024_encaps_test"), fetch)
    write(
        "wycheproof_mlkem1024_encaps.txt", url, digest,
        "Wycheproof mlkem_1024_encaps_test: (ek, m) -> (c, K), with invalid keys.",
        [
            [("id", t["tcId"]), ("result", t["result"]), ("flags", flags(t)),
             ("comment", t.get("comment", "")), ("m", t["m"]), ("ek", t["ek"]),
             ("c", t["c"]), ("K", t["K"])]
            for g in groups(data, parameterSet="ML-KEM-1024")
            for t in g["tests"]
        ],
    )

    data, url, digest = load(directory, wycheproof("mldsa_87_verify_test"), fetch)
    records = []
    for g in data["testGroups"]:
        records.append([("kind", "group"), ("pk", g["publicKey"])])
        for t in g["tests"]:
            records.append(
                [("id", t["tcId"]), ("result", t["result"]), ("flags", flags(t)),
                 ("comment", t.get("comment", "")), ("msg", t["msg"]),
                 ("ctx", t.get("ctx", "")), ("sig", t["sig"])]
            )
    write(
        "wycheproof_mldsa87_verify.txt", url, digest,
        "Wycheproof mldsa_87_verify_test: verify (pk, msg, ctx, sig).",
        records,
    )

    for name, title in [
        ("hpke_mlkem1024_encap_test", "sender side, deterministic encapsulation from ikmE"),
        ("hpke_mlkem1024_decrypt_test", "recipient side"),
    ]:
        data, url, digest = load(directory, wycheproof(name), fetch)
        records = []
        for g in data["testGroups"]:
            records.append(
                [("kind", "group"), ("kem_id", g["kemId"]), ("kdf_id", g["kdfId"]),
                 ("aead_id", g["aeadId"])]
            )
            for t in g["tests"]:
                records.append(
                    [("id", t["tcId"]), ("result", t["result"]), ("flags", flags(t)),
                     ("comment", t.get("comment", ""))]
                    + [(key, t.get(key, "")) for key in
                       ("skRm", "pkRm", "ikmE", "info", "aad", "enc", "ct", "pt")]
                )
        write(f"wycheproof_{name.removesuffix('_test')}.txt", url, digest,
              f"Wycheproof {name}: HPKE base mode with ML-KEM-1024, {title}.", records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("directory", help="where the downloaded JSON files are kept")
    parser.add_argument("--fetch", action="store_true", help="download even if a file exists")
    arguments = parser.parse_args()
    pathlib.Path(arguments.directory).mkdir(parents=True, exist_ok=True)
    convert(arguments.directory, arguments.fetch)
