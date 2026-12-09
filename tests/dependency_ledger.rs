//! `docs/dependency-ledger.md` must list exactly the packages of
//! `Cargo.lock`, at the locked versions.
//!
//! The ledger says why every dependency is there and what is publicly
//! known against it. This test is what makes it binding: a dependency
//! cannot be added, removed or moved to another version without the
//! ledger being edited in the same change, and that edit is where the
//! review happens (changelog read, advisories checked, vectors rerun).
//! It checks names, versions and roles; the judgement in the other columns
//! is the reviewer's.
//!
//! The allowlist of crate names in `deny.toml` must be the ledger's crates
//! too, so that `cargo deny` admits exactly what the ledger describes.
//!
//! The fuzz targets in `fuzz/` are a package with a lock file of its own.
//! It must lock every package it shares with zid at zid's version (what
//! is fuzzed is what ships), list the rest in `fuzz/README.md`, and keep
//! zid's cargo-deny policy.

use std::collections::BTreeSet;

const LOCK: &str = include_str!("../Cargo.lock");
const LEDGER: &str = include_str!("../docs/dependency-ledger.md");
const DENY: &str = include_str!("../deny.toml");
const FUZZ_LOCK: &str = include_str!("../fuzz/Cargo.lock");
const FUZZ_LEDGER: &str = include_str!("../fuzz/README.md");
const FUZZ_DENY: &str = include_str!("../fuzz/deny.toml");

const ROLES: [&str; 6] = [
    "shipped",
    "shipped (serde)",
    "shipped (target)",
    "build",
    "tests",
    "lock-only",
];

/// `(name, version)` of every `[[package]]` in Cargo.lock except zid.
fn locked() -> BTreeSet<(String, String)> {
    packages(LOCK)
}

/// `(name, version)` of every `[[package]]` in a lock file except zid.
fn packages(lock: &str) -> BTreeSet<(String, String)> {
    let quoted = |line: &str, key: &str| -> Option<String> {
        let rest = line.strip_prefix(key)?.strip_prefix(" = \"")?;
        Some(rest.strip_suffix('"')?.to_owned())
    };
    let mut out = BTreeSet::new();
    for package in lock.split("[[package]]").skip(1) {
        let mut lines = package.lines().filter(|line| !line.is_empty());
        let name = lines.next().and_then(|line| quoted(line, "name"));
        let version = lines.next().and_then(|line| quoted(line, "version"));
        let (Some(name), Some(version)) = (name, version) else {
            panic!("Cargo.lock: a package without name and version:\n{package}");
        };
        if name != "zid" {
            assert!(out.insert((name, version)), "Cargo.lock: duplicate package");
        }
    }
    out
}

/// The rows between the ledger markers, as their cells.
fn ledger_rows() -> Vec<Vec<String>> {
    table_rows(LEDGER, "ledger")
}

/// The rows of the table between `<!-- {marker}:begin -->` and
/// `<!-- {marker}:end -->`, as their cells.
fn table_rows(document: &str, marker: &str) -> Vec<Vec<String>> {
    let (_, rest) = document
        .split_once(&format!("<!-- {marker}:begin -->"))
        .expect("begin marker");
    let (table, _) = rest
        .split_once(&format!("<!-- {marker}:end -->"))
        .expect("end marker");
    table
        .lines()
        .filter(|line| line.starts_with('|'))
        .skip(2) // header and separator
        .map(|line| {
            line.trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_owned())
                .collect()
        })
        .collect()
}

/// The quoted names of the `allow = [...]` list that follows `marker` in
/// a cargo-deny configuration.
fn allowlist(config: &str, marker: &str) -> BTreeSet<String> {
    let (_, rest) = config.split_once(marker).expect("allowlist marker");
    let (_, rest) = rest.split_once("\nallow = [\n").expect("allow list");
    let (list, _) = rest.split_once("\n]\n").expect("end of the allow list");
    list.lines()
        .map(|line| {
            line.trim()
                .strip_prefix('"')
                .and_then(|name| name.strip_suffix("\","))
                .unwrap_or_else(|| panic!("allow list: not a quoted name: {line}"))
                .to_owned()
        })
        .collect()
}

#[test]
fn allowlist_in_deny_toml_is_the_ledger() {
    // `lock-only` crates are never in the graph that cargo-deny checks.
    let mut expected: BTreeSet<String> = ledger_rows()
        .into_iter()
        .filter(|row| row[2] != "lock-only")
        .map(|row| row[0].trim_matches('`').to_owned())
        .collect();
    expected.insert("zid".to_owned());

    let allowed = allowlist(DENY, "\n[bans]\n");
    let missing: Vec<_> = expected.difference(&allowed).collect();
    let extra: Vec<_> = allowed.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "the allowlist in deny.toml is not the crates of the ledger.\n\
         In the ledger but not allowed: {missing:?}\n\
         Allowed but not in the ledger: {extra:?}"
    );
}

#[test]
fn dependency_ledger_matches_cargo_lock() {
    let locked = locked();
    assert!(locked.len() > 40, "Cargo.lock was not parsed");

    let mut listed = BTreeSet::new();
    for row in ledger_rows() {
        let [name, version, role, pulled_in_by, what, history] = row.as_slice() else {
            panic!("ledger row does not have six cells: {row:?}");
        };
        let name = name
            .strip_prefix('`')
            .and_then(|n| n.strip_suffix('`'))
            .unwrap_or_else(|| panic!("ledger: crate name must be in backticks: {name}"));
        assert!(
            ROLES.contains(&role.as_str()),
            "ledger: {name} has unknown role {role:?}"
        );
        for (column, cell) in [
            ("Pulled in by", pulled_in_by),
            ("What it is", what),
            ("History", history),
        ] {
            assert!(!cell.is_empty(), "ledger: {name} has an empty {column}");
        }
        assert!(
            listed.insert((name.to_owned(), version.clone())),
            "ledger: {name} {version} is listed twice"
        );
    }

    let missing: Vec<_> = locked.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&locked).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "docs/dependency-ledger.md does not match Cargo.lock.\n\
         In Cargo.lock but not in the ledger: {missing:?}\n\
         In the ledger but not in Cargo.lock: {stale:?}\n\
         Review the change (changelog, advisories, published vectors), then \
         update the ledger row. See the rules at the top of the ledger."
    );
}

#[test]
fn dependency_ledger_covers_the_fuzz_lock() {
    let zid = locked();
    let fuzz = packages(FUZZ_LOCK);
    assert!(fuzz.len() > 40, "fuzz/Cargo.lock was not parsed");
    let zid_names: BTreeSet<&str> = zid.iter().map(|(name, _)| name.as_str()).collect();

    // A package of both lock files has zid's version in both.
    let moved: Vec<_> = fuzz
        .iter()
        .filter(|package| zid_names.contains(package.0.as_str()) && !zid.contains(package))
        .collect();
    assert!(
        moved.is_empty(),
        "fuzz/Cargo.lock locks these at another version than Cargo.lock: {moved:?}\n\
         Move them with `cargo update --manifest-path fuzz/Cargo.toml -p NAME --precise VERSION`."
    );

    // The others are the rows of fuzz/README.md.
    let extra: BTreeSet<(String, String)> = fuzz
        .into_iter()
        .filter(|(name, _)| !zid_names.contains(name.as_str()) && name != "zid-fuzz")
        .collect();
    let mut listed = BTreeSet::new();
    for row in table_rows(FUZZ_LEDGER, "fuzz-ledger") {
        let [name, version, pulled_in_by, what, history] = row.as_slice() else {
            panic!("fuzz ledger row does not have five cells: {row:?}");
        };
        for cell in [pulled_in_by, what, history] {
            assert!(!cell.is_empty(), "fuzz ledger: {name} has an empty cell");
        }
        listed.insert((name.trim_matches('`').to_owned(), version.clone()));
    }
    assert_eq!(
        extra, listed,
        "the table in fuzz/README.md (right) does not list the packages that only \
         fuzz/Cargo.lock has (left)"
    );
}

#[test]
fn fuzz_deny_toml_is_zids_policy() {
    // The same lines, apart from the header comment, the marked license
    // exception, the allowlist and blank lines.
    let policy = |config: &str| -> Vec<String> {
        let (_, body) = config.split_once("\n[graph]\n").expect("[graph]");
        let body = match body.split_once("# fuzz-only:begin\n") {
            Some((before, rest)) => {
                let (_, after) = rest.split_once("# fuzz-only:end\n").expect("fuzz-only:end");
                format!("{before}{after}")
            }
            None => body.to_owned(),
        };
        let (before, rest) = body.split_once("\nallow = [\n").expect("first allow list");
        let (licenses, rest) = rest.split_once("\n[bans]\n").expect("[bans]");
        let (bans, rest) = rest.split_once("\nallow = [\n").expect("allowlist");
        let (_, after) = rest.split_once("\n]\n").expect("end of the allowlist");
        format!("{before}\n{licenses}\n{bans}\n{after}")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_owned)
            .collect()
    };
    let (zid, fuzz) = (policy(DENY), policy(FUZZ_DENY));
    for (number, (ours, theirs)) in zid.iter().zip(&fuzz).enumerate() {
        assert_eq!(
            ours, theirs,
            "deny.toml and fuzz/deny.toml differ at policy line {number}"
        );
    }
    assert_eq!(zid.len(), fuzz.len());
    // The comparison covered the bans and the sources, not two empty lists.
    for needle in ["curve25519-dalek", "unknown-registry", "yanked"] {
        assert!(zid.iter().any(|line| line.contains(needle)), "{needle}");
    }

    // The fuzz allowlist is the packages of fuzz/Cargo.lock, without the
    // ones that zid's ledger marks as never built.
    let lock_only: BTreeSet<String> = ledger_rows()
        .into_iter()
        .filter(|row| row[2] == "lock-only")
        .map(|row| row[0].trim_matches('`').to_owned())
        .collect();
    let mut expected: BTreeSet<String> = packages(FUZZ_LOCK)
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| !lock_only.contains(name))
        .collect();
    expected.insert("zid".to_owned());
    assert_eq!(allowlist(FUZZ_DENY, "\n[bans]\n"), expected);
}
