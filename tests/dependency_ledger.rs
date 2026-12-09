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

use std::collections::BTreeSet;

const LOCK: &str = include_str!("../Cargo.lock");
const LEDGER: &str = include_str!("../docs/dependency-ledger.md");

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
    let quoted = |line: &str, key: &str| -> Option<String> {
        let rest = line.strip_prefix(key)?.strip_prefix(" = \"")?;
        Some(rest.strip_suffix('"')?.to_owned())
    };
    let mut out = BTreeSet::new();
    for package in LOCK.split("[[package]]").skip(1) {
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
    let (_, rest) = LEDGER
        .split_once("<!-- ledger:begin -->")
        .expect("ledger:begin marker");
    let (table, _) = rest
        .split_once("<!-- ledger:end -->")
        .expect("ledger:end marker");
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
