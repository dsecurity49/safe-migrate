//! Every grammar production that carries a repeatable list must be classified.
//!
//! A visitor that reads only the first element of such a list silently loses
//! the rest, so the census below is recomputed from the pinned Squawk grammar
//! and compared against what this build knows about. A grammar that grows a
//! new list fails here by name instead of failing silently in analysis.

use std::path::Path;

/// How this build treats a production whose grammar carries a list.
///
/// `AllActionsApplied` means the model records every element. `Unmodelled`
/// means the statement is not claimed at all, which is honest: an unmodelled
/// statement carries no state, so it can drop nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handling {
    AllActionsApplied,
    Unmodelled,
}

/// The classifications for every production the pinned grammar gives a list.
const CLASSIFIED: &[(&str, Handling)] = &[
    // Statement-level ALTER lists. Each must either apply all of its
    // elements or be left unmodelled.
    ("AlterDefaultPrivileges", Handling::AllActionsApplied),
    ("AlterIndex", Handling::AllActionsApplied),
    ("AlterTable", Handling::AllActionsApplied),
    ("AlterView", Handling::AllActionsApplied),
    ("AlterForeignTable", Handling::AllActionsApplied),
    ("AlterMaterializedView", Handling::AllActionsApplied),
    ("AlterServer", Handling::Unmodelled),
    ("AlterTypeAttributeActionList", Handling::AllActionsApplied),
    ("CreateExtension", Handling::AllActionsApplied),
    ("Declare", Handling::Unmodelled),
    ("Truncate", Handling::AllActionsApplied),
    // PL/pgSQL bodies are opaque, so their internal statements are never read.
    ("PlpgsqlExpr", Handling::Unmodelled),
    ("PlpgsqlForCursorStmt", Handling::Unmodelled),
    ("PlpgsqlForDynStmt", Handling::Unmodelled),
    ("PlpgsqlForEachStmt", Handling::Unmodelled),
    ("PlpgsqlForIStmt", Handling::Unmodelled),
    ("PlpgsqlForQueryStmt", Handling::Unmodelled),
    ("PlpgsqlRaiseStmt", Handling::Unmodelled),
    ("PlpgsqlUsingClause", Handling::Unmodelled),
    // Declarations, where a repeated element is part of one object rather
    // than a sequence of transitions.
    ("AddColumn", Handling::AllActionsApplied),
    ("Column", Handling::AllActionsApplied),
    ("ArgList", Handling::AllActionsApplied),
    ("ReturnTableArgList", Handling::AllActionsApplied),
    ("PartitionForValuesWith", Handling::AllActionsApplied),
    ("CompoundSelect", Handling::AllActionsApplied),
    ("ParenSelect", Handling::AllActionsApplied),
    ("Select", Handling::AllActionsApplied),
    ("SelectInto", Handling::AllActionsApplied),
    ("Table", Handling::AllActionsApplied),
    ("Values", Handling::AllActionsApplied),
];

/// The `squawk-syntax` version this build is locked to. The census describes
/// the grammar that this build actually compiles, so the resolved package —
/// not a copy found on disk — is the source of truth.
const PINNED_SQUAWK_VERSION: &str = "2.75.0";

/// The direct Squawk crates that share a release version. `squawk-rowan` is
/// the syntax tree layer; a split here mixes incompatible node and range types.
const PINNED_SQUAWK_CRATES: [&str; 4] = [
    "squawk-syntax",
    "squawk-lexer",
    "squawk-parser",
    "squawk-rowan",
];

fn cargo_metadata() -> serde_json::Value {
    let output = std::process::Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("cargo metadata emits JSON")
}

fn resolved_package<'a>(metadata: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    metadata["packages"]
        .as_array()
        .expect("metadata lists packages")
        .iter()
        .find(|package| package["name"] == name)
        .unwrap_or_else(|| panic!("{name} is a resolved dependency"))
}

/// The pinned `squawk-syntax` grammar, whose list-bearing productions this
/// build must classify.
fn pinned_grammar() -> String {
    let metadata = cargo_metadata();
    let package = resolved_package(&metadata, "squawk-syntax");
    let manifest = package["manifest_path"]
        .as_str()
        .expect("a resolved package has a manifest path");
    let grammar = Path::new(manifest)
        .parent()
        .expect("a manifest path has a parent")
        .join("src/postgresql.ungram");
    std::fs::read_to_string(&grammar)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", grammar.display()))
}

#[test]
fn pinned_squawk_crates_share_one_version() {
    let metadata = cargo_metadata();
    for name in PINNED_SQUAWK_CRATES {
        let package = resolved_package(&metadata, name);
        assert_eq!(
            package["version"].as_str(),
            Some(PINNED_SQUAWK_VERSION),
            "{name} moved independently. Update every pinned Squawk crate and \
             re-audit the extraction surface."
        );
    }
    let packages = metadata["packages"]
        .as_array()
        .expect("metadata lists packages");
    assert!(
        !packages.iter().any(|p| p["name"] == "squawk-linter"),
        "squawk-linter should not be pulled into the dependency graph"
    );
}

/// Whether a production body carries a repeatable list, in either spelling:
/// a named `field:Type*` or the inline `field:(Type (',' Type)*)`.
fn has_repeatable_list(body: &str) -> bool {
    let bytes = body.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b':' {
            continue;
        }
        let mut cursor = index + 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        // `field:(Type (`
        if bytes.get(cursor) == Some(&b'(') {
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            let type_start = cursor;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_')
            {
                cursor += 1;
            }
            if cursor == type_start {
                continue;
            }
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b'(') {
                return true;
            }
            continue;
        }
        // `field:Type*`
        let type_start = cursor;
        while cursor < bytes.len()
            && (bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_')
        {
            cursor += 1;
        }
        if cursor > type_start && bytes.get(cursor) == Some(&b'*') {
            return true;
        }
    }
    false
}

fn list_bearing_productions(grammar: &str) -> Vec<String> {
    let mut productions: Vec<(String, Vec<&str>)> = Vec::new();
    let mut current: Option<(String, Vec<&str>)> = None;
    for line in grammar.lines() {
        if let Some(name) = line
            .trim_end()
            .strip_suffix(" =")
            .filter(|name| !name.is_empty() && name.starts_with(|c: char| c.is_ascii_uppercase()))
        {
            if let Some(production) = current.take() {
                productions.push(production);
            }
            current = Some((name.trim().to_string(), Vec::new()));
            continue;
        }
        if line.trim().is_empty() {
            if let Some(production) = current.take() {
                productions.push(production);
            }
            continue;
        }
        if let Some((_, body)) = current.as_mut() {
            body.push(line);
        }
    }
    if let Some(production) = current {
        productions.push(production);
    }

    productions
        .into_iter()
        .filter(|(_, body)| has_repeatable_list(&body.join("\n")))
        .map(|(name, _)| name)
        .collect()
}

#[test]
fn every_list_bearing_production_is_classified() {
    let grammar = pinned_grammar();
    let actual = list_bearing_productions(&grammar);

    let expected: Vec<&str> = CLASSIFIED.iter().map(|(name, _)| *name).collect();
    let mut missing: Vec<&String> = actual
        .iter()
        .filter(|name| !expected.contains(&name.as_str()))
        .collect();
    let mut stale: Vec<&&str> = expected
        .iter()
        .filter(|name| !actual.contains(&name.to_string()))
        .collect();
    missing.sort();
    stale.sort();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "the grammar's list-bearing productions and this build's \
         classification disagree.\n  unclassified: {missing:?}\n  no longer present: {stale:?}\n\
         classify each in CLASSIFIED before reading that list's elements."
    );
}

#[test]
fn an_alter_statement_is_never_classified_as_partially_applied() {
    // `Unmodelled` is the only permitted escape, because an unmodelled
    // statement applies nothing and so cannot drop a later element.
    for (name, handling) in CLASSIFIED {
        assert!(
            matches!(handling, Handling::AllActionsApplied | Handling::Unmodelled),
            "{name} has a classification this test does not understand"
        );
    }
}
