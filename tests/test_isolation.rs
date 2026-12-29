//! Test-isolation and repository-hygiene invariants.
//!
//! `DATABASE_URL` and the live test database are process-wide resources shared
//! by every test in the binary. A test that reads the URL without the shared
//! lock races with the tests that replace or remove it, and silently changes
//! behaviour depending on scheduling; that showed up as a suite that failed a
//! different handful of tests on each run. These tests make the rule mechanical
//! instead of a convention, alongside automated checks that `CONTRIBUTING.md`
//! paths and module naming rules stay synchronized with the tree.

mod test_isolation_tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn rust_sources_under(dir: &Path, out: &mut Vec<PathBuf>) {
        let entries = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()));
        for entry in entries {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                rust_sources_under(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    fn all_rust_sources() -> Vec<PathBuf> {
        let mut out = Vec::new();
        for dir in ["tests", "src"] {
            rust_sources_under(&repo_root().join(dir), &mut out);
        }
        assert!(!out.is_empty(), "no Rust sources discovered");
        out
    }

    fn relative(path: &Path) -> String {
        path.strip_prefix(repo_root())
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned()
    }

    fn backticked_spans(line: &str) -> Vec<&str> {
        let mut spans = Vec::new();
        let mut rest = line;
        while let Some(start) = rest.find('`') {
            let after_start = &rest[start + 1..];
            let Some(end) = after_start.find('`') else {
                break;
            };
            spans.push(&after_start[..end]);
            rest = &after_start[end + 1..];
        }
        spans
    }

    /// Reading `DATABASE_URL` from the environment is only safe while holding
    /// the shared lock, so test code must go through `LiveDatabaseGuard`.
    /// Production may read it; the guard is the single place that may.
    #[test]
    fn only_production_and_the_live_guard_read_database_url_from_the_environment() {
        const ALLOWED: [&str; 2] = ["src/_internal/sync/mod.rs", "src/_internal/test_support.rs"];

        let offenders: Vec<String> = all_rust_sources()
            .into_iter()
            .filter(|path| {
                let rel = relative(path);
                !ALLOWED.contains(&rel.as_str())
            })
            .filter(|path| {
                std::fs::read_to_string(path)
                    .map(|source| {
                        source.contains("var(\"DATABASE_URL\")")
                            || source.contains("var_os(\"DATABASE_URL\")")
                    })
                    .unwrap_or(false)
            })
            .map(|path| relative(&path))
            .collect();

        assert!(
            offenders.is_empty(),
            "these files read DATABASE_URL from the environment without the live-database \
             guard, so they race with tests that replace or remove it. Use \
             `crate::internal_tests::live_database_test_lock()` and read the URL through \
             `LiveDatabaseGuard::url()`: {offenders:?}"
        );
    }

    /// A live test that does not take the guard can collide with another live
    /// test over the shared disposable fixtures.
    #[test]
    fn every_live_test_file_takes_the_live_database_guard() {
        // A live suite is a unit: `tests/live_x.rs` or the `tests/live_x/`
        // directory that replaces it when the suite grows submodules. The
        // guard may live in any file of the unit.
        let mut units: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for path in all_rust_sources() {
            let rel = relative(&path);
            if !rel.starts_with("tests/live_") || !rel.ends_with(".rs") {
                continue;
            }
            let unit = match rel
                .strip_prefix("tests/")
                .and_then(|rest| rest.split_once('/'))
            {
                Some((directory, _)) => format!("tests/{directory}"),
                None => rel.clone(),
            };
            units.entry(unit).or_default().push(path);
        }

        assert!(!units.is_empty(), "no live test files discovered");

        let offenders: Vec<String> = units
            .into_iter()
            .filter(|(_, files)| {
                !files.iter().any(|path| {
                    // A file may read the URL only through the guard, so requiring
                    // the guard to appear is the whole check.
                    std::fs::read_to_string(path)
                        .expect("read live test file")
                        .contains("live_database_test_lock")
                })
            })
            .map(|(unit, _)| unit)
            .collect();

        assert!(
            offenders.is_empty(),
            "live test files must hold `live_database_test_lock()`: {offenders:?}"
        );
    }

    /// Guards must be bound to a name, not created and dropped immediately: a
    /// bare `live_database_test_lock();` releases the lock before the test body
    /// and serializes nothing.
    #[test]
    fn live_database_guard_is_bound_to_a_let_binding() {
        let offenders: Vec<String> = all_rust_sources()
            .into_iter()
            .filter(|path| relative(path).starts_with("tests/live_"))
            .filter(|path| {
                let source = std::fs::read_to_string(path).expect("read live test file");
                source.lines().any(|line| {
                    let trimmed = line.trim();
                    trimmed.starts_with("crate::internal_tests::live_database_test_lock()")
                        || trimmed.starts_with("live_database_test_lock()")
                })
            })
            .map(|path| relative(&path))
            .collect();

        assert!(
            offenders.is_empty(),
            "bind the guard (`let _guard = ...`) so it lives for the test body: {offenders:?}"
        );
    }

    /// Every file or directory path referenced in `CONTRIBUTING.md` must exist
    /// on disk so the onboarding map and checklists never drift from the tree.
    #[test]
    fn contributing_md_referenced_paths_exist() {
        const FORBIDDEN_NEGATIVE_EXAMPLES: [&str; 3] = ["finish.rs", "*_more.rs", "*_advanced.rs"];
        let root = repo_root();
        let contributing =
            std::fs::read_to_string(root.join("CONTRIBUTING.md")).expect("read CONTRIBUTING.md");
        let mut missing = Vec::new();
        let mut checked = 0usize;

        for (line_idx, line) in contributing.lines().enumerate() {
            let line_no = line_idx + 1;
            let row_base_dir = if line.trim_start().starts_with('|') {
                line.split('|')
                    .nth(1)
                    .and_then(|first_col| backticked_spans(first_col).into_iter().next())
                    .filter(|span| span.ends_with('/'))
            } else {
                None
            };

            for span in backticked_spans(line) {
                if FORBIDDEN_NEGATIVE_EXAMPLES.contains(&span) {
                    continue;
                }
                for token in span.split_whitespace() {
                    let candidate =
                        token.trim_matches(|ch: char| matches!(ch, '(' | ')' | ',' | ';'));
                    if candidate.is_empty()
                        || FORBIDDEN_NEGATIVE_EXAMPLES.contains(&candidate)
                        || candidate.contains('*')
                    {
                        continue;
                    }
                    if candidate.contains("<domain>") {
                        let parent = candidate
                            .split("<domain>")
                            .next()
                            .unwrap_or_default()
                            .trim_end_matches(|ch: char| ch != '/');
                        checked += 1;
                        if !root.join(parent).exists() {
                            missing
                                .push(format!("line {line_no}: `{candidate}` (parent `{parent}`)"));
                        }
                        continue;
                    }
                    let is_repo_prefixed = candidate.starts_with("src/")
                        || candidate.starts_with("tests/")
                        || candidate.starts_with("live_tests/")
                        || candidate.starts_with("scripts/")
                        || candidate.starts_with("docs/")
                        || matches!(candidate, "CHANGELOG.md" | "CONTRIBUTING.md" | "Cargo.toml");
                    if is_repo_prefixed {
                        checked += 1;
                        if !root.join(candidate).exists() {
                            missing.push(format!("line {line_no}: `{candidate}`"));
                        }
                    } else if let Some(base_dir) = row_base_dir {
                        let is_relative_entry = candidate.ends_with(".rs")
                            || candidate.ends_with(".sql")
                            || candidate.ends_with(".json")
                            || candidate.ends_with(".cache")
                            || (candidate.ends_with('/') && !candidate.contains(' '));
                        if is_relative_entry {
                            let joined = format!("{base_dir}{candidate}");
                            checked += 1;
                            if !root.join(&joined).exists() {
                                missing.push(format!(
                                    "line {line_no}: `{joined}` (from `{candidate}`)"
                                ));
                            }
                        }
                    }
                }
            }
        }

        assert!(
            checked >= 35,
            "expected at least 35 path references in CONTRIBUTING.md, checked {checked}"
        );
        assert!(
            missing.is_empty(),
            "CONTRIBUTING.md references paths that do not exist on disk: {missing:#?}"
        );
    }

    /// Module and test files must be named for the domain behavior they own,
    /// never continuation suffixes or grab-bag names.
    #[test]
    fn module_and_test_filenames_follow_domain_naming_rules() {
        let offenders: Vec<String> = all_rust_sources()
            .into_iter()
            .filter_map(|path| {
                let rel = relative(&path);
                let file_name = path.file_name()?.to_str()?;
                let stem = path.file_stem()?.to_str()?;
                let forbidden = file_name == "finish.rs"
                    || stem.ends_with("_finish")
                    || stem.ends_with("_more")
                    || stem.ends_with("_advanced")
                    || stem == "misc"
                    || stem.starts_with("misc_")
                    || stem.ends_with("_misc")
                    || stem == "aux"
                    || stem.starts_with("aux_")
                    || stem.ends_with("_aux")
                    || file_name == "bug_fixes.rs"
                    || file_name == "architectural_gaps.rs"
                    || stem == "qa"
                    || stem.starts_with("qa_")
                    || stem.ends_with("_qa")
                    || stem == "regressions"
                    || stem.ends_with("_regressions")
                    || stem.ends_with("_regression")
                    || stem.contains("coderabbit")
                    || stem.starts_with("wave")
                    || stem.contains("_wave")
                    || stem.starts_with("batch")
                    || stem.contains("_batch")
                    || stem.starts_with("phase")
                    || stem.contains("_phase")
                    || stem.starts_with("step")
                    || stem.contains("_step")
                    || stem.strip_prefix("pr").is_some_and(|rest| {
                        rest.chars().next().is_some_and(|c| c.is_ascii_digit())
                    });
                forbidden.then_some(rel)
            })
            .collect();

        assert!(
            offenders.is_empty(),
            "source/test files violate domain naming rules in CONTRIBUTING.md: {offenders:?}"
        );
    }

    /// Every `rule_id == "..."` or `rule_id != "..."` comparison in `tests/`
    /// must name a registered primary or secondary rule so negative assertions
    /// never pass vacuously against a typo or removed rule id.
    #[test]
    fn every_rule_id_assertion_in_tests_references_a_known_rule() {
        let mut test_files = Vec::new();
        rust_sources_under(&repo_root().join("tests"), &mut test_files);
        let mut unknown = Vec::new();
        let mut checked = 0usize;

        for path in test_files {
            let rel = relative(&path);
            let source = std::fs::read_to_string(&path).expect("read test file");
            for (line_idx, line) in source.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                let mut rest = line;
                while let Some(pos) = rest.find("rule_id") {
                    rest = &rest[pos + "rule_id".len()..];
                    let trimmed = rest.trim_start();
                    let after_op = trimmed
                        .strip_prefix("==")
                        .or_else(|| trimmed.strip_prefix("!="));
                    let Some(after_op) = after_op else {
                        continue;
                    };
                    let after_ws = after_op.trim_start();
                    let Some(after_quote) = after_ws.strip_prefix('"') else {
                        continue;
                    };
                    let Some(end_quote) = after_quote.find('"') else {
                        continue;
                    };
                    let candidate = &after_quote[..end_quote];
                    checked += 1;
                    if crate::_internal::rules::registry::rule_title(candidate).is_none() {
                        unknown.push(format!("{rel}:{}: `{candidate}`", line_idx + 1));
                    }
                    rest = &after_quote[end_quote + 1..];
                }
            }
        }

        assert!(
            checked >= 100,
            "expected at least 100 rule_id comparisons in tests/, checked {checked}"
        );
        assert!(
            unknown.is_empty(),
            "test files compare rule_id against unknown rule ids: {unknown:#?}"
        );
    }
}
