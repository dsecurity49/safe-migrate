use crate::common::*;
use safe_migrate::_internal::analysis::state::{AnalysisState, Confidence};
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::model::relation::{Persistence, RelationKind};
use safe_migrate::_internal::report::violations::{ObjectKind, ViolationTier};

#[test]
fn drop_column_if_exists_on_missing_column_is_noop() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE t(id int);", &mut state)
        .unwrap();

    let v = engine
        .analyze(
            "ALTER TABLE t DROP COLUMN IF EXISTS nonexistent_col;",
            &mut state,
        )
        .unwrap();

    // Should not trigger irreversible-migration for a column that never existed
    assert!(
        !v.iter().any(|v| v.rule_id == "irreversible-migration"),
        "ReversibilityRule should not fire on DROP COLUMN IF EXISTS of nonexistent column"
    );
}

#[test]
fn drop_column_if_exists_with_existing_column_emits_finding() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE t(id int, name text);", &mut state)
        .unwrap();

    let v = engine
        .analyze("ALTER TABLE t DROP COLUMN IF EXISTS name;", &mut state)
        .unwrap();

    // Should trigger irreversible-migration because 'name' existed and was dropped
    assert!(
        v.iter().any(|v| v.rule_id == "irreversible-migration"),
        "ReversibilityRule should fire on DROP COLUMN IF EXISTS of an existing column"
    );
}

#[test]
fn drop_nonexistent_column_without_if_exists_reports_exact_conflict() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE t(id int);", &mut state)
        .unwrap();

    let violations = engine
        .analyze("ALTER TABLE t DROP COLUMN nonexistent_col;", &mut state)
        .unwrap();

    assert!(violations.iter().any(|violation| {
        violation.rule_id == "chain-conflict"
            && violation.tier == ViolationTier::Tier1
            && violation
                .reason
                .contains("column 'nonexistent_col' does not exist")
    }));
    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "irreversible-migration"),
        "A failed DROP COLUMN did not perform an irreversible operation"
    );
    assert_eq!(
        state.local.confidence,
        safe_migrate::_internal::analysis::state::Confidence::Exact,
        "A known PostgreSQL column conflict does not make simulation uncertain"
    );
}

// Bug 16 — Duplicate column name on Rename
#[test]
fn rename_column_prevents_duplicate_column_name() {
    use safe_migrate::_internal::model::column::Column;
    use safe_migrate::_internal::model::relation::ColumnAction;
    use safe_migrate::_internal::model::relation::RelationState;

    let mut rel = RelationState::new(
        ObjectId::new("public", "t"),
        ObjectId::new("public", "postgres"),
        0,
        Some(10),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns.push(Column {
        name: "a".into(),
        data_type: Some("int".into()),
        type_id: None,
        is_nullable: true,
        default: None,
        avg_width: None,
        default_expr_text: None,
        type_modifier: None,
        storage: None,
        compression: None,
        statistics_target: None,
        options: Default::default(),
        generated: None,
    });
    rel.columns.push(Column {
        name: "b".into(),
        data_type: Some("int".into()),
        type_id: None,
        is_nullable: true,
        default: None,
        avg_width: None,
        default_expr_text: None,
        type_modifier: None,
        storage: None,
        compression: None,
        statistics_target: None,
        options: Default::default(),
        generated: None,
    });

    // Rename "a" to "b" — "b" already exists, so rename should be a no-op
    rel.apply_column_action(&ColumnAction::Rename {
        from: "a".into(),
        to: "b".into(),
    });

    assert_eq!(rel.columns.len(), 2, "no new column should be created");
    assert!(
        rel.has_column("a"),
        "column 'a' should still exist (rename skipped)"
    );
    assert!(rel.has_column("b"), "column 'b' should still exist");
}

// Bug 17 — SetType/SetDefault on nonexistent column
#[test]
fn set_type_on_nonexistent_column_is_a_conflict() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE t(id int);", &mut state)
        .unwrap();

    let violations = engine
        .analyze(
            "ALTER TABLE t ALTER COLUMN nonexistent_col SET DATA TYPE text;",
            &mut state,
        )
        .unwrap();

    assert!(violations.iter().any(|violation| {
        violation.rule_id == "chain-conflict" && violation.reason.contains("nonexistent_col")
    }));
    assert_eq!(state.local.confidence, Confidence::Exact);
}

#[test]
fn set_default_on_nonexistent_column_is_a_conflict() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE t(id int);", &mut state)
        .unwrap();

    let violations = engine
        .analyze(
            "ALTER TABLE t ALTER COLUMN nonexistent_col SET DEFAULT 42;",
            &mut state,
        )
        .unwrap();

    assert!(violations.iter().any(|violation| {
        violation.rule_id == "chain-conflict" && violation.reason.contains("nonexistent_col")
    }));
    assert_eq!(state.local.confidence, Confidence::Exact);
}

#[test]
fn set_type_on_existing_column_succeeds() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE t(id int);", &mut state)
        .unwrap();

    engine
        .analyze(
            "ALTER TABLE t ALTER COLUMN id SET DATA TYPE bigint;",
            &mut state,
        )
        .unwrap();

    // Confidence should remain Exact since the column exists
    assert_eq!(
        state.local.confidence,
        safe_migrate::_internal::analysis::state::Confidence::Exact,
        "Confidence should remain Exact when SET TYPE on existing column"
    );
}

#[test]
fn alter_quoted_column_resolves_the_created_column() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            r#"CREATE TABLE entries ("Camel" int);
               ALTER TABLE entries ALTER COLUMN "Camel" TYPE bigint;"#,
            &mut state,
        )
        .unwrap();

    assert_eq!(state.local.confidence, Confidence::Exact);
}
// Bug 9 — Privilege enum consistency: All variant
#[test]
fn privilege_all_variant_matches_individual_privileges() {
    use safe_migrate::_internal::model::relation::Privilege;
    use safe_migrate::_internal::model::relation::PrivilegeMatrix;
    use std::collections::HashSet;

    // 1. Both enums now have All (compile-time check — relation::Privilege::All exists)
    let _all = Privilege::All;

    let mut matrix = PrivilegeMatrix::default();
    let role = object_id("public", "test_role");
    let mut all_privileges = HashSet::new();
    all_privileges.insert(Privilege::All);

    // 2. Grant All, then check individual privileges
    matrix.grant(role.clone(), all_privileges);
    assert!(matrix.has_privilege(&role, Privilege::Select));
    assert!(matrix.has_privilege(&role, Privilege::Insert));
    assert!(matrix.has_privilege(&role, Privilege::Update));
    assert!(matrix.has_privilege(&role, Privilege::Delete));
    assert!(matrix.has_privilege(&role, Privilege::Truncate));
    assert!(matrix.has_privilege(&role, Privilege::References));
    assert!(matrix.has_privilege(&role, Privilege::Trigger));
    assert!(matrix.has_privilege(&role, Privilege::Maintain));

    // 3. has_privilege for All itself should also work
    assert!(matrix.has_privilege(&role, Privilege::All));

    // 4. Revoke All clears everything
    let mut revoke_all = HashSet::new();
    revoke_all.insert(Privilege::All);
    matrix.revoke(&role, &revoke_all);
    assert!(!matrix.has_privilege(&role, Privilege::Select));
    assert!(!matrix.has_privilege(&role, Privilege::All));
}

#[test]
fn postgres17_all_grant_tracks_maintain_without_leaking_to_older_versions() {
    use safe_migrate::_internal::model::relation::{Privilege, RelationOverlay};

    let engine = setup_engine();
    for (version, expected) in [(170_000, true), (160_000, false)] {
        let mut cache = cache_with_table("public", "t_large", None);
        cache.pg_version_num = Some(version);
        let mut state = AnalysisState::new(cache);
        engine
            .analyze("GRANT ALL ON TABLE t_large TO app_user;", &mut state)
            .expect("GRANT ALL should analyze");

        let Some(RelationOverlay::Present(relation)) =
            state.local.relations.get(&object_id("public", "t_large"))
        else {
            panic!("baseline relation should remain present");
        };
        let grantee = object_id("", "app_user");
        assert_eq!(
            relation
                .privileges
                .grants
                .get(&grantee)
                .is_some_and(|privileges| privileges.contains(&Privilege::Maintain)),
            expected,
            "PG {version} GRANT ALL MAINTAIN expansion mismatch"
        );
    }
}
// Bug 14 — Directive parsing tolerates whitespace
#[test]
fn an_assumed_version_drives_maintain_expansion() {
    use safe_migrate::_internal::model::relation::{Privilege, RelationOverlay};

    let engine = setup_engine();
    // No observed version: the config asserts one. Before the fix these
    // sites read `pg_version_num` directly and saw `None`, so an asserted
    // version was ignored and MAINTAIN silently went missing.
    for (version, expected) in [(170_000, true), (160_000, false)] {
        let mut cache = cache_with_table("public", "t_large", None);
        cache.pg_version_num = None;
        let mut state = AnalysisState::new(cache).with_asserted_pg_version(Some(version));
        engine
            .analyze("GRANT ALL ON TABLE t_large TO app_user;", &mut state)
            .expect("GRANT ALL should analyze");

        let Some(RelationOverlay::Present(relation)) =
            state.local.relations.get(&object_id("public", "t_large"))
        else {
            panic!("baseline relation should remain present");
        };
        let grantee = object_id("", "app_user");
        assert_eq!(
            relation
                .privileges
                .grants
                .get(&grantee)
                .is_some_and(|privileges| privileges.contains(&Privilege::Maintain)),
            expected,
            "asserted PG {version} GRANT ALL MAINTAIN expansion mismatch"
        );
    }
}

#[test]
fn directive_ignore_with_spaces_suppresses_rule() {
    let engine = setup_engine();
    let mut state = setup_state();

    let sql = "/* safe-migrate: ignore ( drop-database ) */ DROP DATABASE my_db;";
    let violations = engine.analyze(sql, &mut state).unwrap();

    assert!(
        !violations.iter().any(|v| v.rule_id == "drop-database"),
        "ignore directive with spaces before parens should suppress the rule"
    );
}

#[test]
fn directive_ignore_without_spaces_suppresses_rule() {
    let engine = setup_engine();
    let mut state = setup_state();

    let sql = "/* safe-migrate: ignore(drop-database) */ DROP DATABASE my_db;";
    let violations = engine.analyze(sql, &mut state).unwrap();

    assert!(
        !violations.iter().any(|v| v.rule_id == "drop-database"),
        "ignore directive without spaces should still work"
    );
}

#[test]
fn directive_ignore_file_with_spaces_suppresses_file() {
    let engine = setup_engine();
    let mut state = setup_state();

    let sql = "/* safe-migrate: ignore-file ( drop-database ) */ DROP DATABASE my_db;";
    let violations = engine.analyze(sql, &mut state).unwrap();

    assert!(
        !violations.iter().any(|v| v.rule_id == "drop-database"),
        "ignore-file directive with spaces before parens should suppress the rule"
    );
}

#[test]
fn directive_comment_variations_suppress_rules() {
    let engine = setup_engine();
    let mut state = setup_state();

    // Line comment variant
    let sql = "-- safe-migrate: ignore(drop-database)\nDROP DATABASE my_db;";
    let violations = engine.analyze(sql, &mut state).unwrap();

    assert!(
        !violations.iter().any(|v| v.rule_id == "drop-database"),
        "ignore directive in line comment should suppress the rule"
    );
}

#[test]
fn directives_in_sql_literals_do_not_suppress_rules() {
    let engine = setup_engine();
    let mut state = setup_state();

    let sql = "SELECT 'safe-migrate: ignore-file(drop-database)'; DROP DATABASE my_db;";
    let violations = engine.analyze(sql, &mut state).unwrap();

    assert!(
        violations.iter().any(|v| v.rule_id == "drop-database"),
        "directive-like text in a SQL literal must not suppress a rule"
    );
}

#[test]
fn inline_suppression_disabled_is_reported_once_with_a_location() {
    let engine = setup_engine();
    let mut state = setup_state();

    let sql = "-- safe-migrate: ignore-file(drop-database)\n\
               DROP DATABASE first_db;\n\
               DROP DATABASE second_db;\n\
               DROP DATABASE third_db;";
    let findings = engine
        .analyze(sql, &mut state)
        .expect("the directives and statements must parse");

    let inline_suppression: Vec<_> = findings
        .iter()
        .filter(|finding| finding.rule_id == "inline-suppression-disabled")
        .collect();
    assert_eq!(
        inline_suppression.len(),
        1,
        "one directive must produce one configuration finding, not one per mutation: {findings:#?}"
    );
    assert!(
        inline_suppression[0].source_range.is_some(),
        "the configuration finding must point at the directive"
    );
    assert_eq!(
        inline_suppression[0].sql.as_deref(),
        Some("DROP DATABASE first_db;"),
        "the finding should retain the statement it applies to"
    );
}

// Bug 15 — stmt_text strips leading comments
#[test]
fn violation_sql_strips_leading_line_comments() {
    let engine = setup_engine();
    let mut state = setup_state();

    let sql = "-- preceding line comment\nDROP DATABASE my_db;";
    let violations = engine.analyze(sql, &mut state).unwrap();

    let v = violations
        .iter()
        .find(|v| v.rule_id == "drop-database")
        .expect("Expected drop-database violation");

    let sql_text = v.sql.as_ref().expect("Expected sql field to be set");
    assert!(
        !sql_text.starts_with("--"),
        "Violation sql should not include leading comments. Got: {:?}",
        sql_text
    );
}

#[test]
fn violation_sql_strips_leading_block_comments() {
    let engine = setup_engine();
    let mut state = setup_state();

    let sql = "/* preceding block comment */ DROP DATABASE my_db;";
    let violations = engine.analyze(sql, &mut state).unwrap();

    let v = violations
        .iter()
        .find(|v| v.rule_id == "drop-database")
        .expect("Expected drop-database violation");

    let sql_text = v.sql.as_ref().expect("Expected sql field to be set");
    assert!(
        !sql_text.starts_with("/*"),
        "Violation sql should not include leading block comments. Got: {:?}",
        sql_text
    );
}

// Bug 12 — Partition threshold integer division floor at 1
#[test]
fn partition_threshold_floors_at_one() {
    let config = safe_migrate::api::Config {
        tier1_threshold_rows: 1,
        tier2_threshold_rows: 1,
        ..Default::default()
    };
    let engine = safe_migrate::_internal::engine::engine::SafeMigrateEngine::new(config);
    let mut cache = crate::common::synced_cache();

    let parent_id = object_id("public", "parent");
    let child_id = object_id("public", "child");
    let mut parent = safe_migrate::_internal::model::relation::RelationState::new(
        parent_id.clone(),
        object_id("public", "postgres"),
        0,
        Some(0),
        safe_migrate::_internal::model::relation::RelationKind::Table,
        safe_migrate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    parent.partition_type = Some("RANGE".to_string());
    cache.insert_baseline(parent_id, parent);

    let mut child = safe_migrate::_internal::model::relation::RelationState::new(
        child_id.clone(),
        object_id("public", "postgres"),
        0,
        Some(0),
        safe_migrate::_internal::model::relation::RelationKind::Table,
        safe_migrate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    child.partition_type = Some("RANGE".to_string());
    cache.insert_baseline(child_id, child);

    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);

    let violations = engine
        .analyze(
            "ALTER TABLE child ADD FOREIGN KEY (parent_id) REFERENCES parent(id);",
            &mut state,
        )
        .unwrap();

    let tier1_violations: Vec<&safe_migrate::_internal::report::violations::Violation> = violations
        .iter()
        .filter(|v| {
            v.tier == safe_migrate::_internal::report::violations::ViolationTier::Tier1
                && v.rule_id == "blocking-constraint"
        })
        .collect();

    assert!(
        tier1_violations.is_empty(),
        "Partitioned tables with 0 rows should not trigger Tier1 with threshold=1 (adjusted threshold should floor at 1, not 0). Found: {:?}",
        tier1_violations
    );
}

#[test]
fn drop_schema_without_cascade_conflicts_when_table_exists() {
    // 1a: DROP SCHEMA without CASCADE must produce a chain-conflict violation
    // when the schema still contains tables.
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE SCHEMA myschema; CREATE TABLE myschema.t1(id int);",
            &mut state,
        )
        .unwrap();

    let violations = engine.analyze("DROP SCHEMA myschema;", &mut state).unwrap();

    let conflict = violations.iter().find(|v| v.rule_id == "chain-conflict");
    assert!(
        conflict.is_some(),
        "Expected chain-conflict violation for DROP SCHEMA without CASCADE on non-empty schema, got: {:?}",
        violations
    );
    assert!(
        conflict.unwrap().reason.contains("CASCADE"),
        "Conflict reason should mention CASCADE, got: {}",
        conflict.unwrap().reason
    );
}

#[test]
fn drop_schema_without_cascade_taints_when_emptiness_is_not_complete_evidence() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE SCHEMA myschema;", &mut state)
        .unwrap();

    let violations = engine.analyze("DROP SCHEMA myschema;", &mut state).unwrap();

    assert!(
        !violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "an apparently empty schema is uncertain rather than a conflict: {violations:?}"
    );
    assert!(state.local.schemas.contains_key("myschema"));
    assert_eq!(state.local.confidence, Confidence::Tainted);
}

#[test]
fn drop_schema_cascade_applies_when_table_exists() {
    // 1a: DROP SCHEMA CASCADE must still succeed (no conflict) even with tables.
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE SCHEMA myschema; CREATE TABLE myschema.t1(id int);",
            &mut state,
        )
        .unwrap();

    let violations = engine
        .analyze("DROP SCHEMA myschema CASCADE;", &mut state)
        .unwrap();

    let conflict = violations.iter().find(|v| v.rule_id == "chain-conflict");
    assert!(
        conflict.is_none(),
        "Expected no chain-conflict for DROP SCHEMA CASCADE, got: {:?}",
        violations
    );
}

/// REINDEX must describe the object it actually targets. The finding used to
/// hardcode `ObjectKind::Index`, so `REINDEX TABLE t` was reported as an
/// index. Nothing in the resulting catalog differs between the two, so no
/// state-level comparison could see it.
#[test]
fn reindex_reports_the_kind_of_object_it_targets() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "reindex_test"),
        safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "reindex_test"),
            ObjectId::new("public", "postgres"),
            0,
            Some(100_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    let sql = "REINDEX TABLE reindex_test; REINDEX INDEX reindex_test_idx;";
    let violations = engine.analyze(sql, &mut state).unwrap();

    let reindexes: Vec<(&str, ObjectKind, ViolationTier)> = violations
        .iter()
        .filter(|v| v.rule_id == "require-concurrent-reindex")
        .map(|v| {
            (
                v.object_name.as_str(),
                v.object_kind.clone(),
                v.tier.clone(),
            )
        })
        .collect();

    assert_eq!(
        reindexes,
        vec![
            (
                "public.reindex_test",
                ObjectKind::Table,
                ViolationTier::Tier1
            ),
            (
                "public.reindex_test_idx",
                ObjectKind::Index,
                ViolationTier::Tier1
            ),
        ],
        "each target must be described with its own object kind"
    );
}
