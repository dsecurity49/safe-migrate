use crate::common::*;
use safe_migrate::_internal::analysis::state::{AnalysisState, Confidence, MutationResult};
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::model::index::{IndexDefinition, IndexPredicate, index_keys};

use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};

fn baseline_index(
    index_id: ObjectId,
    table_id: ObjectId,
) -> safe_migrate::_internal::db::cache::IndexCache {
    safe_migrate::_internal::db::cache::IndexCache {
        index_id,
        table_id,
        definition: IndexDefinition {
            method: Some("btree".into()),
            keys: index_keys(vec!["id".into()]),
            included: index_keys(Vec::new()),
            expression_keys: 0,
            unique: false,
            nulls_not_distinct: Some(false),
            predicate: IndexPredicate::None,
            unestablished: false,
            valid: true,
            ready: true,
            live: true,
        },
        dependency_columns: vec!["id".into()],
        dependency_columns_known: true,
        is_immediate: true,
    }
}

#[test]
fn comment_on_is_schema_neutral_and_preserves_confidence() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
        .analyze("COMMENT ON SCHEMA public IS 'schema comment';", &mut state)
        .expect("Squawk should parse COMMENT ON statements");

    assert!(violations.is_empty());
    assert_eq!(state.local.confidence, Confidence::Exact);
}

#[test]
fn duplicate_column_assignments_remain_opaque() {
    let engine = setup_engine();
    for sql in [
        "UPDATE users SET display_name = 'first', display_name = 'second';",
        "INSERT INTO users (id) VALUES (1) ON CONFLICT (id) DO UPDATE
         SET display_name = 'first', display_name = 'second';",
    ] {
        let mut state = setup_state();
        let violations = engine
            .analyze(sql, &mut state)
            .expect("Squawk should parse duplicate assignments");

        assert!(
            violations.iter().any(|violation| {
                violation.rule_id == "chain-conflict"
                    && violation
                        .reason
                        .contains("multiple assignments to same column \"display_name\"")
            }),
            "duplicate DML assignment must report exact conflict: {sql}"
        );
        assert_eq!(state.local.confidence, Confidence::Exact);
    }
}

#[test]
fn non_ascii_sql_before_execute_prefix_does_not_panic_normalization() {
    let engine = setup_engine();
    let mut state = setup_state();

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.analyze("SELECT 'é';", &mut state)
    }));

    assert!(
        result.is_ok(),
        "normalizing valid non-ASCII SQL must not panic"
    );
}

#[test]
fn execute_string_after_same_line_statement_is_analyzed() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
        .analyze("SELECT 1; EXECUTE 'DROP DATABASE production';", &mut state)
        .expect("EXECUTE after another same-line statement must parse");

    assert!(
        violations
            .iter()
            .any(|violation| violation.rule_id == "opaque-dynamic-sql"),
        "the normalized EXECUTE statement must remain opaque"
    );
}

#[test]
fn execute_text_inside_multiline_string_literal_is_analyzed() {
    let engine = setup_engine();
    let mut state = setup_state();

    let result = engine.analyze(
        "INSERT INTO logs (msg) VALUES ('first line\nEXECUTE ''second line''');",
        &mut state,
    );

    assert!(
        result.is_ok(),
        "EXECUTE text inside a string literal must not be rewritten: {result:?}"
    );
}

#[test]
fn baseline_index_is_not_in_baseline_relations() {
    let mut cache = synced_cache();
    cache.indexes.push(baseline_index(
        object_id("public", "idx_accounts_username"),
        object_id("public", "accounts"),
    ));
    let state = AnalysisState::new(cache);
    assert!(
        !state
            .baseline_relations
            .contains(&object_id("public", "idx_accounts_username"))
    );
}

#[test]
fn baseline_index_is_recorded_in_baseline_indexes() {
    let mut cache = synced_cache();
    cache.indexes.push(baseline_index(
        object_id("public", "idx_accounts_username"),
        object_id("public", "accounts"),
    ));
    let state = AnalysisState::new(cache);
    assert!(
        state
            .baseline_indexes
            .contains(&object_id("public", "idx_accounts_username"))
    );
}

#[test]
fn stale_stats_does_not_fire_on_index() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "accounts"),
        safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "accounts"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    cache.indexes.push(baseline_index(
        object_id("public", "idx_accounts_username"),
        object_id("public", "accounts"),
    ));

    let mut state = AnalysisState::new(cache);

    let violations = engine
        .analyze("DROP INDEX idx_accounts_username;", &mut state)
        .unwrap();

    for v in &violations {
        if v.reason.contains("statistics are stale") {
            assert!(
                !v.reason.contains("idx_accounts_username"),
                "Should not fire stale stats warning on the index itself"
            );
        }
    }
}

#[test]
fn stale_constraint_stats_do_not_flag_unrelated_alter_table_actions() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "accounts"),
        safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "accounts"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    let violations = engine
        .analyze(
            "ALTER TABLE accounts ADD COLUMN display_name text;",
            &mut state,
        )
        .unwrap();

    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint")
    );
}

#[test]
fn test_add_column_now_default_not_flagged() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(110000);
    cache.insert_baseline(
        object_id("public", "t"),
        safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );

    let mut state = AnalysisState::new(cache);

    let violations = engine
        .analyze(
            "ALTER TABLE t ADD COLUMN created_at TIMESTAMP DEFAULT NOW();",
            &mut state,
        )
        .unwrap();

    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "size-aware-add-column"),
        "Expected no size-aware-add-column violation for stable DEFAULT NOW() on PG11+, got: {:?}",
        violations
    );
}

#[test]
fn test_drop_index_no_stale_stats_warning() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "t"),
        safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    cache.indexes.push(baseline_index(
        object_id("public", "idx_t_id"),
        object_id("public", "t"),
    ));

    let mut state = AnalysisState::new(cache);

    let violations = engine.analyze("DROP INDEX idx_t_id;", &mut state).unwrap();

    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "require-concurrent-drop-index"),
        "Expected require-concurrent-drop-index violation"
    );

    assert!(
        !violations
            .iter()
            .any(|v| v.reason.contains("statistics are stale") || v.reason.contains("stale")),
        "Should not emit stale statistics warning on DROP INDEX, got: {:?}",
        violations
    );
}

#[test]
fn test_deterministic_violation_sorting() {
    let engine = setup_engine();

    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "t"),
        safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    let sql = "CREATE INDEX idx2 ON t(a); CREATE INDEX idx1 ON t(b);";
    let violations = engine.analyze(sql, &mut state).unwrap();

    let idx_violations: Vec<&Violation> = violations
        .iter()
        .filter(|v| {
            v.rule_id == "require-concurrent-index"
                && v.reason.contains("Synchronous index creation")
        })
        .collect();

    assert_eq!(idx_violations.len(), 2);
    assert_eq!(idx_violations[0].object_name, "public.idx2");
    assert_eq!(idx_violations[1].object_name, "public.idx1");
}

#[test]
#[allow(clippy::useless_vec)]
fn test_manual_violation_sorting() {
    let v_tier3 = Violation {
        source_range: Some(squawk_rowan::TextRange::new(0.into(), 10.into())),
        rule_id: "rule_a",
        object_kind: ObjectKind::Table,
        object_name: "a".to_string(),
        tier: ViolationTier::Tier3,
        reason: "tier 3".to_string(),
        recipe: "recipe",
        dedup_key: None,
        sql: None,
    };
    let v_tier1 = Violation {
        source_range: Some(squawk_rowan::TextRange::new(0.into(), 10.into())),
        rule_id: "rule_b",
        object_kind: ObjectKind::Table,
        object_name: "b".to_string(),
        tier: ViolationTier::Tier1,
        reason: "tier 1".to_string(),
        recipe: "recipe",
        dedup_key: None,
        sql: None,
    };
    let v_range_later = Violation {
        source_range: Some(squawk_rowan::TextRange::new(20.into(), 30.into())),
        rule_id: "rule_c",
        object_kind: ObjectKind::Table,
        object_name: "c".to_string(),
        tier: ViolationTier::Tier1,
        reason: "tier 1 later range".to_string(),
        recipe: "recipe",
        dedup_key: None,
        sql: None,
    };
    let v_name_later = Violation {
        source_range: Some(squawk_rowan::TextRange::new(0.into(), 10.into())),
        rule_id: "rule_b",
        object_kind: ObjectKind::Table,
        object_name: "z".to_string(),
        tier: ViolationTier::Tier1,
        reason: "tier 1 name later".to_string(),
        recipe: "recipe",
        dedup_key: None,
        sql: None,
    };

    let mut violations = vec![
        v_tier3.clone(),
        v_tier1.clone(),
        v_range_later.clone(),
        v_name_later.clone(),
    ];

    violations.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| match (&a.source_range, &b.source_range) {
                (Some(ar), Some(br)) => ar
                    .start()
                    .cmp(&br.start())
                    .then_with(|| ar.end().cmp(&br.end())),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            })
            .then_with(|| a.object_name.cmp(&b.object_name))
            .then_with(|| a.rule_id.cmp(b.rule_id))
    });

    assert_eq!(violations[0].reason, "tier 1");
    assert_eq!(violations[1].reason, "tier 1 name later");
    assert_eq!(violations[2].reason, "tier 1 later range");
    assert_eq!(violations[3].reason, "tier 3");
}

#[test]
fn test_source_range_excludes_preceding_comments() {
    let engine = setup_engine();
    let mut state = setup_state();

    let sql = "-- This is a preceding comment\n   /* block comment */\n   DROP DATABASE my_db;";
    let violations = engine.analyze(sql, &mut state).unwrap();

    assert!(
        !violations.is_empty(),
        "expected a violation for DROP DATABASE"
    );
    let v = &violations[0];
    let range = v.source_range.expect("expected source_range to be set");

    let expected_start = sql.find("DROP DATABASE").unwrap();
    assert_eq!(usize::from(range.start()), expected_start);
    assert_eq!(usize::from(range.end()), sql.len());
}

#[test]
fn broken_compute_fires_on_drop_function() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE FUNCTION notify_func() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';",
            &mut state,
        )
        .unwrap();

    engine
        .analyze(
            "CREATE TABLE events(id int);
             CREATE TRIGGER trg_events AFTER INSERT ON events FOR EACH ROW EXECUTE FUNCTION notify_func();",
            &mut state,
        )
        .unwrap();

    let v = engine
        .analyze("DROP FUNCTION notify_func();", &mut state)
        .unwrap();

    assert!(
        v.iter()
            .any(|violation| violation.rule_id == "broken-compute"),
        "expected the trigger dependency to explain the rejected drop"
    );
}

#[test]
fn concurrent_index_if_not_exists_still_fails_inside_a_transaction() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE TABLE tbl(id int);
             CREATE INDEX idx_t ON tbl(id);",
            &mut state,
        )
        .unwrap();

    let v = engine
        .analyze(
            "BEGIN;
             CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_t ON tbl(id);
             COMMIT;",
            &mut state,
        )
        .unwrap();

    assert!(
        v.iter()
            .any(|violation| violation.rule_id == "concurrent-in-transaction"),
        "PostgreSQL checks the transaction restriction before IF NOT EXISTS can skip the index"
    );
}

#[test]
fn create_table_as_select_skips_on_skipped_mutation() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE tbl(id int);", &mut state)
        .unwrap();

    let v = engine
        .analyze("CREATE TABLE IF NOT EXISTS tbl AS SELECT 1;", &mut state)
        .unwrap();

    assert!(
        !v.iter()
            .any(|violation| violation.rule_id == "create-table-as-select"),
        "Expected no create-table-as-select violation because the table already exists and statement was skipped"
    );
}

#[test]
fn broken_compute_does_not_fire_on_skipped_drop() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze("DROP FUNCTION IF EXISTS nonexistent_func();", &mut state)
        .unwrap();

    assert!(
        !v.iter()
            .any(|violation| violation.rule_id == "broken-compute"),
        "Expected no broken-compute violation for nonexistent function"
    );
}

#[test]
fn confidence_is_restored_on_rollback() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    let tid = object_id("public", "t");
    cache.insert_baseline(
        tid.clone(),
        safe_migrate::_internal::model::relation::RelationState::new(
            tid.clone(),
            object_id("public", "postgres"),
            0,
            Some(10),
            safe_migrate::_internal::model::relation::RelationKind::Table,
            safe_migrate::_internal::model::relation::Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    // Opaque statement (like DO block) inside transaction block, then ROLLBACK
    engine
        .analyze(
            "BEGIN;
             DO $$ BEGIN END $$;
             ROLLBACK;",
            &mut state,
        )
        .unwrap();

    // Dropping table cascade which normally is Tier 1, but would be downgraded to Tier 2 if confidence is tainted.
    let v = engine.analyze("DROP TABLE t CASCADE;", &mut state).unwrap();

    assert!(
        v.iter().any(|violation| violation.tier
            == safe_migrate::_internal::report::violations::ViolationTier::Tier1),
        "Expected Tier1 because confidence should be restored to Exact after rollback"
    );
}

#[test]
fn scoped_drop_separates_a_blocking_dependent_from_an_unproven_cascade() {
    use safe_migrate::_internal::db::cache::{
        CatalogFamily, ForeignKeyCache, ScopedDependencyEdge,
    };

    let scoped = vec!["app".to_string()];
    let build = |external_present: bool, edge_present: bool| {
        let mut cache = crate::common::synced_cache();
        cache.metadata.schemas = Some(scoped.clone());
        cache.metadata.boundary_queries_complete = true;

        let parent = object_id("app", "parent");
        let child = object_id("other", "child");
        for id in [parent.clone(), child.clone()] {
            if id.schema == "other" && !external_present {
                continue;
            }
            cache.insert_baseline(
                id.clone(),
                RelationState::new(
                    id.clone(),
                    object_id("public", "postgres"),
                    0,
                    Some(10),
                    RelationKind::Table,
                    Persistence::Permanent,
                    0,
                ),
            );
        }
        if edge_present {
            cache
                .scoped_external_dependencies
                .push(ScopedDependencyEdge::new(
                    CatalogFamily::Relations,
                    parent.clone(),
                    child.clone(),
                ));
        }
        cache.foreign_keys.push(ForeignKeyCache {
            constraint_name: "child_parent_fk".to_string(),
            from_table: child,
            to_table: parent.clone(),
            from_columns: vec!["parent_id".to_string()],
            to_columns: vec!["id".to_string()],
            pk_fk_equality_operators: Vec::new(),
            pk_pk_equality_operators: Vec::new(),
            fk_fk_equality_operators: Vec::new(),
        });
        AnalysisState::new(cache)
    };

    let drop = |cascade: bool| {
        safe_migrate::_internal::analysis::mutations::Mutation::DropTable(
            safe_migrate::_internal::analysis::mutations::DropTable {
                ids: vec![object_id("app", "parent")],
                if_exists: false,
                cascade,
            },
        )
    };

    // Without CASCADE a recorded dependent is exactly what PostgreSQL
    // refuses on, whether or not it is in scope.
    let mut state = build(true, true);
    let result = state.apply(&drop(false), None);
    assert!(
        matches!(result, MutationResult::Conflict(_)),
        "an unproven dependent blocks a non-cascading drop: {result:?}"
    );

    // With CASCADE the target still drops. The dependent is known only as
    // an edge, so the cascade's reach is open, but that must widen the
    // result rather than cancel it.
    let mut state = build(true, true);
    let result = state.apply(&drop(true), None);
    assert!(
        matches!(result, MutationResult::Applied),
        "CASCADE still drops the target: {result:?}"
    );
    assert!(!state.relation_is_present(&object_id("app", "parent")));
    assert!(
        state
            .evidence()
            .iter()
            .any(|record| record.code == safe_migrate::_internal::analysis::evidence::EvidenceCode::CatalogCoverageIncomplete),
        "an unproven cascade must taint the chain"
    );

    // The dependent is modeled but stays inside the scope, so the drop is
    // fully known and PostgreSQL would reject it outright.
    let mut state = build(true, false);
    let result = state.apply(&drop(false), None);
    assert!(
        matches!(result, MutationResult::Conflict(_)),
        "an in-scope dependent makes the drop a known conflict: {result:?}"
    );
}

#[test]
fn unresolved_scope_remedy_names_the_missing_schemas() {
    use safe_migrate::_internal::analysis::evidence::EvidenceCode;
    use safe_migrate::_internal::db::cache::{CatalogFamily, ScopedDependencyEdge};
    use safe_migrate::_internal::report::violations::NotEvaluated;

    let mut cache = crate::common::synced_cache();
    cache.metadata.schemas = Some(vec!["app".to_string()]);
    cache.metadata.boundary_queries_complete = true;
    let scoped = object_id("app", "parent");
    for name in ["Billing", "audit_log", "reporting"] {
        cache
            .scoped_external_dependencies
            .push(ScopedDependencyEdge::new(
                CatalogFamily::Relations,
                scoped.clone(),
                object_id(name, "child"),
            ));
    }
    // An unresolved external endpoint has no schema to name.
    cache
        .scoped_external_dependencies
        .push(ScopedDependencyEdge::unresolved_external(
            CatalogFamily::Relations,
            scoped.clone(),
        ));
    let state = AnalysisState::new(cache);

    let missing = state.external_referenced_schemas();
    assert_eq!(missing, vec!["Billing", "audit_log", "reporting"]);

    let recipe = NotEvaluated::recipe_for(EvidenceCode::CatalogCoverageIncomplete, &missing);
    // Quoted because it needs quoting, and named rather than described.
    assert!(recipe.contains("\"Billing\""), "{recipe}");
    assert!(recipe.contains("audit_log"), "{recipe}");
    assert!(recipe.contains("audit_log and reporting"), "{recipe}");

    // Union with existing scope prevents cache overwrite trap.
    let scoped_recipe = NotEvaluated::recipe_with_scope(
        EvidenceCode::CatalogCoverageIncomplete,
        &["billing".to_string()],
        Some(&["public".to_string(), "orders".to_string()]),
    );
    assert!(
        scoped_recipe.contains("safe-migrate sync --schemas public,orders,billing"),
        "{scoped_recipe}"
    );

    // A schema containing a comma cannot be passed safely to `--schemas` CLI argument;
    // only safe-migrate.toml remedy is provided.
    let comma_schema_recipe = NotEvaluated::recipe_with_scope(
        EvidenceCode::CatalogCoverageIncomplete,
        &["customer,data".to_string()],
        Some(&["public".to_string()]),
    );
    assert!(
        comma_schema_recipe
            .contains("Add \"customer,data\" to `schemas` in safe-migrate.toml and re-sync."),
        "{comma_schema_recipe}"
    );
    assert!(
        !comma_schema_recipe.contains("--schemas"),
        "comma-bearing schema must not generate a --schemas command"
    );

    // With nothing to name, the recipe falls back to describing the fix.
    let generic_recipe = NotEvaluated::recipe_for(EvidenceCode::CatalogCoverageIncomplete, &[]);
    assert!(
        generic_recipe.contains("the referenced schema"),
        "{generic_recipe}"
    );
}

#[test]
fn cascade_drop_names_the_out_of_scope_fk_dependency() {
    use safe_migrate::_internal::db::cache::ForeignKeyCache;

    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();

    let parent = object_id("public", "parent");
    let child = object_id("other", "child");
    for id in [parent.clone(), child.clone()] {
        cache.insert_baseline(
            id.clone(),
            RelationState::new(
                id.clone(),
                object_id("public", "postgres"),
                0,
                Some(10),
                RelationKind::Table,
                Persistence::Permanent,
                0,
            ),
        );
    }
    // Scoped sync pulls in out-of-scope relations that a foreign key
    // connects to the scoped set, and marks them as such.
    cache
        .relations
        .get_mut(&child)
        .expect("child baseline row")
        .mark_fk_dependency();
    cache.foreign_keys.push(ForeignKeyCache {
        constraint_name: "child_parent_fk".to_string(),
        from_table: child.clone(),
        to_table: parent.clone(),
        from_columns: vec!["parent_id".to_string()],
        to_columns: vec!["id".to_string()],
        pk_fk_equality_operators: Vec::new(),
        pk_pk_equality_operators: Vec::new(),
        fk_fk_equality_operators: Vec::new(),
    });

    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze("DROP TABLE parent CASCADE;", &mut state)
        .unwrap();

    let cascade = violations
        .iter()
        .find(|violation| violation.rule_id == "destructive-cascade")
        .expect("a cascading drop over baseline objects must be reported");
    assert!(
        cascade
            .reason
            .contains("FK-pulled tables from other schemas"),
        "the closure pulled an out-of-scope FK relation, so the reason must say so: {cascade:?}"
    );
}

#[test]
fn drop_schema_cascade_cleans_trigger_edges() {
    let engine = setup_engine();
    let mut state = setup_state();

    // 1. Create schema, table, trigger function, trigger, and publication
    engine
        .analyze(
            "CREATE SCHEMA s;
             CREATE FUNCTION s.notify_func() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
             CREATE TABLE s.t1(id int);
             CREATE TRIGGER trg AFTER INSERT ON s.t1 FOR EACH ROW EXECUTE FUNCTION s.notify_func();
             CREATE PUBLICATION pub FOR TABLE s.t1;",
            &mut state,
        )
        .unwrap();

    // Verify trigger and publication edges are present
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::TriggerOnTable { .. }
            ))
            .count()
            != 0
    );
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::PublicationIncludes { .. }
            ))
            .count()
            != 0
    );

    // 2. Drop schema cascade
    engine
        .analyze("DROP SCHEMA s CASCADE;", &mut state)
        .unwrap();

    // Verify trigger and publication edges are cleaned up
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::TriggerOnTable { .. }
            ))
            .count()
            == 0
    );
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::PublicationIncludes { .. }
            ))
            .count()
            == 0
    );

    // 3. Drop a completely unrelated function (say public.unrelated())
    engine
        .analyze(
            "CREATE FUNCTION unrelated() RETURNS void LANGUAGE plpgsql AS 'BEGIN END';",
            &mut state,
        )
        .unwrap();

    let v = engine
        .analyze("DROP FUNCTION unrelated();", &mut state)
        .unwrap();

    assert!(
        !v.iter()
            .any(|violation| violation.rule_id == "broken-compute"),
        "Expected no broken-compute violation for unrelated function after schema drop cascade"
    );
}

#[test]
fn vacuum_full_without_target_rewrites_all_tables() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine.analyze("VACUUM FULL;", &mut state).unwrap();

    let violation = v
        .iter()
        .find(|v| v.rule_id == "vacuum-full")
        .expect("Expected vacuum-full violation");

    assert_eq!(violation.object_name, "<all tables>");
}

// Partition strategy matching.
#[test]
fn partition_strategy_mismatch_silent_on_regular_child() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    let parent_id = object_id("public", "parent");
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

    let child_id = object_id("public", "child");
    let child = safe_migrate::_internal::model::relation::RelationState::new(
        child_id,
        object_id("public", "postgres"),
        0,
        Some(0),
        safe_migrate::_internal::model::relation::RelationKind::Table,
        safe_migrate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    cache.insert_baseline(object_id("public", "child"), child);

    let mut state = AnalysisState::new(cache);

    let v = engine
        .analyze(
            "ALTER TABLE parent ATTACH PARTITION child FOR VALUES FROM (1) TO (10);",
            &mut state,
        )
        .unwrap();

    // A regular (non-partitioned) table attached to a RANGE parent is valid SQL.
    // The rule should only fire when the child HAS a partition strategy that mismatches.
    assert!(
        !v.iter().any(|v| v.rule_id == "partition-strategy-mismatch"),
        "partition-strategy-mismatch should NOT fire for attaching a regular table"
    );
}

#[test]
fn partition_strategy_mismatch_fires_on_mismatch() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    let parent_id = object_id("public", "parent");
    let mut parent = safe_migrate::_internal::model::relation::RelationState::new(
        parent_id.clone(),
        object_id("public", "postgres"),
        0,
        Some(10),
        safe_migrate::_internal::model::relation::RelationKind::Table,
        safe_migrate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    parent.partition_type = Some("RANGE".to_string());
    cache.insert_baseline(parent_id, parent);

    let child_id = object_id("public", "child");
    let mut child = safe_migrate::_internal::model::relation::RelationState::new(
        child_id,
        object_id("public", "postgres"),
        0,
        Some(0),
        safe_migrate::_internal::model::relation::RelationKind::Table,
        safe_migrate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    child.partition_type = Some("LIST".to_string());
    cache.insert_baseline(object_id("public", "child"), child);

    let mut state = AnalysisState::new(cache);

    // Valid multi-level sub-partitioning: RANGE parent attaching a LIST sub-partitioned child
    // with RANGE bounds (FOR VALUES FROM .. TO ..) must NOT fire partition-strategy-mismatch.
    let v_sub = engine
        .analyze(
            "ALTER TABLE parent ATTACH PARTITION child FOR VALUES FROM (1) TO (10);",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        !v_sub
            .iter()
            .any(|v| v.rule_id == "partition-strategy-mismatch"),
        "Valid PostgreSQL sub-partitioning (RANGE parent + LIST child with RANGE bounds) must not fire partition-strategy-mismatch. Got: {:?}",
        v_sub.iter().map(|v| v.rule_id).collect::<Vec<_>>()
    );

    // Mismatched FOR VALUES IN (...) bound on a RANGE parent MUST fire partition-strategy-mismatch.
    let v = engine
        .analyze(
            "ALTER TABLE parent ATTACH PARTITION child FOR VALUES IN (1, 2);",
            &mut state,
        )
        .unwrap();

    let rule_violations: Vec<&str> = v.iter().map(|v| v.rule_id).collect();
    assert!(
        v.iter().any(|v| v.rule_id == "partition-strategy-mismatch"),
        "Expected partition-strategy-mismatch violation when FOR VALUES bound disagrees with parent strategy. Got: {:?}",
        rule_violations
    );
}

#[test]
fn partition_strategy_mismatch_silent_on_match() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "
        CREATE TABLE parent(id int) PARTITION BY RANGE(id);
        CREATE TABLE child(id int) PARTITION BY RANGE(id);
        ALTER TABLE parent ATTACH PARTITION child FOR VALUES FROM (1) TO (10);
    ",
            &mut state,
        )
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "partition-strategy-mismatch"),
        "Expected no partition-strategy-mismatch violation when strategies match"
    );
}

// Enum additions inside transactions.
#[test]
fn alter_type_add_value_fires_inside_txn() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "BEGIN; ALTER TYPE public.mood ADD VALUE 'ok'; COMMIT;",
            &mut state,
        )
        .unwrap();

    let finding = v
        .iter()
        .find(|v| v.rule_id == "alter-type-add-value-txn")
        .expect("Expected alter-type-add-value-txn violation inside transaction");
    assert_eq!(finding.tier, ViolationTier::Tier2);
    assert!(
        finding
            .reason
            .contains("does not allow the new value to be used until commit")
    );
}

#[test]
fn alter_type_add_value_silent_outside_txn() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze("ALTER TYPE public.mood ADD VALUE 'ok';", &mut state)
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "alter-type-add-value-txn"),
        "Expected no alter-type-add-value-txn violation outside transaction"
    );
}

#[test]
fn alter_type_rename_value_is_not_reported_as_add_value() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
        .analyze(
            "BEGIN; ALTER TYPE public.mood RENAME VALUE 'sad' TO 'blue'; COMMIT;",
            &mut state,
        )
        .unwrap();

    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "alter-type-add-value-txn")
    );
}

// Guarded column drops.
