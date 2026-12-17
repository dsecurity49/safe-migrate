use crate::common::*;
use safe_migrate::_internal::analysis::evidence::EvidenceCode;
use safe_migrate::_internal::analysis::state::{AnalysisState, Confidence, RelationOverlay};
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::db::cache::DbCache;
use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
use safe_migrate::_internal::model::column::Column;
use safe_migrate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::model::role::{RoleOverlay, RoleState};
use safe_migrate::api::Config;

fn existing_table_cache() -> safe_migrate::_internal::db::cache::DbCache {
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "existing_t"),
        RelationState::new(
            object_id("public", "existing_t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(1),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    cache
}

#[test]
fn alter_table_if_exists_on_missing_relation_is_a_no_op() {
    let engine = setup_engine();
    let mut state = setup_state();
    let violations = engine
        .analyze(
            "ALTER TABLE IF EXISTS missing_t ADD COLUMN c int;",
            &mut state,
        )
        .expect("Squawk should parse ALTER TABLE IF EXISTS");

    let findings: Vec<(&str, &str)> = violations
        .iter()
        .map(|v| (v.rule_id, v.object_name.as_str()))
        .collect();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "schema-drift" || v.rule_id == "chain-conflict"),
        "IF EXISTS on an absent relation must not report drift/conflict: {findings:?}"
    );
}

#[test]
fn alter_table_without_if_exists_still_reports_an_absent_relation() {
    let engine = setup_engine();
    let mut state = setup_state();
    let violations = engine
        .analyze("ALTER TABLE missing_t ADD COLUMN c int;", &mut state)
        .expect("Squawk should parse ALTER TABLE");

    assert!(
        violations.iter().any(|v| v.rule_id == "schema-drift"),
        "an unguarded ALTER TABLE must still report schema drift"
    );
}

#[test]
fn alter_table_if_exists_on_existing_relation_still_applies() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(existing_table_cache());
    let violations = engine
        .analyze(
            "ALTER TABLE IF EXISTS existing_t ADD COLUMN c int;",
            &mut state,
        )
        .expect("Squawk should parse ALTER TABLE IF EXISTS");

    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "schema-drift" || v.rule_id == "chain-conflict"),
        "IF EXISTS on an existing relation must not be treated as absent"
    );
    assert!(matches!(
        state.local.relations.get(&object_id("public", "existing_t")),
        Some(RelationOverlay::Present(relation)) if relation.has_column("c")
    ));
}

#[test]
fn role_rename_is_not_a_silent_no_op() {
    let engine = setup_engine();
    let old_id = ObjectId::new("", "audit_role_old");
    let mut cache = synced_cache();
    cache.roles.insert(
        old_id.clone(),
        RoleState {
            id: old_id,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    let mut state = AnalysisState::with_baseline(cache, true);
    let violations = engine
        .analyze(
            "ALTER ROLE audit_role_old RENAME TO audit_role_new; \
             ALTER ROLE audit_role_new LOGIN;",
            &mut state,
        )
        .expect("Squawk should parse the role statements");

    assert!(
        !violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "a modeled role rename must not conflict with the following ALTER ROLE: {violations:?}"
    );
    assert!(
        matches!(
            state.local.roles.get(&ObjectId::new("", "audit_role_new")),
            Some(RoleOverlay::Present(_))
        ),
        "the renamed role must be present under its new name"
    );
    assert_ne!(
        state.confidence(),
        &Confidence::Exact,
        "role ownership and ACL references are not modeled, so confidence must be tainted"
    );
}

#[test]
fn aborted_transaction_records_skipped_statement() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "BEGIN; \
             ALTER TABLE missing_t ADD COLUMN c int; \
             DROP TABLE orders; \
             COMMIT;",
            &mut state,
        )
        .expect("Squawk should parse the transaction");

    assert!(
        state
            .not_evaluated()
            .iter()
            .any(|entry| entry.cause == EvidenceCode::TransactionAborted),
        "the statement skipped after the abort must be reported as not evaluated"
    );
    assert_ne!(
        state.confidence(),
        &Confidence::Exact,
        "an aborted transaction cannot leave the report at exact confidence"
    );
}

#[test]
fn aborted_transaction_omits_disabled_rules_from_not_evaluated() {
    let engine = SafeMigrateEngine::new(Config::default().disable_rule("destructive-cascade"));
    let mut state = setup_state();
    engine
        .analyze(
            "BEGIN; \
             ALTER TABLE missing_t ADD COLUMN c int; \
             DROP TABLE orders; \
             COMMIT;",
            &mut state,
        )
        .expect("Squawk should parse the transaction");

    let not_evaluated = state.not_evaluated();
    assert!(
        not_evaluated
            .iter()
            .any(|entry| entry.rule_id == "irreversible-migration"),
        "active relevant rules must still be reported as not evaluated"
    );
    assert!(
        !not_evaluated
            .iter()
            .any(|entry| entry.rule_id == "destructive-cascade"),
        "a disabled rule must not be reported as not evaluated"
    );
    assert!(
        !not_evaluated
            .iter()
            .any(|entry| entry.rule_id == "drop-database"),
        "an irrelevant rule must not be reported as not evaluated"
    );
}

#[test]
fn aborted_transaction_omits_allowed_inline_suppressions_from_not_evaluated() {
    let engine = SafeMigrateEngine::new(Config::default().with_allow_inline_suppressions(true));
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "-- safe-migrate: ignore-file(missing-idempotency)\n\
             BEGIN; \
             ALTER TABLE missing_t ADD COLUMN c int; \
             DROP TABLE orders; \
             COMMIT;",
            &mut state,
        )
        .expect("Squawk should parse the transaction");

    assert!(
        !state
            .not_evaluated()
            .iter()
            .any(|entry| entry.rule_id == "missing-idempotency"),
        "an allowed inline suppression must not be reported as not evaluated"
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "inline-suppression-disabled"),
        "an allowed inline suppression must not produce a configuration finding"
    );
}

#[test]
fn aborted_transaction_reports_disallowed_inline_suppression_once() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "-- safe-migrate: ignore-file(missing-idempotency)\n\
             BEGIN; \
             ALTER TABLE missing_t ADD COLUMN c int; \
             DROP TABLE orders; \
             COMMIT;",
            &mut state,
        )
        .expect("Squawk should parse the transaction");

    let inline_suppression: Vec<_> = findings
        .iter()
        .filter(|finding| finding.rule_id == "inline-suppression-disabled")
        .collect();
    assert_eq!(
        inline_suppression.len(),
        1,
        "the disallowed directive must produce exactly one configuration finding: {findings:#?}"
    );
    assert!(
        inline_suppression[0].source_range.is_some(),
        "the configuration finding must point at the directive"
    );
    assert!(
        !state
            .not_evaluated()
            .iter()
            .any(|entry| entry.rule_id == "missing-idempotency"),
        "a disallowed inline suppression must not also be reported as not evaluated"
    );
}

fn cache_with_role(name: &str) -> DbCache {
    let id = ObjectId::new("", name);
    let mut cache = synced_cache();
    cache.roles.insert(
        id.clone(),
        RoleState {
            id,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    cache
}

#[test]
fn role_rename_rolls_back_with_the_transaction() {
    let engine = setup_engine();
    let old_id = ObjectId::new("", "audit_role_old");
    let new_id = ObjectId::new("", "audit_role_new");
    let mut state = AnalysisState::with_baseline(cache_with_role("audit_role_old"), true);
    engine
        .analyze(
            "BEGIN; ALTER ROLE audit_role_old RENAME TO audit_role_new; ROLLBACK;",
            &mut state,
        )
        .expect("Squawk should parse the role transaction");

    assert!(matches!(
        state.local.roles.get(&old_id),
        Some(RoleOverlay::Present(_))
    ));
    assert!(
        !state.local.roles.contains_key(&new_id),
        "rollback must remove the renamed role"
    );
}

#[test]
fn role_rename_to_an_existing_role_conflicts() {
    let engine = setup_engine();
    let mut cache = cache_with_role("audit_role_old");
    let taken = ObjectId::new("", "audit_role_taken");
    cache.roles.insert(
        taken.clone(),
        RoleState {
            id: taken,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    let mut state = AnalysisState::with_baseline(cache, true);
    let violations = engine
        .analyze(
            "ALTER ROLE audit_role_old RENAME TO audit_role_taken;",
            &mut state,
        )
        .expect("Squawk should parse the role rename");

    assert!(
        violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "renaming onto an existing role must be a conflict: {violations:?}"
    );
}

#[test]
fn role_rename_updates_membership_references() {
    let engine = setup_engine();
    let old_id = ObjectId::new("", "audit_role_old");
    let new_id = ObjectId::new("", "audit_role_new");
    let mut cache = cache_with_role("audit_role_old");
    let member_id = ObjectId::new("", "audit_role_member");
    cache.roles.insert(
        member_id.clone(),
        RoleState {
            id: member_id.clone(),
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: vec![old_id],
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    let mut state = AnalysisState::with_baseline(cache, true);
    engine
        .analyze(
            "ALTER ROLE audit_role_old RENAME TO audit_role_new;",
            &mut state,
        )
        .expect("Squawk should parse the role rename");

    let Some(RoleOverlay::Present(member)) = state.local.roles.get(&member_id) else {
        panic!("member role should remain present");
    };
    assert_eq!(member.member_of, vec![new_id]);
}

#[test]
fn role_rename_rolls_back_membership_references() {
    let engine = setup_engine();
    let old_id = ObjectId::new("", "audit_role_old");
    let mut cache = cache_with_role("audit_role_old");
    let member_id = ObjectId::new("", "audit_role_member");
    cache.roles.insert(
        member_id.clone(),
        RoleState {
            id: member_id.clone(),
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: vec![old_id.clone()],
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    let mut state = AnalysisState::with_baseline(cache, true);
    engine
        .analyze(
            "BEGIN; ALTER ROLE audit_role_old RENAME TO audit_role_new; ROLLBACK;",
            &mut state,
        )
        .expect("Squawk should parse the role transaction");

    let Some(RoleOverlay::Present(member)) = state.local.roles.get(&member_id) else {
        panic!("member role should remain present");
    };
    assert_eq!(member.member_of, vec![old_id]);
}

fn cache_with_nullable_note(validated: bool, definition: &str) -> DbCache {
    let table = object_id("public", "check_not_null");
    let mut cache = cache_with_table("public", "check_not_null", None);
    cache
        .relations
        .get_mut(&table)
        .expect("baseline table")
        .columns
        .push(Column {
            name: "note".to_string(),
            data_type: Some("text".to_string()),
            type_id: None,
            is_nullable: true,
            default: None,
            avg_width: None,
            default_expr_text: None,
            type_modifier: Some(-1),
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        });
    cache.constraints.push(ConstraintState {
        table_id: table,
        name: "note_not_null_check".to_string(),
        kind: ConstraintKind::Check,
        validated,
        enforced: true,
        definition: Some(definition.to_string()),
        backing_index: None,
    });
    cache
}

#[test]
fn wide_alter_snapshots_the_relation_once_per_statement() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "BEGIN; \
             CREATE TABLE wide_t (id int); \
             ALTER TABLE wide_t ADD COLUMN a int, ADD COLUMN b int, ADD COLUMN c int;",
            &mut state,
        )
        .expect("Squawk should parse the wide ALTER");

    let wide_id = object_id("public", "wide_t");
    let frame = state
        .local
        .transactions
        .last()
        .expect("the transaction frame should still be open");
    let snapshots = frame
        .undo_log
        .iter()
        .filter(|change| {
            matches!(
                change,
                safe_migrate::_internal::analysis::transaction::StateChange::RelationSnapshot {
                    id,
                    ..
                } if id == &wide_id
            )
        })
        .count();
    assert_eq!(
        snapshots, 2,
        "CREATE and the multi-action ALTER each snapshot the relation once, not once per action"
    );

    engine
        .analyze("ROLLBACK;", &mut state)
        .expect("Squawk should parse ROLLBACK");
    assert!(
        !state.local.relations.contains_key(&wide_id),
        "rollback must still remove the table created in the transaction"
    );
}

#[test]
fn conflicted_statement_does_not_emit_secondary_findings() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache_with_nullable_note(true, "(note IS NOT NULL)"));
    let violations = engine
        .analyze(
            "ALTER TABLE check_not_null ALTER COLUMN missing TYPE text;",
            &mut state,
        )
        .expect("Squawk should parse the ALTER TABLE");

    assert!(
        violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "the missing column must remain a chain conflict: {violations:?}"
    );
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "type-change-rewrite"),
        "rules must not evaluate a statement that already conflicted: {violations:?}"
    );
}

#[test]
fn validated_check_implying_not_null_makes_set_not_null_fast() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache_with_nullable_note(true, "(note IS NOT NULL)"));
    let violations = engine
        .analyze(
            "ALTER TABLE check_not_null ALTER COLUMN note SET NOT NULL;",
            &mut state,
        )
        .expect("Squawk should parse SET NOT NULL");

    assert!(
        !violations
            .iter()
            .any(|v| v.reason.contains("Synchronous SET NOT NULL")),
        "a validated CHECK (note IS NOT NULL) makes SET NOT NULL metadata-only: {violations:?}"
    );
}

#[test]
fn validated_check_on_another_column_does_not_make_set_not_null_fast() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache_with_nullable_note(true, "other_column IS NOT NULL"));
    let violations = engine
        .analyze(
            "ALTER TABLE check_not_null ALTER COLUMN note SET NOT NULL;",
            &mut state,
        )
        .expect("Squawk should parse SET NOT NULL");

    assert!(
        violations
            .iter()
            .any(|v| v.reason.contains("Synchronous SET NOT NULL")),
        "a CHECK on a different column cannot prove note is not null: {violations:?}"
    );
}

#[test]
fn unvalidated_check_does_not_make_set_not_null_fast() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache_with_nullable_note(false, "note IS NOT NULL"));
    let violations = engine
        .analyze(
            "ALTER TABLE check_not_null ALTER COLUMN note SET NOT NULL;",
            &mut state,
        )
        .expect("Squawk should parse SET NOT NULL");

    assert!(
        violations
            .iter()
            .any(|v| v.reason.contains("Synchronous SET NOT NULL")),
        "an unvalidated CHECK cannot prove the column has no nulls: {violations:?}"
    );
}

#[test]
fn validated_compound_and_check_makes_set_not_null_fast() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache_with_nullable_note(
        true,
        "((note IS NOT NULL) AND (note <> ''::text))",
    ));
    let violations = engine
        .analyze(
            "ALTER TABLE check_not_null ALTER COLUMN note SET NOT NULL;",
            &mut state,
        )
        .expect("Squawk should parse SET NOT NULL");

    assert!(
        !violations
            .iter()
            .any(|v| v.reason.contains("Synchronous SET NOT NULL")),
        "a validated compound CHECK (note IS NOT NULL AND ...) makes SET NOT NULL metadata-only: {violations:?}"
    );
}

#[test]
fn foreign_key_on_known_empty_child_table_does_not_halt_for_large_parent() {
    let engine = setup_engine();
    let mut cache = synced_cache();

    let parent_id = object_id("public", "users");
    let mut parent = RelationState::new(
        parent_id.clone(),
        ObjectId::new("public", "postgres"),
        0,
        Some(250_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    parent.columns.push(Column::migration_created(
        "id".to_string(),
        Some("bigint".to_string()),
        false,
        None,
    ));
    cache.insert_baseline(parent_id.clone(), parent);
    cache.constraints.push(ConstraintState {
        table_id: parent_id,
        name: "users_pkey".to_string(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: None,
    });

    let child_id = object_id("public", "audit_logs");
    let mut child = RelationState::new(
        child_id.clone(),
        ObjectId::new("public", "postgres"),
        0,
        Some(0),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    child.columns.push(Column::migration_created(
        "user_id".to_string(),
        Some("bigint".to_string()),
        false,
        None,
    ));
    cache.insert_baseline(child_id, child);

    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "ALTER TABLE audit_logs ADD CONSTRAINT fk_audit_user FOREIGN KEY (user_id) REFERENCES users(id);",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "blocking-constraint"
            && matches!(
                v.tier,
                safe_migrate::_internal::report::violations::ViolationTier::Tier1
                    | safe_migrate::_internal::report::violations::ViolationTier::Tier2
            )),
        "0-row child table FK validation must not inherit 250k parent row count: {violations:?}"
    );
}

#[test]
fn attach_partition_with_prevalidated_bound_check_skips_child_scan() {
    let engine = setup_engine();
    let mut cache = synced_cache();

    let parent_id = object_id("public", "events");
    let mut parent = RelationState::new(
        parent_id.clone(),
        ObjectId::new("public", "postgres"),
        0,
        Some(0),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    parent.partition_type = Some("RANGE".to_string());
    parent.partition_by = Some("PARTITION BY RANGE (created_at)".to_string());
    parent.columns.push(Column::migration_created(
        "created_at".to_string(),
        Some("date".to_string()),
        false,
        None,
    ));
    cache.insert_baseline(parent_id, parent);

    let child_id = object_id("public", "events_2027");
    let mut child = RelationState::new(
        child_id.clone(),
        ObjectId::new("public", "postgres"),
        0,
        Some(100_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    child.columns.push(Column::migration_created(
        "created_at".to_string(),
        Some("date".to_string()),
        false,
        None,
    ));
    cache.insert_baseline(child_id.clone(), child);
    cache.constraints.push(ConstraintState {
        table_id: child_id,
        name: "events_2027_bound_ok".to_string(),
        kind: ConstraintKind::Check,
        validated: true,
        enforced: true,
        definition: Some(
            "((created_at IS NOT NULL) AND (created_at >= '2027-01-01'::date) AND (created_at < '2028-01-01'::date))".to_string(),
        ),
        backing_index: None,
    });

    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "ALTER TABLE events ATTACH PARTITION events_2027 FOR VALUES FROM ('2027-01-01') TO ('2028-01-01');",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "blocking-partition-mutation" && v.reason.contains("events_2027")),
        "validated partition-bound CHECK on child must skip child partition scan: {violations:?}"
    );
}

#[test]
fn conflicted_mutations_suppress_secondary_risk_rules() {
    let engine = setup_engine();
    let mut state = setup_state();
    let violations = engine
        .analyze(
            "CREATE TABLE t (id bigint PRIMARY KEY);
             CREATE VIEW v AS SELECT id FROM t;
             CREATE INDEX idx_on_v ON v (id);",
            &mut state,
        )
        .unwrap();
    assert!(
        violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "indexing a view must emit chain-conflict: {violations:?}"
    );
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "require-concurrent-index" && v.object_name.contains("idx_on_v")),
        "conflicted CREATE INDEX must not also emit require-concurrent-index: {violations:?}"
    );
}

#[test]
fn check_comparison_does_not_prove_not_null_under_three_valued_logic() {
    let cache = cache_with_nullable_note(true, "(note > '0')");
    let mut state = AnalysisState::new(cache);
    let engine = setup_engine();
    let violations = engine
        .analyze(
            "ALTER TABLE check_not_null ALTER COLUMN note SET NOT NULL;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.reason.contains("Synchronous SET NOT NULL")),
        "CHECK (note > '0') permits NULL under SQL 3VL and must NOT skip SET NOT NULL scan warning: {violations:?}"
    );
}

#[test]
fn security_definer_alter_respects_proconfig_handles_alter_routine_and_flags_public_search_path() {
    let mut cache = cache_with_nullable_note(true, "(note IS NOT NULL)");
    let fn_id = ObjectId::new("public", "fn_pinned()");
    let mut func = crate::_internal::model::function::FunctionState::with_inputs(
        fn_id.clone(),
        crate::_internal::model::function::RoutineKind::Function,
        vec![],
    );
    func.config
        .push("search_path=pg_catalog, pg_temp".to_string());
    cache.functions.insert(fn_id, func);

    let engine = setup_engine();

    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze(
            "ALTER FUNCTION public.fn_pinned() SECURITY DEFINER;",
            &mut s1,
        )
        .unwrap();
    assert!(
        !v1.iter()
            .any(|v| v.rule_id == "security-definer-without-search-path"),
        "ALTER FUNCTION SECURITY DEFINER with safe proconfig search_path must pass: {v1:?}"
    );

    let mut s2 = AnalysisState::new(cache.clone());
    let v2 = engine
        .analyze(
            "ALTER FUNCTION public.fn_pinned() SECURITY DEFINER; ALTER ROUTINE public.fn_pinned() RESET search_path;",
            &mut s2,
        )
        .unwrap();
    assert!(
        v2.iter()
            .any(|v| v.rule_id == "security-definer-without-search-path"),
        "ALTER ROUTINE RESET search_path on SECURITY DEFINER must fire: {v2:?}"
    );

    let mut s3 = AnalysisState::new(cache);
    let v3 = engine
        .analyze(
            "CREATE PROCEDURE public.p_bad() LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$ SELECT 1; $$;",
            &mut s3,
        )
        .unwrap();
    assert!(
        v3.iter().any(|v| {
            v.rule_id == "security-definer-without-search-path"
                && v.object_kind == crate::_internal::report::violations::ObjectKind::Procedure
        }),
        "SECURITY DEFINER procedure with search_path = public must fire with ObjectKind::Procedure: {v3:?}"
    );
}

#[test]
fn indexed_collation_rebuild_is_registered_in_secondary_rules() {
    assert!(
        crate::_internal::rules::registry::ALL_SECONDARY_RULES
            .iter()
            .any(|r| r.id == "indexed-collation-rebuild"),
        "indexed-collation-rebuild must be registered in SECONDARY_RULES"
    );
}
