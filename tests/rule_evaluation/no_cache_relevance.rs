use super::*;
use safe_migrate::_internal::analysis::transaction::StateChange;
use safe_migrate::_internal::db::cache::DbCache;

fn no_baseline_state() -> AnalysisState {
    AnalysisState::with_baseline(DbCache::new(), false)
}

#[test]
fn unresolved_create_index_without_baseline_excludes_irrelevant_rules_from_not_evaluated() {
    let engine = setup_engine();
    let mut state = no_baseline_state();

    engine
        .analyze("CREATE INDEX idx_users_email ON users (email);", &mut state)
        .unwrap();

    let skipped_ids: Vec<&str> = state.not_evaluated().iter().map(|e| e.rule_id).collect();
    for irrelevant in [
        "drop-database",
        "drop-schema-cascade",
        "disable-trigger",
        "vacuum-full",
        "sleep-while-holding-lock",
        "restrictive-policy",
        "overbroad-grant",
        "unindexed-dml-scan",
        "unindexed-fk-cascade-scan",
        "cascading-delete-blast-radius",
        "partition-strategy-mismatch",
        "blocking-mat-view-refresh",
        "alter-type-add-value-txn",
        "table-lock",
    ] {
        assert!(
            !skipped_ids.contains(&irrelevant),
            "irrelevant rule `{irrelevant}` must not appear in not_evaluated for CREATE INDEX: {skipped_ids:?}"
        );
    }
    assert!(
        skipped_ids.contains(&"chain-conflict"),
        "catalog-dependent chain-conflict must remain in not_evaluated when unresolved: {skipped_ids:?}"
    );
}

#[test]
fn schema_drift_without_baseline_records_baseline_unavailable_without_false_violation() {
    let engine = setup_engine();
    let mut state = no_baseline_state();

    let violations = engine
        .analyze("ALTER TABLE widgets ADD COLUMN status text;", &mut state)
        .unwrap();

    assert!(
        violations.iter().all(|v| v.rule_id != "schema-drift"),
        "missing baseline must not invent a schema-drift violation: {violations:#?}"
    );
    assert!(
        state.not_evaluated().iter().any(|entry| {
            entry.rule_id == "schema-drift" && entry.cause == EvidenceCode::BaselineUnavailable
        }),
        "schema-drift must report BaselineUnavailable in not_evaluated when targeting an unresolved object: {:?}",
        state.not_evaluated()
    );
}

#[test]
fn schema_drift_without_baseline_is_silent_for_in_migration_tables() {
    let engine = setup_engine();
    let mut state = no_baseline_state();

    let violations = engine
        .analyze(
            "CREATE TABLE widgets (id bigint PRIMARY KEY);
             ALTER TABLE widgets ADD COLUMN status text;",
            &mut state,
        )
        .unwrap();

    assert!(
        violations.iter().all(|v| v.rule_id != "schema-drift"),
        "in-migration table must not trigger schema-drift: {violations:#?}"
    );
    assert!(
        state
            .not_evaluated()
            .iter()
            .all(|entry| entry.rule_id != "schema-drift"),
        "in-migration table must not mark schema-drift not_evaluated: {:?}",
        state.not_evaluated()
    );
}

#[test]
fn unresolved_dml_records_transaction_and_script_activity_without_baseline() {
    let engine = setup_engine();

    // Inside an explicit transaction: unresolved UPDATE must record TransactionTableActivity.
    let mut tx_state = no_baseline_state();
    engine
        .analyze(
            "BEGIN;
             UPDATE unknown_orders SET status = 'archived' WHERE id = 1;",
            &mut tx_state,
        )
        .unwrap();
    let recorded_tx_dml = tx_state.local.transactions.iter().any(|frame| {
        frame.undo_log.iter().any(|change| {
            matches!(
                change,
                StateChange::TransactionTableActivity {
                    id,
                    is_dml: true,
                    is_temp_or_new: false,
                    ..
                } if id == &object_id("public", "unknown_orders")
            )
        })
    });
    assert!(
        recorded_tx_dml,
        "unresolved DML inside a transaction must record TransactionTableActivity"
    );

    // Outside an explicit transaction: unresolved UPDATE must record script_dml_targets.
    let mut script_state = no_baseline_state();
    engine
        .analyze(
            "UPDATE unknown_orders SET status = 'archived' WHERE id = 1;",
            &mut script_state,
        )
        .unwrap();
    assert!(
        script_state
            .local
            .script_dml_targets
            .contains(&object_id("public", "unknown_orders")),
        "unresolved DML outside a transaction must record script_dml_targets"
    );
}

#[test]
fn unresolved_dml_in_transaction_with_prior_ddl_lock_tracks_both_activities() {
    let engine = setup_engine();
    let mut state = no_baseline_state();

    engine
        .analyze(
            "BEGIN;
             ALTER TABLE unknown_orders ADD COLUMN note text;
             UPDATE unknown_orders SET note = 'x' WHERE id = 1;",
            &mut state,
        )
        .unwrap();

    let mut saw_lock = false;
    let mut saw_dml = false;
    for frame in &state.local.transactions {
        for change in &frame.undo_log {
            if let StateChange::TransactionTableActivity {
                id,
                is_dml,
                lock_mode,
                ..
            } = change
                && id == &object_id("public", "unknown_orders")
            {
                if *is_dml {
                    saw_dml = true;
                } else if lock_mode.is_some() {
                    saw_lock = true;
                }
            }
        }
    }
    assert!(
        saw_lock && saw_dml,
        "unresolved DDL lock and DML in a transaction must both be recorded (saw_lock={saw_lock}, saw_dml={saw_dml})"
    );
}

#[test]
fn missing_baseline_suppresses_stale_analyze_warning_on_size_aware_rules() {
    use safe_migrate::_internal::analysis::mutations::{Mutation, RefreshMaterializedViewMutation};
    use safe_migrate::_internal::analysis::state::{MutationResult, PreState};
    use safe_migrate::_internal::rules::views::MaterializedViewRefreshRule;
    use safe_migrate::_internal::rules::{Rule, RuleContext, UNKNOWN_ROW_COUNT_SUFFIX};

    let mutation = Mutation::RefreshMaterializedView(RefreshMaterializedViewMutation {
        id: object_id("public", "mv_sales"),
        concurrently: false,
        with_no_data: false,
    });
    let result = MutationResult::Unresolved(EvidenceCode::UnknownObjectState);
    let pre_state = PreState::default();
    let config = Config::default();

    // Without a baseline: no bogus "Run ANALYZE" warning; main finding carries UNKNOWN_ROW_COUNT_SUFFIX.
    let no_cache_state = no_baseline_state();
    let no_cache_ctx = RuleContext::new(
        &mutation,
        &result,
        &pre_state,
        &no_cache_state,
        &config,
        None,
    );
    let no_cache_violations = MaterializedViewRefreshRule.evaluate(&no_cache_ctx);
    assert!(
        no_cache_violations.iter().all(
            |v| !v.recipe.contains("Run ANALYZE") && !v.reason.contains("statistics are stale")
        ),
        "missing baseline must not emit a bogus Run ANALYZE stale-stats violation: {no_cache_violations:#?}"
    );
    assert!(
        no_cache_violations
            .iter()
            .any(|v| v.reason.contains(UNKNOWN_ROW_COUNT_SUFFIX)),
        "missing baseline finding must carry UNKNOWN_ROW_COUNT_SUFFIX: {no_cache_violations:#?}"
    );

    // With a synced baseline where relation stats are absent: preserves stale-stats warning.
    let synced_state = AnalysisState::new(synced_cache());
    let synced_ctx = RuleContext::new(&mutation, &result, &pre_state, &synced_state, &config, None);
    let synced_violations = MaterializedViewRefreshRule.evaluate(&synced_ctx);
    assert!(
        synced_violations
            .iter()
            .any(|v| v.recipe.contains("Run ANALYZE")),
        "synced baseline with missing relation stats should keep Run ANALYZE guidance: {synced_violations:#?}"
    );
}

#[test]
fn refined_relevance_omits_partition_and_sequence_rules_on_plain_ddl_and_tags_type_rewrite() {
    use safe_migrate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX;

    let engine = setup_engine();

    let mut create_state = no_baseline_state();
    engine
        .analyze(
            "CREATE TABLE orders (id bigint PRIMARY KEY, user_id bigint REFERENCES users(id));",
            &mut create_state,
        )
        .unwrap();
    let create_skipped: Vec<&str> = create_state
        .not_evaluated()
        .iter()
        .map(|e| e.rule_id)
        .collect();
    assert!(
        !create_skipped.contains(&"blocking-partition-mutation"),
        "non-partition CREATE TABLE must not report blocking-partition-mutation: {create_skipped:?}"
    );
    assert!(
        !create_skipped.contains(&"unreplicated-sequence-warning"),
        "CREATE TABLE without SERIAL/IDENTITY must not report unreplicated-sequence-warning: {create_skipped:?}"
    );

    let mut alter_state = no_baseline_state();
    engine
        .analyze(
            "ALTER TABLE users ADD COLUMN status text;",
            &mut alter_state,
        )
        .unwrap();
    let alter_skipped: Vec<&str> = alter_state
        .not_evaluated()
        .iter()
        .map(|e| e.rule_id)
        .collect();
    assert!(
        !alter_skipped.contains(&"unreplicated-sequence-warning"),
        "non-sequence ADD COLUMN must not report unreplicated-sequence-warning: {alter_skipped:?}"
    );

    let mut rewrite_state = no_baseline_state();
    let violations = engine
        .analyze(
            "ALTER TABLE users ALTER COLUMN bio TYPE varchar(100);",
            &mut rewrite_state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "type-change-rewrite"
                && v.reason.contains(UNKNOWN_ROW_COUNT_SUFFIX)),
        "type-change-rewrite without baseline must carry UNKNOWN_ROW_COUNT_SUFFIX: {violations:#?}"
    );
}
