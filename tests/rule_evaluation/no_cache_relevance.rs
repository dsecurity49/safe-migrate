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

    let violations = engine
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
        violations
            .iter()
            .any(|v| v.rule_id == "require-concurrent-index"),
        "require-concurrent-index must evaluate on unresolved CREATE INDEX: {violations:#?}"
    );
    assert!(
        skipped_ids.is_empty(),
        "every rule relevant to CREATE INDEX evaluates without a baseline and irrelevant rules must not appear in not_evaluated: {skipped_ids:?}"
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

#[test]
fn audit_d1_d2_d3_d4_regressions_for_relevance_and_unknown_row_suffix() {
    use safe_migrate::_internal::analysis::mutations::Mutation;
    use safe_migrate::_internal::rules::destructive::ReversibilityRule;
    use safe_migrate::_internal::rules::{Rule, UNKNOWN_ROW_COUNT_SUFFIX};

    // D1: ReversibilityRule must treat top-level SetReloptions as relevant.
    let set_relopts = Mutation::SetReloptions {
        id: object_id("public", "mv_sales"),
        kind: safe_migrate::_internal::model::reloption::ReloptionTarget::MaterializedView,
        attributes: vec![safe_migrate::_internal::analysis::facts::AttributeFact {
            name: "autovacuum_enabled".to_string(),
            namespace: None,
            value: Some("false".to_string()),
        }],
    };
    assert!(
        ReversibilityRule.is_relevant_to(&set_relopts),
        "ReversibilityRule::is_relevant_to must include Mutation::SetReloptions"
    );

    let engine = setup_engine();

    // D2 & D3: DROP TABLE IF EXISTS must not report schema-drift, missing-idempotency, or destructive-cascade.
    let mut drop_if_exists = no_baseline_state();
    engine
        .analyze("DROP TABLE IF EXISTS unknown_orders;", &mut drop_if_exists)
        .unwrap();
    let skipped: Vec<&str> = drop_if_exists
        .not_evaluated()
        .iter()
        .map(|e| e.rule_id)
        .collect();
    for noisy in ["schema-drift", "missing-idempotency", "destructive-cascade"] {
        assert!(
            !skipped.contains(&noisy),
            "DROP TABLE IF EXISTS must not report `{noisy}` in not_evaluated: {skipped:?}"
        );
    }

    // D2 & D3: CREATE TABLE without defaults and non-partition must not report schema-drift or volatile-default.
    let mut create_fk = no_baseline_state();
    engine
        .analyze(
            "CREATE TABLE orders (id bigint PRIMARY KEY, user_id bigint REFERENCES users(id));",
            &mut create_fk,
        )
        .unwrap();
    let create_skipped: Vec<&str> = create_fk
        .not_evaluated()
        .iter()
        .map(|e| e.rule_id)
        .collect();
    for noisy in ["schema-drift", "volatile-default"] {
        assert!(
            !create_skipped.contains(&noisy),
            "plain CREATE TABLE with FK must not report `{noisy}` in not_evaluated: {create_skipped:?}"
        );
    }

    // D3: CREATE INDEX CONCURRENTLY IF NOT EXISTS must not report require-concurrent-index, missing-idempotency, or dml-after-access-exclusive-lock.
    let mut cic = no_baseline_state();
    engine
        .analyze(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_users_email ON users (email);",
            &mut cic,
        )
        .unwrap();
    let cic_skipped: Vec<&str> = cic.not_evaluated().iter().map(|e| e.rule_id).collect();
    for noisy in [
        "require-concurrent-index",
        "missing-idempotency",
        "dml-after-access-exclusive-lock",
    ] {
        assert!(
            !cic_skipped.contains(&noisy),
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS must not report `{noisy}`: {cic_skipped:?}"
        );
    }

    // D3: Plain INSERT must not report cascading-delete-blast-radius, unindexed-dml-scan, or unindexed-fk-cascade-scan.
    let mut insert_state = no_baseline_state();
    engine
        .analyze(
            "INSERT INTO unknown_orders (id) VALUES (1);",
            &mut insert_state,
        )
        .unwrap();
    let insert_skipped: Vec<&str> = insert_state
        .not_evaluated()
        .iter()
        .map(|e| e.rule_id)
        .collect();
    for noisy in [
        "cascading-delete-blast-radius",
        "unindexed-dml-scan",
        "unindexed-fk-cascade-scan",
    ] {
        assert!(
            !insert_skipped.contains(&noisy),
            "INSERT must not report `{noisy}`: {insert_skipped:?}"
        );
    }

    // D4: DROP INDEX without baseline must carry UNKNOWN_ROW_COUNT_SUFFIX.
    {
        use safe_migrate::_internal::analysis::mutations::{DropIndex, Mutation};
        use safe_migrate::_internal::analysis::state::{MutationResult, PreState};
        use safe_migrate::_internal::rules::indexes::ConcurrentIndexRule;
        use safe_migrate::_internal::rules::{Rule, RuleContext};

        let mutation = Mutation::DropIndex(DropIndex {
            ids: vec![object_id("public", "idx_users_email")],
            if_exists: false,
            concurrently: false,
            cascade: false,
        });
        let result = MutationResult::Unresolved(EvidenceCode::UnknownObjectState);
        let pre_state = PreState::default();
        let config = Config::default();
        let no_cache_state = no_baseline_state();
        let ctx = RuleContext::new(
            &mutation,
            &result,
            &pre_state,
            &no_cache_state,
            &config,
            None,
        );
        let violations = ConcurrentIndexRule.evaluate(&ctx);
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "require-concurrent-drop-index"
                    && v.reason.contains(UNKNOWN_ROW_COUNT_SUFFIX)),
            "DROP INDEX without baseline must carry UNKNOWN_ROW_COUNT_SUFFIX: {violations:#?}"
        );
    }
}

#[test]
fn audit_h1_m1_insert_on_conflict_and_replica_identity_relevance() {
    let engine = setup_engine();

    // H1: INSERT ... ON CONFLICT DO UPDATE must match UnindexedFkCascadeScanRule::is_relevant_to
    // (must not trip debug_assert! in engine.rs when tier2_threshold_rows == 0).
    let cfg = Config {
        tier2_threshold_rows: 0,
        ..Default::default()
    };
    let mut upsert_state = no_baseline_state();
    let engine_zero = SafeMigrateEngine::new(cfg);
    let _ = engine_zero
        .analyze(
            "CREATE TABLE parent (id bigint PRIMARY KEY);
             CREATE TABLE child (id bigint PRIMARY KEY, parent_id bigint REFERENCES parent(id));
             INSERT INTO parent (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET id = EXCLUDED.id;",
            &mut upsert_state,
        )
        .unwrap();

    // M1: CREATE TABLE with PRIMARY KEY must not report publication-missing-replica-identity.
    let mut pk_state = no_baseline_state();
    engine
        .analyze(
            "CREATE TABLE orders (id bigint PRIMARY KEY, user_id bigint REFERENCES users(id));",
            &mut pk_state,
        )
        .unwrap();
    let pk_skipped: Vec<&str> = pk_state.not_evaluated().iter().map(|e| e.rule_id).collect();
    assert!(
        !pk_skipped.contains(&"publication-missing-replica-identity"),
        "CREATE TABLE with PRIMARY KEY must not report publication-missing-replica-identity: {pk_skipped:?}"
    );

    // M1: Plain INSERT must not report publication-missing-replica-identity.
    let mut ins_state = no_baseline_state();
    engine
        .analyze(
            "INSERT INTO unknown_orders (id) VALUES (1);",
            &mut ins_state,
        )
        .unwrap();
    let ins_skipped: Vec<&str> = ins_state
        .not_evaluated()
        .iter()
        .map(|e| e.rule_id)
        .collect();
    assert!(
        !ins_skipped.contains(&"publication-missing-replica-identity"),
        "plain INSERT must not report publication-missing-replica-identity: {ins_skipped:?}"
    );
}

#[test]
fn step2_group_a_locks_indexes_rewrites_evaluate_without_baseline() {
    let engine = setup_engine();

    let cases: &[(&str, &str)] = &[
        (
            "CREATE INDEX idx_u_email ON users (email);",
            "require-concurrent-index",
        ),
        ("DROP INDEX idx_u_email;", "require-concurrent-drop-index"),
        ("REINDEX TABLE users;", "require-concurrent-reindex"),
        (
            "ALTER TABLE users ADD CONSTRAINT ck_pos CHECK (age > 0);",
            "blocking-constraint",
        ),
        (
            "ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users (id);",
            "blocking-constraint",
        ),
        (
            "ALTER TABLE users ALTER COLUMN email SET NOT NULL;",
            "blocking-constraint",
        ),
        (
            "ALTER TABLE users ADD CONSTRAINT uq_email UNIQUE (email);",
            "blocking-index-constraint",
        ),
        (
            "ALTER TABLE users ADD COLUMN bio text NOT NULL;",
            "size-aware-add-column",
        ),
        (
            "ALTER TABLE users ADD COLUMN tok float8 DEFAULT random();",
            "size-aware-add-column",
        ),
        (
            "ALTER TABLE users ADD COLUMN full_name text GENERATED ALWAYS AS (first_name || last_name) STORED;",
            "size-aware-add-column",
        ),
        (
            "ALTER TABLE users ALTER COLUMN age TYPE bigint;",
            "type-change-rewrite",
        ),
        (
            "ALTER TABLE events ATTACH PARTITION events_2026 FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');",
            "blocking-partition-mutation",
        ),
        (
            "ALTER TABLE events DETACH PARTITION events_2026;",
            "blocking-partition-mutation",
        ),
        (
            "REFRESH MATERIALIZED VIEW mv_daily_stats;",
            "blocking-mat-view-refresh",
        ),
        ("VACUUM FULL users;", "vacuum-full"),
        ("CLUSTER users USING idx_u_email;", "vacuum-full"),
        ("LOCK TABLE users IN ACCESS EXCLUSIVE MODE;", "table-lock"),
        (
            "CREATE TABLE users_backup AS SELECT * FROM users;",
            "create-table-as-select",
        ),
    ];

    for (sql, expected_rule) in cases {
        let mut state = no_baseline_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().any(|v| v.rule_id == *expected_rule),
            "expected `{expected_rule}` for `{sql}` without baseline; got: {violations:#?}"
        );
        assert!(
            violations
                .iter()
                .all(|v| !v.reason.contains("statistics are stale")),
            "must not emit bogus stale-stats warning for `{sql}` without baseline: {violations:#?}"
        );
        assert!(
            state
                .not_evaluated()
                .iter()
                .all(|e| e.rule_id != "chain-conflict"),
            "chain-conflict must not pollute not_evaluated for `{sql}`"
        );
    }
}

#[test]
fn step2_group_a_security_rls_and_data_loss_evaluate_without_baseline() {
    let engine = setup_engine();

    let cases: &[(&str, &str)] = &[
        ("DROP TABLE users;", "irreversible-migration"),
        ("TRUNCATE TABLE users;", "irreversible-migration"),
        (
            "ALTER TABLE users DROP COLUMN bio;",
            "irreversible-migration",
        ),
        (
            "ALTER TABLE users RENAME TO users_old;",
            "backwards-incompatible-rename",
        ),
        (
            "ALTER TABLE users RENAME COLUMN bio TO biography;",
            "backwards-incompatible-rename",
        ),
        (
            "ALTER SCHEMA app RENAME TO app_v2;",
            "backwards-incompatible-rename",
        ),
        ("DROP VIEW active_users;", "destructive-object-drop"),
        (
            "DROP MATERIALIZED VIEW mv_daily;",
            "destructive-object-drop",
        ),
        (
            "ALTER TABLE users SET (autovacuum_enabled = false);",
            "destructive-object-drop",
        ),
        (
            "ALTER TABLE users ALTER COLUMN bio SET STATISTICS 0;",
            "destructive-object-drop",
        ),
        ("DROP DATABASE prod;", "drop-database"),
        ("DROP SCHEMA legacy CASCADE;", "drop-schema-cascade"),
        (
            "DROP VIEW active_users CASCADE;",
            "destructive-general-cascade",
        ),
        ("GRANT ALL ON users TO PUBLIC;", "overbroad-grant"),
        (
            "ALTER TABLE users DISABLE ROW LEVEL SECURITY;",
            "overbroad-grant",
        ),
        (
            "ALTER TABLE users ENABLE ROW LEVEL SECURITY;",
            "rls-default-deny",
        ),
        (
            "CREATE POLICY p_open ON users FOR SELECT USING (true);",
            "overbroad-grant",
        ),
        ("DROP POLICY p_tenant ON users;", "overbroad-grant"),
        ("CREATE ROLE admin_bot SUPERUSER;", "overbroad-grant"),
        (
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO PUBLIC;",
            "overbroad-grant",
        ),
        (
            "CREATE FUNCTION get_secret() RETURNS text LANGUAGE sql SECURITY DEFINER AS $$ SELECT 'x' $$;",
            "security-definer-without-search-path",
        ),
        (
            "ALTER FUNCTION get_secret() SECURITY DEFINER;",
            "security-definer-without-search-path",
        ),
        (
            "CREATE POLICY p_restrict ON users AS RESTRICTIVE FOR SELECT USING (active);",
            "restrictive-policy",
        ),
        ("ALTER TABLE users DISABLE TRIGGER ALL;", "disable-trigger"),
        (
            "ALTER TABLE users REPLICA IDENTITY FULL;",
            "unbounded-replica-identity-full",
        ),
    ];

    for (sql, expected_rule) in cases {
        let mut state = no_baseline_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().any(|v| v.rule_id == *expected_rule),
            "expected `{expected_rule}` for `{sql}` without baseline; got: {violations:#?}"
        );
    }
}

#[test]
fn step2_group_a_transactions_dml_and_syntax_evaluate_without_baseline() {
    let engine = setup_engine();

    let cases: &[(&str, &str)] = &[
        (
            "BEGIN; CREATE INDEX CONCURRENTLY idx_u ON users (email); COMMIT;",
            "concurrent-in-transaction",
        ),
        (
            "BEGIN; DROP INDEX CONCURRENTLY idx_u; COMMIT;",
            "concurrent-in-transaction",
        ),
        (
            "BEGIN; REINDEX TABLE CONCURRENTLY users; COMMIT;",
            "concurrent-in-transaction",
        ),
        (
            "BEGIN; ALTER TABLE events DETACH PARTITION events_2026 CONCURRENTLY; COMMIT;",
            "concurrent-in-transaction",
        ),
        (
            "BEGIN; ALTER TYPE status ADD VALUE 'archived'; COMMIT;",
            "alter-type-add-value-txn",
        ),
        (
            "ALTER TABLE users ADD COLUMN tok float8 DEFAULT random();",
            "volatile-default",
        ),
        (
            "CREATE INDEX idx_u_email ON users (email);",
            "missing-idempotency",
        ),
        (
            "CREATE INDEX idx_u_email ON users (email);",
            "require-lock-timeout",
        ),
        (
            "CREATE INDEX idx_u_email ON users (email);",
            "require-statement-timeout",
        ),
        ("UPDATE users SET active = false;", "unbounded-dml"),
        ("DELETE FROM users;", "unbounded-dml"),
        (
            "BEGIN; ALTER TABLE users ADD COLUMN x int; UPDATE users SET x = 1 WHERE id = 1; COMMIT;",
            "dml-after-access-exclusive-lock",
        ),
        (
            "BEGIN; ALTER TABLE users ADD COLUMN x int; SELECT pg_sleep(1); COMMIT;",
            "sleep-while-holding-lock",
        ),
        (
            "BEGIN; CREATE SUBSCRIPTION sub1 CONNECTION 'host=db' PUBLICATION pub1; COMMIT;",
            "concurrent-subscription-in-transaction",
        ),
    ];

    for (sql, expected_rule) in cases {
        let mut state = no_baseline_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().any(|v| v.rule_id == *expected_rule),
            "expected `{expected_rule}` for `{sql}` without baseline; got: {violations:#?}"
        );
    }
}

#[test]
fn step2_intra_migration_safe_controls_beat_stateless_linters() {
    let engine = setup_engine();

    // 1. CREATE TABLE then CREATE INDEX in same migration: brand-new empty table is safe.
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "CREATE TABLE fresh (id int); CREATE INDEX idx_fresh_id ON fresh (id);",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .all(|v| v.rule_id != "require-concurrent-index"),
        "CREATE INDEX on brand-new table created in same migration must not false-positive: {violations:#?}"
    );

    // 1b. CREATE TABLE IF NOT EXISTS without a baseline may hit an existing populated table.
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "CREATE TABLE IF NOT EXISTS fresh (id int); CREATE INDEX idx_fresh_id ON fresh (id);",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "require-concurrent-index"),
        "CREATE INDEX after CREATE TABLE IF NOT EXISTS without baseline must still flag: {violations:#?}"
    );

    // 2. CREATE TABLE then ADD COLUMN NOT NULL without DEFAULT in same migration: empty table is safe.
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "CREATE TABLE fresh (id int); ALTER TABLE fresh ADD COLUMN email text NOT NULL;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .all(|v| v.rule_id != "size-aware-add-column"),
        "ADD COLUMN NOT NULL on brand-new empty table must not false-positive: {violations:#?}"
    );

    // 3. CREATE TEMP TABLE then CREATE INDEX / ADD CONSTRAINT: temp tables never block other sessions.
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "CREATE TEMP TABLE tmp_work (id int); CREATE INDEX idx_tmp_id ON tmp_work (id); ALTER TABLE tmp_work ADD CONSTRAINT ck_tmp CHECK (id > 0);",
            &mut state,
        )
        .unwrap();
    assert!(
        violations.iter().all(|v| {
            v.rule_id != "require-concurrent-index" && v.rule_id != "blocking-constraint"
        }),
        "TEMP table index/constraint must not false-positive: {violations:#?}"
    );

    // 4. CREATE TABLE then RENAME COLUMN in same migration: not a baseline rename.
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "CREATE TABLE fresh (id int, old_col text); ALTER TABLE fresh RENAME COLUMN old_col TO new_col;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .all(|v| v.rule_id != "backwards-incompatible-rename"),
        "RENAME COLUMN on newly created table must not false-positive: {violations:#?}"
    );

    // 5. PG 11+ non-volatile DEFAULT (now() is STABLE, not VOLATILE): safe add-column.
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "ALTER TABLE users ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .all(|v| v.rule_id != "size-aware-add-column" && v.rule_id != "volatile-default"),
        "PG 11+ STABLE DEFAULT now() must not false-positive: {violations:#?}"
    );
}

#[test]
fn step2_group_b_catalog_dependent_rules_stay_honestly_in_not_evaluated() {
    let engine = setup_engine();

    // 1. REFRESH MATERIALIZED VIEW CONCURRENTLY stays in not_evaluated (no false positive on unknown unique index).
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "REFRESH MATERIALIZED VIEW CONCURRENTLY mv_daily;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .all(|v| v.rule_id != "blocking-mat-view-refresh"),
        "CONCURRENTLY refresh on unknown MV must not false-positive: {violations:#?}"
    );
    assert!(
        state
            .not_evaluated()
            .iter()
            .any(|e| e.rule_id == "blocking-mat-view-refresh"),
        "CONCURRENTLY refresh on unknown MV must stay honestly in not_evaluated"
    );

    // 2. DROP TABLE CASCADE fires irreversible-migration while destructive-cascade stays in not_evaluated.
    let mut state = no_baseline_state();
    let violations = engine
        .analyze("DROP TABLE users CASCADE;", &mut state)
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "irreversible-migration"),
        "DROP TABLE CASCADE must fire irreversible-migration: {violations:#?}"
    );
    assert!(
        state
            .not_evaluated()
            .iter()
            .any(|e| e.rule_id == "destructive-cascade"),
        "destructive-cascade must remain in not_evaluated without baseline"
    );

    // 3. ATTACH PARTITION fires blocking-partition-mutation while partition-strategy-mismatch stays in not_evaluated.
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "ALTER TABLE events ATTACH PARTITION events_p1 FOR VALUES FROM (1) TO (10);",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "blocking-partition-mutation"),
        "ATTACH PARTITION must fire blocking-partition-mutation: {violations:#?}"
    );
    assert!(
        state
            .not_evaluated()
            .iter()
            .any(|e| e.rule_id == "partition-strategy-mismatch"),
        "partition-strategy-mismatch must remain in not_evaluated without baseline"
    );

    // 4. ALTER FUNCTION RESET search_path on unknown routine stays in not_evaluated (unknown security mode).
    let mut state = no_baseline_state();
    let violations = engine
        .analyze("ALTER FUNCTION unknown_fn() RESET search_path;", &mut state)
        .unwrap();
    assert!(
        violations
            .iter()
            .all(|v| v.rule_id != "security-definer-without-search-path"),
        "RESET search_path on unknown routine must not false-positive: {violations:#?}"
    );
    assert!(
        state
            .not_evaluated()
            .iter()
            .any(|e| e.rule_id == "security-definer-without-search-path"),
        "RESET search_path on unknown routine must remain in not_evaluated"
    );
}

fn scoped_public_only_state() -> AnalysisState {
    use safe_migrate::_internal::db::cache::{CatalogCoverage, SchemaCoverage};

    let mut cache = synced_cache();
    cache.metadata.schemas = Some(vec!["public".to_string()]);
    cache.coverage = CatalogCoverage {
        schema_scope: SchemaCoverage::from_sync_scope(Some(&["public".to_string()])),
        families: cache.coverage.families.clone(),
    };
    AnalysisState::new(cache)
}

#[test]
fn scoped_cache_out_of_scope_targets_record_not_evaluated_without_silent_drops() {
    let engine = setup_engine();

    // 1. OverbroadGrantRule: RLS/policy mutations on out-of-scope table record not_evaluated.
    for sql in [
        "ALTER TABLE billing.invoices DISABLE ROW LEVEL SECURITY;",
        "DROP POLICY p_tenant ON billing.invoices;",
    ] {
        let mut state = scoped_public_only_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().all(|v| v.rule_id != "overbroad-grant"),
            "scoped-cache out-of-scope `{sql}` should not emit speculative overbroad-grant: {violations:#?}"
        );
        assert!(
            state
                .not_evaluated()
                .iter()
                .any(|e| e.rule_id == "overbroad-grant"),
            "scoped-cache out-of-scope `{sql}` must record overbroad-grant in not_evaluated"
        );
    }

    // 2. DmlAfterAccessExclusiveLockRule: lock + DML on out-of-scope table records not_evaluated.
    let mut state = scoped_public_only_state();
    let violations = engine
        .analyze(
            "BEGIN; LOCK TABLE billing.invoices IN ACCESS EXCLUSIVE MODE; UPDATE billing.invoices SET amount = 0; COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .all(|v| v.rule_id != "dml-after-access-exclusive-lock"),
        "scoped-cache out-of-scope DML after lock should not emit speculative violation: {violations:#?}"
    );
    assert!(
        state
            .not_evaluated()
            .iter()
            .any(|e| e.rule_id == "dml-after-access-exclusive-lock"),
        "scoped-cache out-of-scope DML after lock must record dml-after-access-exclusive-lock in not_evaluated"
    );

    // 3. UnboundedReplicaIdentityFullRule: REPLICA IDENTITY FULL on out-of-scope table records not_evaluated.
    let mut state = scoped_public_only_state();
    let violations = engine
        .analyze(
            "ALTER TABLE billing.invoices REPLICA IDENTITY FULL;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .all(|v| v.rule_id != "unbounded-replica-identity-full"),
        "scoped-cache out-of-scope REPLICA IDENTITY FULL should not emit speculative violation: {violations:#?}"
    );
    assert!(
        state
            .not_evaluated()
            .iter()
            .any(|e| e.rule_id == "unbounded-replica-identity-full"),
        "scoped-cache out-of-scope REPLICA IDENTITY FULL must record unbounded-replica-identity-full in not_evaluated"
    );

    // 4. ReversibilityRule: RENAME / DROP VIEW on out-of-scope objects record not_evaluated.
    for sql in [
        "ALTER TABLE billing.invoices RENAME TO invoices_old;",
        "ALTER TABLE billing.invoices RENAME COLUMN amount TO total_amount;",
        "DROP VIEW billing.v_invoices;",
    ] {
        let mut state = scoped_public_only_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations
                .iter()
                .all(|v| v.rule_id != "irreversible-migration"),
            "scoped-cache out-of-scope `{sql}` should not emit speculative irreversible-migration: {violations:#?}"
        );
        assert!(
            state
                .not_evaluated()
                .iter()
                .any(|e| e.rule_id == "irreversible-migration"),
            "scoped-cache out-of-scope `{sql}` must record irreversible-migration in not_evaluated"
        );
    }
}

#[test]
fn scoped_cache_out_of_scope_tables_suppress_bogus_run_analyze_warnings() {
    let engine = setup_engine();

    for sql in [
        "ALTER TABLE billing.invoices ADD CONSTRAINT chk_amt CHECK (amount > 0);",
        "CREATE INDEX idx_billing_inv_amt ON billing.invoices (amount);",
        "ALTER TABLE billing.events DETACH PARTITION billing.events_2025;",
        "REFRESH MATERIALIZED VIEW billing.mv_invoices;",
        "ALTER TABLE billing.invoices ADD COLUMN note text DEFAULT md5(random()::text);",
    ] {
        let mut state = scoped_public_only_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().all(|v| !v.recipe.contains("Run ANALYZE")
                && !v.reason.contains("statistics are offline/stale")
                && !v.reason.contains("statistics are stale")),
            "scoped-cache out-of-scope `{sql}` must not emit bogus Run ANALYZE stale-stats warnings: {violations:#?}"
        );
    }
}

#[test]
fn no_cache_diagnostics_omit_fabricated_row_counts_and_keep_unknown_suffixes() {
    use safe_migrate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX;

    let engine = setup_engine();

    // 1. ATTACH PARTITION in --no-cache must not fabricate "scans 10000 rows".
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "ALTER TABLE events ATTACH PARTITION events_p1 FOR VALUES FROM (1) TO (10);",
            &mut state,
        )
        .unwrap();
    let attach = violations
        .iter()
        .find(|v| v.rule_id == "blocking-partition-mutation")
        .expect("ATTACH PARTITION must fire blocking-partition-mutation");
    assert!(
        !attach.reason.contains("10000 rows"),
        "ATTACH PARTITION in --no-cache must not fabricate default_rows: {}",
        attach.reason
    );
    assert!(
        attach.reason.contains(UNKNOWN_ROW_COUNT_SUFFIX),
        "ATTACH PARTITION in --no-cache must carry UNKNOWN_ROW_COUNT_SUFFIX: {}",
        attach.reason
    );

    // 2. VACUUM FULL and REINDEX TABLE in --no-cache carry UNKNOWN_ROW_COUNT_SUFFIX.
    let mut state = no_baseline_state();
    let violations = engine.analyze("VACUUM FULL users;", &mut state).unwrap();
    let vac = violations
        .iter()
        .find(|v| v.rule_id == "vacuum-full")
        .expect("VACUUM FULL must fire vacuum-full");
    assert!(
        vac.reason.contains(UNKNOWN_ROW_COUNT_SUFFIX),
        "VACUUM FULL in --no-cache must carry UNKNOWN_ROW_COUNT_SUFFIX: {}",
        vac.reason
    );

    let mut state = no_baseline_state();
    let violations = engine.analyze("REINDEX TABLE users;", &mut state).unwrap();
    let reidx = violations
        .iter()
        .find(|v| v.rule_id == "require-concurrent-reindex")
        .expect("REINDEX TABLE must fire require-concurrent-reindex");
    assert!(
        reidx.reason.contains(UNKNOWN_ROW_COUNT_SUFFIX),
        "REINDEX TABLE in --no-cache must carry UNKNOWN_ROW_COUNT_SUFFIX: {}",
        reidx.reason
    );
}

#[test]
fn no_cache_reversibility_catalog_dependent_branches_stay_in_not_evaluated_and_alter_function_rename_is_ignored_by_security_definer()
 {
    let engine = setup_engine();

    // 1. Catalog-dependent ReversibilityRule branches stay honestly in not_evaluated in --no-cache.
    for sql in [
        "ALTER TABLE users DROP CONSTRAINT users_email_key;",
        "ALTER TABLE users ALTER COLUMN email DROP NOT NULL;",
        "DROP FUNCTION legacy_fn(int);",
        "ALTER TYPE address_t DROP ATTRIBUTE zip;",
        "ALTER TABLE users REPLICA IDENTITY NOTHING;",
    ] {
        let mut state = no_baseline_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations
                .iter()
                .all(|v| v.rule_id != "irreversible-migration"),
            "catalog-dependent reversibility check `{sql}` must not emit speculative violation in --no-cache: {violations:#?}"
        );
        assert!(
            state
                .not_evaluated()
                .iter()
                .any(|e| e.rule_id == "irreversible-migration"),
            "catalog-dependent reversibility check `{sql}` must stay honestly in not_evaluated in --no-cache"
        );
    }

    // 2. Non-security ALTER FUNCTION RENAME must not appear in security-definer not_evaluated.
    let mut state = no_baseline_state();
    engine
        .analyze("ALTER FUNCTION f_sec() RENAME TO f_sec_new;", &mut state)
        .unwrap();
    assert!(
        state
            .not_evaluated()
            .iter()
            .all(|e| e.rule_id != "security-definer-without-search-path"),
        "ALTER FUNCTION RENAME must not emit security-definer-without-search-path in not_evaluated: {:#?}",
        state.not_evaluated()
    );
}

#[test]
fn scoped_cache_alter_policy_avoids_double_reporting_and_reindex_omits_suffix_for_local_tables() {
    use safe_migrate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX;

    let engine = setup_engine();

    // 1. Tautology ALTER POLICY on out-of-scope table emits Tier1 violation without duplicate not_evaluated.
    for sql in [
        "ALTER POLICY p_open ON billing.invoices USING (true);",
        "ALTER POLICY p_lock ON billing.invoices USING (false);",
    ] {
        let mut state = scoped_public_only_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().any(|v| v.rule_id == "overbroad-grant"),
            "tautology `{sql}` must still emit overbroad-grant: {violations:#?}"
        );
        assert!(
            state
                .not_evaluated()
                .iter()
                .all(|e| e.rule_id != "overbroad-grant"),
            "tautology `{sql}` must not double-report overbroad-grant in not_evaluated: {:#?}",
            state.not_evaluated()
        );
    }

    // 2. Non-tautology predicate ALTER POLICY on out-of-scope table records not_evaluated without speculative violation.
    let mut state = scoped_public_only_state();
    let violations = engine
        .analyze(
            "ALTER POLICY p_tenant ON billing.invoices USING (tenant_id = current_setting('app.tenant')::int);",
            &mut state,
        )
        .unwrap();
    assert!(
        violations.iter().all(|v| v.rule_id != "overbroad-grant"),
        "non-tautology ALTER POLICY on out-of-scope table must not emit speculative violation: {violations:#?}"
    );
    assert!(
        state
            .not_evaluated()
            .iter()
            .any(|e| e.rule_id == "overbroad-grant"),
        "non-tautology ALTER POLICY on out-of-scope table must record overbroad-grant in not_evaluated"
    );

    // 3. Policy rename on out-of-scope table emits neither violation nor not_evaluated for overbroad-grant.
    let mut state = scoped_public_only_state();
    let violations = engine
        .analyze(
            "ALTER POLICY p_old ON billing.invoices RENAME TO p_new;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations.iter().all(|v| v.rule_id != "overbroad-grant")
            && state
                .not_evaluated()
                .iter()
                .all(|e| e.rule_id != "overbroad-grant"),
        "ALTER POLICY RENAME must not emit violation or not_evaluated for overbroad-grant"
    );

    // 4. REINDEX TABLE / REINDEX INDEX on migration-created objects in --no-cache omit UNKNOWN_ROW_COUNT_SUFFIX.
    let mut state = no_baseline_state();
    let violations = engine
        .analyze(
            "CREATE TABLE newly_created (id int); CREATE INDEX idx_new ON newly_created (id); REINDEX TABLE newly_created; REINDEX INDEX idx_new;",
            &mut state,
        )
        .unwrap();
    let reindex_violations: Vec<_> = violations
        .iter()
        .filter(|v| v.rule_id == "require-concurrent-reindex")
        .collect();
    assert_eq!(
        reindex_violations.len(),
        2,
        "expected both REINDEX TABLE and REINDEX INDEX findings: {reindex_violations:#?}"
    );
    for v in reindex_violations {
        assert!(
            !v.reason.contains(UNKNOWN_ROW_COUNT_SUFFIX),
            "migration-created target must not append UNKNOWN_ROW_COUNT_SUFFIX: {}",
            v.reason
        );
    }
}

#[test]
fn coderabbit_group_c_set_access_method_truncate_cascade_and_pg_temp_partition_regressions() {
    let engine = setup_engine();

    // #05: Unresolved ALTER TABLE ... SET ACCESS METHOD heap must stay in not_evaluated (not silently pass).
    let mut s_am = no_baseline_state();
    let _ = engine
        .analyze("ALTER TABLE unknown_tbl SET ACCESS METHOD heap;", &mut s_am)
        .unwrap();
    assert!(
        s_am.not_evaluated()
            .iter()
            .any(|ne| ne.rule_id == "blocking-constraint"),
        "unresolved SET ACCESS METHOD must record blocking-constraint in not_evaluated: {:#?}",
        s_am.not_evaluated()
    );

    // #06: TRUNCATE on a newly created parent with a pre-existing child or FK CASCADE target must not be suppressed.
    let mut cache = synced_cache();
    let parent_id = ObjectId::new("public", "existing_child");
    cache.relations.insert(
        parent_id.clone(),
        RelationState {
            id: parent_id,
            kind: RelationKind::Table,
            persistence: Persistence::Permanent,
            estimated_rows: Some(5_000),
            ..Default::default()
        },
    );
    let mut s_tr = AnalysisState::new(cache);
    let v_tr = engine
        .analyze(
            "BEGIN;              CREATE TABLE fresh_parent (id int PRIMARY KEY);              ALTER TABLE existing_child ADD COLUMN parent_id int REFERENCES fresh_parent(id);              TRUNCATE fresh_parent CASCADE;              COMMIT;",
            &mut s_tr,
        )
        .unwrap();
    assert!(
        v_tr.iter()
            .any(|v| v.rule_id == "irreversible-migration" && v.tier == ViolationTier::Tier1),
        "TRUNCATE CASCADE affecting pre-existing populated FK child must emit Tier1 irreversible-destructive: {v_tr:#?}"
    );

    // #06b: TRUNCATE ONLY child, parent must still expand child's descendants via non-ONLY parent.
    let mut inh_cache = synced_cache();
    let gc_id = ObjectId::new("public", "inh_grandchild");
    inh_cache.relations.insert(
        gc_id.clone(),
        RelationState {
            id: gc_id,
            kind: RelationKind::Table,
            persistence: Persistence::Permanent,
            columns: vec![Column {
                type_id: Some(ObjectId::new("pg_catalog", "int4")),
                ..Column::migration_created(
                    "id".to_string(),
                    Some("integer".to_string()),
                    true,
                    None,
                )
            }],
            columns_complete: true,
            estimated_rows: Some(2_000),
            ..Default::default()
        },
    );
    let mut s_inh_only = AnalysisState::new(inh_cache.clone());
    let v_inh_only = engine
        .analyze(
            "BEGIN;
             CREATE TABLE inh_parent (id integer);
             CREATE TABLE inh_child () INHERITS (inh_parent);
             ALTER TABLE inh_grandchild INHERIT inh_child;
             TRUNCATE ONLY inh_child;
             COMMIT;",
            &mut s_inh_only,
        )
        .unwrap();
    assert!(
        v_inh_only
            .iter()
            .all(|v| v.rule_id != "irreversible-migration"),
        "TRUNCATE ONLY newly created child must not reach populated grandchild: {v_inh_only:#?}"
    );

    let mut s_inh_both = AnalysisState::new(inh_cache);
    let v_inh_both = engine
        .analyze(
            "BEGIN;
             CREATE TABLE inh_parent (id integer);
             CREATE TABLE inh_child () INHERITS (inh_parent);
             ALTER TABLE inh_grandchild INHERIT inh_child;
             TRUNCATE ONLY inh_child, inh_parent;
             COMMIT;",
            &mut s_inh_both,
        )
        .unwrap();
    assert!(
        v_inh_both
            .iter()
            .any(|v| v.rule_id == "irreversible-migration" && v.tier == ViolationTier::Tier1),
        "TRUNCATE ONLY inh_child, inh_parent must still expand inh_child descendants via non-ONLY inh_parent: {v_inh_both:#?}"
    );

    // RB1#2: pg_temp partitioned table detach without baseline must not emit blocking-partition-mutation.
    let mut s_tmp = no_baseline_state();
    let v_tmp = engine
        .analyze(
            "ALTER TABLE pg_temp.tmp_parent DETACH PARTITION pg_temp.tmp_child;",
            &mut s_tmp,
        )
        .unwrap();
    assert!(
        v_tmp
            .iter()
            .all(|v| v.rule_id != "blocking-partition-mutation"),
        "pg_temp partition detach must not emit blocking-partition-mutation: {v_tmp:#?}"
    );
}
