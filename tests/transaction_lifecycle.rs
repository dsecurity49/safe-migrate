mod transaction_lifecycle_tests {
    use crate::common::*;
    use safe_migrate::_internal::analysis::state::AnalysisState;
    use safe_migrate::_internal::ast::identifiers::ObjectId;
    use safe_migrate::_internal::model::column::Column;
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
    use safe_migrate::_internal::report::violations::ViolationTier;

    #[test]
    fn test_txn_commit() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze("BEGIN; CREATE TABLE t(id int); COMMIT;", &mut state)
            .unwrap();

        assert!(state.local.transactions.is_empty());
        assert!(state.relation_is_present(&object_id("public", "t")));
    }

    #[test]
    fn commit_and_chain_starts_a_new_transaction() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "CREATE TABLE users (id int); BEGIN; COMMIT AND CHAIN; CREATE INDEX CONCURRENTLY idx ON users (id); ROLLBACK;",
                &mut state,
            )
            .unwrap();

        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "concurrent-in-transaction")
        );
        assert!(state.local.transactions.is_empty());
    }

    #[test]
    fn rollback_and_chain_starts_a_new_transaction() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "CREATE TABLE users (id int); BEGIN; ROLLBACK AND CHAIN; CREATE INDEX CONCURRENTLY idx ON users (id); ROLLBACK;",
                &mut state,
            )
            .unwrap();

        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "concurrent-in-transaction")
        );
        assert!(state.local.transactions.is_empty());
    }

    #[test]
    fn concurrent_materialized_view_refresh_is_allowed_inside_transaction() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "CREATE MATERIALIZED VIEW users_mv AS SELECT 1 AS id; CREATE UNIQUE INDEX users_mv_id_idx ON users_mv (id); BEGIN; REFRESH MATERIALIZED VIEW CONCURRENTLY users_mv; COMMIT;",
                &mut state,
            )
            .unwrap();

        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "concurrent-in-transaction"),
            "PostgreSQL allows REFRESH MATERIALIZED VIEW CONCURRENTLY inside a transaction block: {violations:?}"
        );
        assert!(state.local.transactions.is_empty());
    }

    #[test]
    fn concurrent_reindex_is_reported_inside_transaction() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "CREATE TABLE users (id int); BEGIN; REINDEX TABLE CONCURRENTLY users; ROLLBACK;",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|violation| {
            violation.rule_id == "concurrent-in-transaction"
                && violation.reason.contains("REINDEX CONCURRENTLY")
        }));
    }

    #[test]
    fn concurrent_reindex_outside_transaction_is_not_reported() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "CREATE TABLE users (id int); REINDEX TABLE CONCURRENTLY users;",
                &mut state,
            )
            .unwrap();

        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "concurrent-in-transaction")
        );
    }

    #[test]
    fn test_txn_rollback() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze("BEGIN; CREATE TABLE t(id int); ROLLBACK;", &mut state)
            .unwrap();

        assert!(state.local.transactions.is_empty());
        assert!(!state.relation_is_present(&object_id("public", "t")));
    }

    #[test]
    fn statement_journal_restores_replication_state_after_late_conflict() {
        let engine = setup_engine();
        let mut state = setup_state();
        engine
            .analyze(
                "CREATE TABLE journal_table(id integer);
                 CREATE PUBLICATION journal_publication FOR TABLE journal_table;",
                &mut state,
            )
            .unwrap();

        engine.analyze("BEGIN;", &mut state).unwrap();
        let publication_before = state.local.publications.get("journal_publication").cloned();
        let graph_before = state.local.graph.edges().to_vec();
        let generation_before = state.local.generation_counter;
        let confidence_before = state.local.confidence.clone();

        let findings = engine
            .analyze(
                "ALTER PUBLICATION journal_publication ADD TABLE journal_table;",
                &mut state,
            )
            .unwrap();

        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == "chain-conflict")
        );
        assert_eq!(
            state.local.publications.get("journal_publication").cloned(),
            publication_before
        );
        assert_eq!(state.local.graph.edges(), graph_before);
        assert_eq!(state.local.generation_counter, generation_before);
        assert_eq!(state.local.confidence, confidence_before);
        assert!(state.local.transaction_aborted);

        engine.analyze("ROLLBACK;", &mut state).unwrap();
        assert!(state.local.transactions.is_empty());
        assert!(!state.local.transaction_aborted);
    }

    #[test]
    fn missing_savepoint_aborts_the_transaction_and_skips_later_statements() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "BEGIN; CREATE TABLE t(id int); ROLLBACK TO SAVEPOINT missing; DROP DATABASE should_not_run; ROLLBACK;",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|v| v.rule_id == "chain-conflict"));
        assert!(!violations.iter().any(|v| v.rule_id == "drop-database"));
        assert!(!state.relation_is_present(&object_id("public", "t")));
        assert!(!state.local.transaction_aborted);
    }

    #[test]
    fn test_savepoint_flow() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "BEGIN; SAVEPOINT s1; CREATE TABLE t(id int); ROLLBACK TO s1; RELEASE SAVEPOINT s1; COMMIT;",
                &mut state,
            )
            .unwrap();

        assert!(state.local.transactions.is_empty());
    }

    #[test]
    fn unquoted_savepoint_names_are_case_insensitive() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "CREATE TABLE users (id int); BEGIN; SAVEPOINT MixedCase; ROLLBACK TO SAVEPOINT mixedcase; CREATE INDEX CONCURRENTLY idx ON users (id); ROLLBACK;",
                &mut state,
            )
            .unwrap();

        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "concurrent-in-transaction")
        );
        assert!(!violations.iter().any(|v| v.rule_id == "chain-conflict"));
    }

    #[test]
    fn test_rollback_to_savepoint_keeps_outer_txn() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "BEGIN; SAVEPOINT s1; CREATE TABLE t(id int); ROLLBACK TO s1; COMMIT;",
                &mut state,
            )
            .unwrap();

        assert!(state.local.transactions.is_empty());
        assert!(!state.relation_is_present(&object_id("public", "t")));
    }

    #[test]
    fn rollback_to_savepoint_recovers_an_aborted_transaction() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "BEGIN;
                 SAVEPOINT recover;
                 CREATE TABLE rolled_back(id integer);
                 CREATE TABLE rolled_back(id integer);
                 ROLLBACK TO SAVEPOINT recover;
                 CREATE TABLE after_recovery(id integer);
                 COMMIT;",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|violation| {
            violation.rule_id == "chain-conflict" && violation.reason.contains("rolled_back")
        }));
        assert!(!state.relation_is_present(&object_id("public", "rolled_back")));
        assert!(state.relation_is_present(&object_id("public", "after_recovery")));
        assert!(state.local.transactions.is_empty());
        assert!(!state.local.transaction_aborted);
    }

    #[test]
    fn root_transaction_frame_is_not_a_savepoint_named_transaction() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "BEGIN;
                 CREATE TABLE retained(id integer);
                 ROLLBACK TO SAVEPOINT \"transaction\";
                 ROLLBACK;",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|violation| {
            violation.rule_id == "chain-conflict"
                && violation
                    .reason
                    .contains("savepoint 'transaction' does not exist")
        }));
        assert!(!state.relation_is_present(&object_id("public", "retained")));
    }

    #[test]
    fn rollback_to_outer_savepoint_undoes_nested_changes_in_reverse_order() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "CREATE TABLE t(id int); BEGIN; SAVEPOINT a; ALTER TABLE t ADD COLUMN a integer; SAVEPOINT b; ALTER TABLE t ADD COLUMN b integer; ROLLBACK TO SAVEPOINT a; ALTER TABLE t ADD COLUMN a text; COMMIT;",
                &mut state,
            )
            .unwrap();

        assert!(!violations.iter().any(|v| v.rule_id == "chain-conflict"));
        let relation = state
            .local
            .relations
            .get(&object_id("public", "t"))
            .and_then(|overlay| match overlay {
                safe_migrate::_internal::analysis::state::RelationOverlay::Present(relation) => {
                    Some(relation)
                }
                safe_migrate::_internal::analysis::state::RelationOverlay::Dropped => None,
            })
            .expect("table should remain present");
        let column = relation
            .columns
            .iter()
            .find(|column| column.name == "a")
            .expect("replacement column should be present");
        assert_eq!(column.data_type.as_deref(), Some("text"));
        assert!(!relation.columns.iter().any(|column| column.name == "b"));
    }

    #[test]
    fn release_outer_savepoint_removes_nested_savepoints_and_preserves_undo() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "BEGIN;
                 SAVEPOINT outer_sp;
                 CREATE TABLE release_a(id integer);
                 SAVEPOINT inner_sp;
                 CREATE TABLE release_b(id integer);
                 RELEASE SAVEPOINT outer_sp;
                 ROLLBACK TO SAVEPOINT inner_sp;
                 DROP DATABASE production;
                 ROLLBACK;",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|violation| {
            violation.rule_id == "chain-conflict"
                && violation
                    .reason
                    .contains("savepoint 'inner_sp' does not exist")
        }));
        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "drop-database")
        );
        assert!(!state.relation_is_present(&object_id("public", "release_a")));
        assert!(!state.relation_is_present(&object_id("public", "release_b")));
        assert!(state.local.transactions.is_empty());
        assert!(!state.local.transaction_aborted);
    }

    #[test]
    fn missing_release_savepoint_aborts_the_active_transaction() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "BEGIN; RELEASE SAVEPOINT missing; DROP DATABASE production; ROLLBACK;",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|violation| {
            violation.rule_id == "chain-conflict"
                && violation
                    .reason
                    .contains("savepoint 'missing' does not exist")
        }));
        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "drop-database")
        );
        assert!(state.local.transactions.is_empty());
        assert!(!state.local.transaction_aborted);
    }

    #[test]
    fn mutation_conflict_aborts_the_transaction_and_skips_later_statements() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "BEGIN;
                 CREATE TABLE conflict_t(id integer);
                 CREATE TABLE conflict_t(id integer);
                 DROP DATABASE production;
                 ROLLBACK;",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|violation| {
            violation.rule_id == "chain-conflict"
                && violation
                    .reason
                    .contains("relation 'public.conflict_t (inferred)' already exists")
        }));
        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "drop-database")
        );
        assert!(!state.relation_is_present(&object_id("public", "conflict_t")));
        assert!(state.local.transactions.is_empty());
        assert!(!state.local.transaction_aborted);
    }

    #[test]
    fn idempotent_skip_does_not_abort_the_transaction() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "BEGIN;
                 CREATE TABLE kept_t(id integer);
                 CREATE TABLE IF NOT EXISTS kept_t(id integer);
                 CREATE TABLE following_t(id integer);
                 COMMIT;",
                &mut state,
            )
            .unwrap();

        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "chain-conflict")
        );
        assert!(state.relation_is_present(&object_id("public", "kept_t")));
        assert!(state.relation_is_present(&object_id("public", "following_t")));
        assert!(state.local.transactions.is_empty());
        assert!(!state.local.transaction_aborted);
    }

    #[test]
    fn savepoint_outside_transaction_does_not_create_a_transaction_frame() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "SAVEPOINT outside_sp;
                 CREATE INDEX CONCURRENTLY outside_idx ON users(id);",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|violation| {
            violation.rule_id == "chain-conflict"
                && violation
                    .reason
                    .contains("SAVEPOINT can only be used in transaction blocks")
        }));
        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "concurrent-in-transaction")
        );
        assert!(state.local.transactions.is_empty());
        assert!(!state.local.transaction_aborted);
    }

    #[test]
    fn rollback_to_savepoint_outside_transaction_does_not_abort_later_analysis() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "ROLLBACK TO SAVEPOINT outside_sp; DROP DATABASE production;",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|violation| {
            violation.rule_id == "chain-conflict"
                && violation
                    .reason
                    .contains("savepoint 'outside_sp' does not exist")
        }));
        assert!(
            violations
                .iter()
                .any(|violation| violation.rule_id == "drop-database")
        );
        assert!(state.local.transactions.is_empty());
        assert!(!state.local.transaction_aborted);
    }

    #[test]
    fn chain_without_active_transaction_does_not_start_a_transaction() {
        let engine = setup_engine();

        for (statement, expected_reason, index_name) in [
            (
                "COMMIT AND CHAIN",
                "COMMIT AND CHAIN can only be used in transaction blocks",
                "commit_outside_idx",
            ),
            (
                "ROLLBACK AND CHAIN",
                "ROLLBACK AND CHAIN can only be used in transaction blocks",
                "rollback_outside_idx",
            ),
        ] {
            let mut state = setup_state();
            let sql = format!("{statement}; CREATE INDEX CONCURRENTLY {index_name} ON users(id);");
            let violations = engine.analyze(&sql, &mut state).unwrap();

            assert!(violations.iter().any(|violation| {
                violation.rule_id == "chain-conflict" && violation.reason.contains(expected_reason)
            }));
            assert!(
                !violations
                    .iter()
                    .any(|violation| violation.rule_id == "concurrent-in-transaction")
            );
            assert!(state.local.transactions.is_empty());
            assert!(!state.local.transaction_aborted);
        }
    }

    #[test]
    fn multi_action_alter_table_restores_state_after_a_failed_action() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "CREATE TABLE t(id int); ALTER TABLE t ADD COLUMN b integer, DROP COLUMN missing; ALTER TABLE t ADD COLUMN b text;",
                &mut state,
            )
            .unwrap();

        assert!(
            violations
                .iter()
                .any(|violation| { violation.reason.contains("column 'missing' does not exist") })
        );
        assert!(!violations.iter().any(|violation| {
            violation
                .reason
                .contains("column 'b' already added with type integer")
        }));
        let relation = state
            .local
            .relations
            .get(&object_id("public", "t"))
            .and_then(|overlay| match overlay {
                safe_migrate::_internal::analysis::state::RelationOverlay::Present(relation) => {
                    Some(relation)
                }
                safe_migrate::_internal::analysis::state::RelationOverlay::Dropped => None,
            })
            .expect("table should remain present");
        let column = relation
            .columns
            .iter()
            .find(|column| column.name == "b")
            .expect("following statement should add column b");
        assert_eq!(column.data_type.as_deref(), Some("text"));
    }

    #[test]
    fn failed_compound_statement_discards_earlier_risk_findings() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "CREATE TABLE t(id integer);
                 ALTER TABLE t DROP COLUMN id, DROP COLUMN missing;",
                &mut state,
            )
            .unwrap();

        assert!(violations.iter().any(|violation| {
            violation.rule_id == "chain-conflict"
                && violation.reason.contains("column 'missing' does not exist")
        }));
        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "irreversible-migration")
        );
        let relation = state
            .local
            .relations
            .get(&object_id("public", "t"))
            .and_then(|overlay| match overlay {
                safe_migrate::_internal::analysis::state::RelationOverlay::Present(relation) => {
                    Some(relation)
                }
                safe_migrate::_internal::analysis::state::RelationOverlay::Dropped => None,
            })
            .expect("failed compound statement must preserve the table");
        assert!(relation.has_column("id"));
    }

    #[test]
    fn test_rename_propagation_rollback() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();

        let t1_id = object_id("public", "t1");
        let v1_id = object_id("public", "v1");

        cache.insert_baseline(
            t1_id.clone(),
            safe_migrate::_internal::model::relation::RelationState::new(
                t1_id.clone(),
                object_id("public", "postgres"),
                0,
                Some(10),
                safe_migrate::_internal::model::relation::RelationKind::Table,
                safe_migrate::_internal::model::relation::Persistence::Permanent,
                0,
            ),
        );
        cache.insert_baseline(
            v1_id.clone(),
            safe_migrate::_internal::model::relation::RelationState::new(
                v1_id.clone(),
                object_id("public", "postgres"),
                0,
                Some(1),
                safe_migrate::_internal::model::relation::RelationKind::View,
                safe_migrate::_internal::model::relation::Persistence::Permanent,
                0,
            ),
        );

        let mut state = AnalysisState::new(cache);

        state
            .local
            .graph
            .add_edge(safe_migrate::_internal::analysis::graph::DependencyEdge {
                dependent: v1_id.clone(),
                referenced: t1_id.clone(),
                kind: safe_migrate::_internal::analysis::graph::DependencyKind::ViewDependency {
                    view_generation: 0,
                    referenced_column: None,
                },
            });

        assert_eq!(state.local.graph.edges()[0].referenced, t1_id);

        engine
            .analyze("BEGIN; ALTER TABLE t1 RENAME TO t2; ROLLBACK;", &mut state)
            .unwrap();

        assert!(state.relation_is_present(&t1_id));
        assert!(!state.relation_is_present(&object_id("public", "t2")));
        assert_eq!(state.local.graph.edges()[0].referenced, t1_id);
    }

    #[test]
    fn do_block_select_into_variable_does_not_create_phantom_table() {
        let engine = setup_engine();
        let mut cache = synced_cache();
        let orders_id = ObjectId::new("public", "orders");
        let mut orders = RelationState::new(
            orders_id.clone(),
            ObjectId::new("", "postgres"),
            0,
            Some(100_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        orders.columns_complete = true;
        orders.columns.push(Column::migration_created(
            "id".to_string(),
            Some("bigint".to_string()),
            false,
            None,
        ));
        cache.insert_baseline(orders_id, orders);
        let mut state = AnalysisState::new(cache);

        let violations = engine
            .analyze(
                "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             DO $$
             DECLARE v_cnt int;
             BEGIN
               SELECT count(*) INTO v_cnt FROM orders;
               SELECT count(*) INTO v_cnt FROM orders;
               ALTER TABLE orders ADD COLUMN token uuid DEFAULT gen_random_uuid();
             END $$;",
                &mut state,
            )
            .unwrap();
        assert!(
            !violations.iter().any(|v| v.rule_id == "chain-conflict"),
            "PL/pgSQL SELECT INTO variable must not trigger phantom table chain-conflict: {violations:#?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "size-aware-add-column" && v.tier == ViolationTier::Tier1),
            "volatile ADD COLUMN after SELECT INTO inside DO must still fire Tier1: {violations:#?}"
        );
    }

    #[test]
    fn do_block_commit_clears_lock_before_perform_pg_sleep() {
        let engine = setup_engine();
        let mut cache = synced_cache();
        let orders_id = ObjectId::new("public", "orders");
        let mut orders = RelationState::new(
            orders_id.clone(),
            ObjectId::new("", "postgres"),
            0,
            Some(100),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        orders.columns_complete = true;
        orders.columns.push(Column::migration_created(
            "id".to_string(),
            Some("bigint".to_string()),
            false,
            None,
        ));
        orders.columns.push(Column::migration_created(
            "status".to_string(),
            Some("text".to_string()),
            true,
            None,
        ));
        cache.insert_baseline(orders_id, orders);
        let mut state = AnalysisState::new(cache);

        let violations = engine
            .analyze(
                "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             DO $$
             BEGIN
               UPDATE orders SET status = 'archived' WHERE id BETWEEN 1 AND 10;
               COMMIT;
               PERFORM pg_sleep(1);
             END $$;",
                &mut state,
            )
            .unwrap();
        assert!(
            !violations
                .iter()
                .any(|v| v.rule_id == "sleep-while-holding-lock"),
            "COMMIT inside DO block releases row locks before PERFORM pg_sleep: {violations:#?}"
        );
    }

    #[test]
    fn pg_sleep_in_dml_cte_and_after_drop_table_halts_while_dropped_temp_table_is_safe() {
        let engine = setup_engine();
        let mut cache = synced_cache();
        let orders_id = ObjectId::new("public", "orders");
        let mut orders = RelationState::new(
            orders_id.clone(),
            ObjectId::new("", "postgres"),
            0,
            Some(5),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        orders.columns_complete = true;
        orders.columns.push(Column::migration_created(
            "id".to_string(),
            Some("bigint".to_string()),
            false,
            None,
        ));
        cache.insert_baseline(orders_id, orders);

        let mut state1 = AnalysisState::new(cache.clone());
        let v_drop = engine
            .analyze(
                "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             BEGIN;
             DROP TABLE orders;
             SELECT pg_sleep(10);
             COMMIT;",
                &mut state1,
            )
            .unwrap();
        assert!(
            v_drop
                .iter()
                .any(|v| v.rule_id == "sleep-while-holding-lock" && v.tier == ViolationTier::Tier1),
            "DROP TABLE + pg_sleep must fire Tier1 sleep-while-holding-lock: {v_drop:#?}"
        );

        let mut state2 = AnalysisState::new(cache.clone());
        let v_cte = engine
            .analyze(
                "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             BEGIN;
             LOCK TABLE orders IN ACCESS EXCLUSIVE MODE;
             WITH s AS MATERIALIZED (SELECT pg_sleep(10)) UPDATE orders SET id = id WHERE id = 1;
             COMMIT;",
                &mut state2,
            )
            .unwrap();
        assert!(
            v_cte
                .iter()
                .any(|v| v.rule_id == "sleep-while-holding-lock" && v.tier == ViolationTier::Tier1),
            "pg_sleep inside DML CTE while holding table lock must fire Tier1: {v_cte:#?}"
        );

        let mut state3 = AnalysisState::new(cache);
        let v_temp = engine
            .analyze(
                "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             BEGIN;
             CREATE TEMP TABLE tmp_stage (id int);
             INSERT INTO tmp_stage VALUES (1);
             DROP TABLE tmp_stage;
             SELECT pg_sleep(2);
             COMMIT;",
                &mut state3,
            )
            .unwrap();
        assert!(
            !v_temp
                .iter()
                .any(|v| v.rule_id == "sleep-while-holding-lock"),
            "dropped TEMP table must not fire sleep-while-holding-lock: {v_temp:#?}"
        );
    }

    #[test]
    fn detach_partition_concurrently_inside_transaction_is_flagged_and_rejects_referencing_fk() {
        let engine = setup_engine();
        let mut state = setup_state();
        engine
            .analyze(
                "CREATE TABLE events (id bigint PRIMARY KEY) PARTITION BY RANGE (id);
                 CREATE TABLE events_p1 PARTITION OF events FOR VALUES FROM (1) TO (100);",
                &mut state,
            )
            .unwrap();

        let tx_violations = engine
            .analyze(
                "BEGIN;
                 ALTER TABLE events DETACH PARTITION events_p1 CONCURRENTLY;
                 ROLLBACK;",
                &mut state,
            )
            .unwrap();
        assert!(
            tx_violations
                .iter()
                .any(|v| v.rule_id == "concurrent-in-transaction"),
            "DETACH PARTITION CONCURRENTLY inside a transaction must fire concurrent-in-transaction: {tx_violations:#?}"
        );

        engine
            .analyze(
                "CREATE TABLE event_notes (event_id bigint REFERENCES events(id));",
                &mut state,
            )
            .unwrap();
        let fk_violations = engine
            .analyze(
                "ALTER TABLE events DETACH PARTITION events_p1 CONCURRENTLY;",
                &mut state,
            )
            .unwrap();
        assert!(
            !fk_violations.iter().any(|v| v.rule_id == "chain-conflict"),
            "DETACH PARTITION CONCURRENTLY with referencing FK should not hard-conflict when rows are unknown: {fk_violations:#?}"
        );
        assert!(
            !matches!(
                state.confidence(),
                crate::_internal::analysis::state::Confidence::Exact
            ),
            "DETACH PARTITION CONCURRENTLY with referencing FK must taint confidence for the runtime row check"
        );
    }

    fn large_table_with_cols(name: &str, rows: u64, cols: &[(&str, &str, bool)]) -> RelationState {
        let mut rel = RelationState::new(
            object_id("public", name),
            object_id("public", "postgres"),
            0,
            Some(rows),
            RelationKind::Table,
            Persistence::Permanent,
            1_700_000_000,
        );
        for (col_name, data_type, nullable) in cols {
            rel.columns.push(Column::migration_created(
                (*col_name).into(),
                Some((*data_type).into()),
                *nullable,
                None,
            ));
        }
        rel
    }

    #[test]
    fn do_block_catches_volatile_add_column_and_perform_sleep() {
        let engine = setup_engine();
        let mut cache = synced_cache();
        cache.insert_baseline(
            object_id("public", "orders"),
            large_table_with_cols("orders", 2_000_000, &[("id", "bigint", false)]),
        );
        let mut state = AnalysisState::new(cache);
        engine
            .analyze(
                "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
                &mut state,
            )
            .unwrap();

        let v = engine
        .analyze(
            "DO $$ BEGIN ALTER TABLE orders ADD COLUMN token uuid DEFAULT gen_random_uuid(); END $$;",
            &mut state,
        )
        .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "size-aware-add-column" && x.tier == ViolationTier::Tier1),
            "DO block containing volatile ADD COLUMN must fire Tier1 size-aware-add-column: {v:#?}"
        );

        let mut tiny_cache = synced_cache();
        tiny_cache.insert_baseline(
            object_id("public", "tiny_cfg"),
            large_table_with_cols("tiny_cfg", 5, &[("id", "bigint", false)]),
        );
        let mut tiny_state = AnalysisState::new(tiny_cache);
        engine
            .analyze(
                "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
                &mut tiny_state,
            )
            .unwrap();
        let v_sleep = engine
        .analyze(
            "DO $$ BEGIN ALTER TABLE tiny_cfg ADD COLUMN flag boolean; PERFORM pg_sleep(10); END $$;",
            &mut tiny_state,
        )
        .unwrap();
        assert!(
            v_sleep
                .iter()
                .any(|x| x.rule_id == "sleep-while-holding-lock" && x.tier == ViolationTier::Tier1),
            "DO block holding lock on tiny table across PERFORM pg_sleep must fire Tier1: {v_sleep:#?}"
        );
    }

    #[test]
    fn pg_sleep_in_transaction_holding_lock_on_tiny_table_halts() {
        let engine = setup_engine();
        let mut cache = synced_cache();
        cache.insert_baseline(
            object_id("public", "tiny_settings"),
            large_table_with_cols("tiny_settings", 3, &[("id", "integer", false)]),
        );
        let mut state = AnalysisState::new(cache);
        engine
            .analyze(
                "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
                &mut state,
            )
            .unwrap();

        let v = engine
            .analyze(
                "BEGIN;
             ALTER TABLE tiny_settings ADD COLUMN enabled boolean;
             SELECT pg_sleep(5);
             COMMIT;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "sleep-while-holding-lock" && x.tier == ViolationTier::Tier1),
            "pg_sleep inside transaction holding lock on tiny table must HALT: {v:#?}"
        );

        let standalone = engine.analyze("SELECT pg_sleep(1);", &mut state).unwrap();
        assert!(
            !standalone
                .iter()
                .any(|x| x.rule_id == "sleep-while-holding-lock"),
            "standalone pg_sleep outside transaction must not fire: {standalone:#?}"
        );
    }

    #[test]
    fn do_block_reports_exact_inner_statement_location_and_sql() {
        let engine = setup_engine();
        let mut cache = synced_cache();
        cache.insert_baseline(
            object_id("public", "orders"),
            large_table_with_cols("orders", 2_000_000, &[("id", "bigint", false)]),
        );
        let mut state = AnalysisState::new(cache);
        let sql = "SET lock_timeout = '5s';
SET statement_timeout = '30s';
DO $$
BEGIN
  ALTER TABLE orders ADD COLUMN token uuid DEFAULT gen_random_uuid();
END $$;";
        let findings = engine
            .analyze_with_locations("001.sql".to_string(), sql.to_string(), &mut state)
            .unwrap();
        let finding = findings
            .iter()
            .find(|f| f.violation.rule_id == "size-aware-add-column")
            .expect("expected size-aware-add-column inside DO block");
        let loc = finding.location.as_ref().expect("expected source location");
        assert_eq!(
            loc.line, 5,
            "finding should point to inner ALTER TABLE line"
        );
        assert_eq!(
            loc.column, 3,
            "finding should point to inner ALTER TABLE column"
        );
        assert_eq!(
            finding.violation.sql.as_deref(),
            Some("ALTER TABLE orders ADD COLUMN token uuid DEFAULT gen_random_uuid();")
        );

        // Escaped E'...' DO body maps back through escape sequences to the original file range.
        let mut cache2 = synced_cache();
        cache2.insert_baseline(
            object_id("public", "orders"),
            large_table_with_cols("orders", 2_000_000, &[("id", "bigint", false)]),
        );
        let mut state2 = AnalysisState::new(cache2);
        let escaped_sql = r#"SET lock_timeout = '5s';
SET statement_timeout = '30s';
DO E'BEGIN
  ALTER TABLE orders ADD COLUMN token2 uuid DEFAULT gen_random_uuid();
END;';"#;
        let findings2 = engine
            .analyze_with_locations("002.sql".to_string(), escaped_sql.to_string(), &mut state2)
            .unwrap();
        let finding2 = findings2
            .iter()
            .find(|f| f.violation.rule_id == "size-aware-add-column")
            .expect("expected size-aware-add-column inside escaped DO block");
        assert_eq!(
            finding2.violation.sql.as_deref(),
            Some("ALTER TABLE orders ADD COLUMN token2 uuid DEFAULT gen_random_uuid();")
        );
    }

    #[test]
    fn syntax_error_includes_line_and_column_location() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        let errors = engine
            .analyze(
                "SELECT 1;
SELECT FROM;",
                &mut state,
            )
            .expect_err("invalid SQL should fail parsing");
        assert!(
            errors.iter().any(|e| e.contains("(line 2, col ")),
            "syntax error should include line and column: {errors:?}"
        );
    }

    #[test]
    fn sql_body_routine_validation_catches_missing_table() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        let fn_violations = engine
            .analyze(
                "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS $$ SELECT count(*)::int FROM nonexistent_tbl $$;",
                &mut state,
            )
            .unwrap();
        assert!(
            fn_violations
                .iter()
                .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("nonexistent_tbl")),
            "LANGUAGE sql function referencing missing table should fire chain-conflict: {fn_violations:#?}"
        );

        let mut proc_state = AnalysisState::new(synced_cache());
        let proc_violations = engine
            .analyze(
                "CREATE PROCEDURE p() LANGUAGE sql AS $$ INSERT INTO nonexistent_tbl VALUES (1) $$;",
                &mut proc_state,
            )
            .unwrap();
        assert!(
            proc_violations
                .iter()
                .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("nonexistent_tbl")),
            "LANGUAGE sql procedure referencing missing table should fire chain-conflict: {proc_violations:#?}"
        );
    }

    #[test]
    fn drop_function_referenced_by_column_default_conflicts_and_cascades() {
        use safe_migrate::_internal::model::function::{FunctionState, RoutineKind};
        use safe_migrate::_internal::model::schema::SchemaState;

        // 1. Cached column default_expr_text referencing a cached function (V13 repro).
        let mut cache = synced_cache();
        cache.schemas.insert(
            "billing".to_string(),
            SchemaState {
                name: "billing".to_string(),
                owner: object_id("", "postgres"),
                generation: 0,
            },
        );
        let mut fn_state = FunctionState::with_inputs(
            object_id("public", "default_fee_cents()"),
            RoutineKind::Function,
            vec![],
        );
        fn_state.return_type = "integer".to_string();
        cache
            .functions
            .insert(object_id("public", "default_fee_cents()"), fn_state);
        let mut fee_col = Column::migration_created(
            "fee_cents".to_string(),
            Some("integer".to_string()),
            false,
            None,
        );
        fee_col.default_expr_text = Some("public.default_fee_cents()".to_string());
        let mut invoices = RelationState::new(
            object_id("billing", "invoices"),
            object_id("", "postgres"),
            0,
            Some(0),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        invoices.columns.push(fee_col);
        cache
            .relations
            .insert(object_id("billing", "invoices"), invoices);

        let engine = setup_engine();
        let mut state = AnalysisState::new(cache.clone());
        let violations = engine
            .analyze("DROP FUNCTION public.default_fee_cents();", &mut state)
            .unwrap();
        assert!(
            violations.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.tier == ViolationTier::Tier1
                    && v.reason.contains("default value for column fee_cents")
            }),
            "DROP FUNCTION referenced by cached column DEFAULT must fire Tier1 chain-conflict: {violations:#?}"
        );

        let mut cascade_state = AnalysisState::new(cache);
        let cascade_violations = engine
            .analyze(
                "DROP FUNCTION public.default_fee_cents() CASCADE;",
                &mut cascade_state,
            )
            .unwrap();
        assert!(
            !cascade_violations
                .iter()
                .any(|v| v.rule_id == "chain-conflict"),
            "DROP FUNCTION ... CASCADE should succeed: {cascade_violations:#?}"
        );

        // 2. Locally created function + table default in the same chain.
        let mut local_state = AnalysisState::new(synced_cache());
        let local_violations = engine
            .analyze(
                "CREATE FUNCTION public.next_fee() RETURNS int LANGUAGE sql AS $$ SELECT 100 $$;
                 CREATE TABLE public.orders (id int, fee int DEFAULT public.next_fee());
                 DROP FUNCTION public.next_fee();",
                &mut local_state,
            )
            .unwrap();
        assert!(
            local_violations.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.tier == ViolationTier::Tier1
                    && v.reason.contains("default value for column fee")
            }),
            "DROP FUNCTION referenced by locally created column DEFAULT must fire Tier1 chain-conflict: {local_violations:#?}"
        );
    }

    #[test]
    fn same_tx_select_cast_to_new_enum_value_conflicts() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        let violations = engine
            .analyze(
                "CREATE TYPE public.order_status AS ENUM ('open', 'closed');
                 BEGIN;
                 ALTER TYPE public.order_status ADD VALUE 'archived';
                 SELECT 'archived'::public.order_status;
                 COMMIT;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.tier == ViolationTier::Tier1
                    && v.reason.contains("archived")
            }),
            "SELECT 'archived'::public.order_status in same tx after ADD VALUE must fire Tier1 chain-conflict: {violations:#?}"
        );
    }

    #[test]
    fn set_transaction_read_only_and_begin_read_only_block_writes() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        let violations = engine
            .analyze(
                "CREATE TABLE public.tiny_lookup (code text, label text);
                 SET TRANSACTION READ ONLY;
                 INSERT INTO public.tiny_lookup VALUES ('Z9', 'fail');",
                &mut state,
            )
            .unwrap();
        assert!(
            violations.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.tier == ViolationTier::Tier1
                    && v.reason.contains("read-only transaction")
            }),
            "INSERT after SET TRANSACTION READ ONLY must fire Tier1 chain-conflict: {violations:#?}"
        );

        let mut begin_state = AnalysisState::new(synced_cache());
        let begin_violations = engine
            .analyze(
                "CREATE TABLE public.tiny_lookup (code text, label text);
                 BEGIN READ ONLY;
                 INSERT INTO public.tiny_lookup VALUES ('Z9', 'fail');
                 COMMIT;",
                &mut begin_state,
            )
            .unwrap();
        assert!(
            begin_violations.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.tier == ViolationTier::Tier1
                    && v.reason.contains("read-only transaction")
            }),
            "INSERT inside BEGIN READ ONLY must fire Tier1 chain-conflict: {begin_violations:#?}"
        );

        // File-scoped SET TRANSACTION READ ONLY without BEGIN must not leak into the next file.
        let mut chain_state = AnalysisState::new(synced_cache());
        let chain_violations = engine
            .analyze_chain(
                &[
                    (
                        "001.sql".to_string(),
                        "CREATE TABLE public.tiny_lookup (code text, label text); SET TRANSACTION READ ONLY;"
                            .to_string(),
                    ),
                    (
                        "002.sql".to_string(),
                        "INSERT INTO public.tiny_lookup VALUES ('A1', 'ok');".to_string(),
                    ),
                ],
                &mut chain_state,
            )
            .unwrap();
        assert!(
            !chain_violations
                .iter()
                .any(|v| v.rule_id == "chain-conflict"),
            "implicit SET TRANSACTION READ ONLY must not leak to subsequent files: {chain_violations:#?}"
        );

        // ROLLBACK TO SAVEPOINT must revert SET TRANSACTION READ ONLY.
        let mut sp_state = AnalysisState::new(synced_cache());
        let sp_violations = engine
            .analyze(
                "CREATE TABLE public.tiny_lookup (code text, label text);
                 BEGIN;
                 SAVEPOINT sp;
                 SET TRANSACTION READ ONLY;
                 ROLLBACK TO SAVEPOINT sp;
                 INSERT INTO public.tiny_lookup VALUES ('A1', 'ok');
                 COMMIT;",
                &mut sp_state,
            )
            .unwrap();
        assert!(
            !sp_violations.iter().any(|v| v.rule_id == "chain-conflict"),
            "ROLLBACK TO SAVEPOINT must revert SET TRANSACTION READ ONLY: {sp_violations:#?}"
        );
    }

    #[test]
    fn discard_all_inside_transaction_conflicts() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        let violations = engine
            .analyze("BEGIN; DISCARD ALL; COMMIT;", &mut state)
            .unwrap();
        assert!(
            violations.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.tier == ViolationTier::Tier1
                    && v.reason.contains("DISCARD ALL")
            }),
            "DISCARD ALL inside BEGIN..COMMIT must fire Tier1 chain-conflict: {violations:#?}"
        );

        let mut outside_state = AnalysisState::new(synced_cache());
        let outside_violations = engine.analyze("DISCARD ALL;", &mut outside_state).unwrap();
        assert!(
            !outside_violations
                .iter()
                .any(|v| v.rule_id == "chain-conflict"),
            "DISCARD ALL outside a transaction must not fire chain-conflict: {outside_violations:#?}"
        );
    }

    #[test]
    fn grant_role_with_admin_option_flags_overbroad_grant() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        let violations = engine
            .analyze(
                "CREATE ROLE billing_admin;
                 CREATE ROLE app_user;
                 GRANT billing_admin TO app_user WITH ADMIN OPTION;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations.iter().any(|v| {
                v.rule_id == "overbroad-grant"
                    && v.tier == ViolationTier::Tier2
                    && v.reason.contains("WITH ADMIN OPTION")
            }),
            "GRANT role WITH ADMIN OPTION must fire Tier2 overbroad-grant: {violations:#?}"
        );
    }

    #[test]
    fn set_local_check_function_bodies_off_suppresses_body_validation() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        let violations = engine
            .analyze(
                "SET LOCAL check_function_bodies = off;
                 CREATE FUNCTION public.lazy_fn() RETURNS int LANGUAGE sql AS $$ SELECT ghost FROM no_such_tbl $$;",
                &mut state,
            )
            .unwrap();
        assert!(
            !violations.iter().any(|v| v.rule_id == "chain-conflict"),
            "SET LOCAL check_function_bodies = off must not falsely halt on lazy SQL body: {violations:#?}"
        );
    }

    #[test]
    fn rollback_to_savepoint_prunes_rolled_back_irreversible_migration() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        engine
            .analyze(
                "CREATE TABLE public.tiny_lookup (code text, label text);",
                &mut state,
            )
            .unwrap();
        let violations = engine
            .analyze(
                "BEGIN;
                 SAVEPOINT s1;
                 ALTER TABLE public.tiny_lookup DROP COLUMN label;
                 ROLLBACK TO SAVEPOINT s1;
                 CREATE INDEX idx_sp_lbl ON public.tiny_lookup (label);
                 COMMIT;",
                &mut state,
            )
            .unwrap();
        assert!(
            !violations
                .iter()
                .any(|v| v.rule_id == "irreversible-migration"),
            "rolled-back DROP COLUMN inside SAVEPOINT must not emit irreversible-migration: {violations:#?}"
        );
    }

    #[test]
    fn do_block_create_index_concurrently_emits_concurrent_in_transaction() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        engine
            .analyze(
                "CREATE TABLE public.orders (id int, created_at timestamptz);",
                &mut state,
            )
            .unwrap();
        let violations = engine
            .analyze(
                "DO $$ BEGIN CREATE INDEX CONCURRENTLY idx_do_c ON public.orders (created_at); END $$;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "concurrent-in-transaction" && v.tier == ViolationTier::Tier1),
            "CREATE INDEX CONCURRENTLY inside DO block must emit concurrent-in-transaction:Tier1: {violations:#?}"
        );
    }

    #[test]
    fn add_column_nextval_default_blocks_drop_sequence_without_cascade() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        engine
            .analyze("CREATE TABLE public.tiny_lookup (code text);", &mut state)
            .unwrap();
        let violations = engine
            .analyze(
                "CREATE SEQUENCE public.ch_seq;
                 ALTER TABLE public.tiny_lookup ADD COLUMN seq_n bigint DEFAULT nextval('public.ch_seq');
                 DROP SEQUENCE public.ch_seq;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "chain-conflict" && v.tier == ViolationTier::Tier1),
            "DROP SEQUENCE referenced by ADD COLUMN nextval() default must emit chain-conflict: {violations:#?}"
        );
    }

    #[test]
    fn set_role_after_drop_role_conflicts_without_complete_role_catalog() {
        let engine = setup_engine();
        let mut state = AnalysisState::new(synced_cache());
        let violations = engine
            .analyze(
                "CREATE ROLE ch_r2;
                 DROP ROLE ch_r2;
                 SET ROLE ch_r2;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("ch_r2")),
            "SET ROLE targeting a locally dropped role must emit chain-conflict: {violations:#?}"
        );
    }

    #[test]
    fn do_block_exception_handler_evaluates_hazards_after_body_conflict() {
        let engine = setup_engine();

        // Standalone DO block: body fails, EXCEPTION handler runs DROP TABLE users CASCADE.
        let mut cache = cache_with_table("public", "users", Some(500_000));
        cache
            .relations
            .get_mut(&object_id("public", "users"))
            .unwrap()
            .columns
            .push(
                safe_migrate::_internal::model::column::Column::migration_created(
                    "id".to_string(),
                    Some("bigint".to_string()),
                    false,
                    None,
                ),
            );
        let mut state = AnalysisState::new(cache.clone());
        let violations = engine
            .analyze(
                "DO $$
                 BEGIN
                     ALTER TABLE missing_tbl ADD COLUMN x int;
                 EXCEPTION WHEN OTHERS THEN
                     DROP TABLE users CASCADE;
                 END $$;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "irreversible-migration"
                    && v.sql.as_deref() == Some("DROP TABLE users CASCADE;")),
            "EXCEPTION handler DROP TABLE hazard must be evaluated after body conflict: {violations:#?}"
        );
        assert!(!state.in_transaction());
        assert!(!state.local.transaction_aborted);

        // Inside an explicit BEGIN block: caught error must not abort outer transaction.
        let mut outer_state = AnalysisState::new(cache);
        let outer_violations = engine
            .analyze(
                "BEGIN;
                 DO $$
                 BEGIN
                     ALTER TABLE missing_tbl ADD COLUMN x int;
                 EXCEPTION WHEN OTHERS THEN
                     DROP TABLE users CASCADE;
                 END $$;
                 CREATE TABLE after_do (id int);
                 COMMIT;",
                &mut outer_state,
            )
            .unwrap();
        assert!(
            outer_violations
                .iter()
                .any(|v| v.rule_id == "irreversible-migration"
                    && v.sql.as_deref() == Some("DROP TABLE users CASCADE;")),
            "EXCEPTION handler DROP TABLE hazard inside BEGIN must be evaluated: {outer_violations:#?}"
        );
        assert!(
            !outer_violations.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.sql.as_deref() == Some("CREATE TABLE after_do (id int);")
            }),
            "caught DO exception must not abort outer transaction: {outer_violations:#?}"
        );
        assert!(
            !outer_state.not_evaluated().iter().any(|e| {
                e.cause == safe_migrate::_internal::analysis::evidence::EvidenceCode::TransactionAborted
            }),
            "caught DO exception must not record AbortedTransaction evidence: {:?}",
            outer_state.not_evaluated()
        );
        assert!(
            outer_state.relation_is_present(&object_id("public", "after_do")),
            "statement after caught DO exception must execute in outer transaction"
        );
    }

    #[test]
    fn conditional_do_branch_aborted_compound_statement_discards_earlier_findings() {
        let engine = setup_engine();
        let mut cache = cache_with_table("public", "users", Some(500_000));
        cache
            .relations
            .get_mut(&object_id("public", "users"))
            .unwrap()
            .columns
            .push(
                safe_migrate::_internal::model::column::Column::migration_created(
                    "id".to_string(),
                    Some("bigint".to_string()),
                    false,
                    None,
                ),
            );
        let mut state = AnalysisState::new(cache);
        let violations = engine
            .analyze(
                "DO $$
                 BEGIN
                     IF true THEN
                         ALTER TABLE public.users
                             ADD COLUMN a double precision DEFAULT random(),
                             ADD COLUMN b nonexistent_type_xyz;
                     END IF;
                 END $$;",
                &mut state,
            )
            .unwrap();
        assert!(
            !violations.iter().any(|v| v.rule_id == "volatile-default"),
            "aborted compound statement inside conditional DO branch must discard earlier volatile-default finding: {violations:#?}"
        );
    }

    #[test]
    fn commit_and_rollback_and_chain_preserve_read_only_transaction_mode() {
        let engine = setup_engine();

        // COMMIT AND CHAIN preserves READ ONLY mode from the preceding transaction.
        let mut commit_state = setup_state();
        let commit_violations = engine
            .analyze(
                "BEGIN READ ONLY;
                 COMMIT AND CHAIN;
                 CREATE TABLE after_commit_chain (id int);
                 COMMIT;",
                &mut commit_state,
            )
            .unwrap();
        assert!(
            commit_violations.iter().any(|v| {
                v.rule_id == "chain-conflict" && v.reason.to_ascii_lowercase().contains("read-only")
            }),
            "COMMIT AND CHAIN must preserve tx_read_only: {commit_violations:#?}"
        );

        // ROLLBACK AND CHAIN preserves READ ONLY mode from the preceding transaction.
        let mut rollback_state = setup_state();
        let rollback_violations = engine
            .analyze(
                "BEGIN;
                 SET TRANSACTION READ ONLY;
                 ROLLBACK AND CHAIN;
                 CREATE TABLE after_rollback_chain (id int);
                 ROLLBACK;",
                &mut rollback_state,
            )
            .unwrap();
        assert!(
            rollback_violations.iter().any(|v| {
                v.rule_id == "chain-conflict" && v.reason.to_ascii_lowercase().contains("read-only")
            }),
            "ROLLBACK AND CHAIN must preserve tx_read_only: {rollback_violations:#?}"
        );

        // Plain COMMIT clears READ ONLY mode.
        let mut plain_state = setup_state();
        let plain_violations = engine
            .analyze(
                "BEGIN READ ONLY;
                 COMMIT;
                 CREATE TABLE after_plain_commit (id int);",
                &mut plain_state,
            )
            .unwrap();
        assert!(
            !plain_violations
                .iter()
                .any(|v| v.rule_id == "chain-conflict"),
            "plain COMMIT must clear tx_read_only: {plain_violations:#?}"
        );
    }

    #[test]
    fn drop_and_add_column_at_same_position_is_not_treated_as_rename() {
        let engine = setup_engine();
        let mut cache = cache_with_table("public", "users", Some(500_000));
        let rel = cache
            .relations
            .get_mut(&object_id("public", "users"))
            .unwrap();
        rel.columns.push(
            safe_migrate::_internal::model::column::Column::migration_created(
                "id".to_string(),
                Some("bigint".to_string()),
                false,
                None,
            ),
        );
        rel.columns.push(
            safe_migrate::_internal::model::column::Column::migration_created(
                "email".to_string(),
                Some("text".to_string()),
                true,
                None,
            ),
        );

        // Dropping the last baseline column and adding a new column at the same slot:
        // subsequently dropping the newly added column must not be flagged as Tier1 data loss.
        let mut state_drop_add = AnalysisState::new(cache.clone());
        let v_drop_add = engine
            .analyze(
                "BEGIN;
                 ALTER TABLE users DROP COLUMN email, ADD COLUMN handle text;
                 ALTER TABLE users DROP COLUMN handle;
                 COMMIT;",
                &mut state_drop_add,
            )
            .unwrap();
        let handle_drop = v_drop_add.iter().find(|v| {
            v.rule_id == "irreversible-migration"
                && v.sql.as_deref() == Some("ALTER TABLE users DROP COLUMN handle;")
        });
        assert!(
            handle_drop.is_none_or(|v| v.tier != ViolationTier::Tier1),
            "column added in-transaction at same slot as dropped baseline column must not be Tier1: {v_drop_add:#?}"
        );

        // Explicit RENAME COLUMN followed by DROP COLUMN must preserve baseline provenance (Tier1).
        let mut state_rename = AnalysisState::new(cache);
        let v_rename = engine
            .analyze(
                "BEGIN;
                 ALTER TABLE users RENAME COLUMN email TO handle;
                 ALTER TABLE users DROP COLUMN handle;
                 COMMIT;",
                &mut state_rename,
            )
            .unwrap();
        assert!(
            v_rename.iter().any(|v| {
                v.rule_id == "irreversible-migration"
                    && v.sql.as_deref() == Some("ALTER TABLE users DROP COLUMN handle;")
                    && v.tier == ViolationTier::Tier1
            }),
            "explicitly renamed baseline column dropped in same transaction must remain Tier1: {v_rename:#?}"
        );
    }

    #[test]
    fn do_block_error_outside_nested_exception_block_still_taints_transaction() {
        let engine = setup_engine();
        let cache = crate::common::synced_cache();
        let mut state = AnalysisState::new(cache);
        let v = engine
            .analyze(
                "BEGIN;
                 DO $$
                 BEGIN
                     BEGIN
                         PERFORM 1;
                     EXCEPTION WHEN OTHERS THEN
                         NULL;
                     END;
                     DROP TABLE public.nonexistent_table;
                 END
                 $$;
                 CREATE TABLE public.after_error (id int);
                 COMMIT;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "Error in DO block outside nested EXCEPTION handler must emit chain-conflict: {v:#?}"
        );
        assert!(
            !state
                .local
                .relations
                .contains_key(&object_id("public", "after_error")),
            "Error in DO block outside nested EXCEPTION handler must abort the outer transaction so subsequent CREATE TABLE is skipped"
        );
    }
}
