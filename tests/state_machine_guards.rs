mod state_machine_guards_tests {
    use crate::common::*;
    use safe_migrate::_internal::analysis::state::AnalysisState;
    use safe_migrate::_internal::model::relation::{
        Persistence, RelationKind, RelationOverlay, RelationState,
    };

    #[test]
    fn test_skip_guard_create_table() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze("CREATE TABLE t(id INT);", &mut state)
            .unwrap();
        engine
            .analyze("CREATE TABLE IF NOT EXISTS t(new_col INT);", &mut state)
            .unwrap();

        let rel = state.get_relation(&object_id("public", "t")).unwrap();
        if let RelationOverlay::Present(r) = rel {
            assert!(r.has_column("id"));
            assert!(!r.has_column("new_col"));
        } else {
            panic!("relation should be present");
        }
    }

    #[test]
    fn test_reversibility_type_widen() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        let tid = object_id("public", "t");
        let mut rel = RelationState::new(
            tid.clone(),
            object_id("public", "postgres"),
            0,
            Some(10),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "val".to_string(),
                data_type: Some("int".to_string()),
                not_null: false,
                default: None,
            },
        );
        cache.insert_baseline(tid, rel);
        let mut state = AnalysisState::new(cache);

        // Run analysis
        let v = engine
            .analyze("ALTER TABLE t ALTER COLUMN val TYPE bigint;", &mut state)
            .unwrap();

        // Ensure that ReversibilityRule did not flag this as irreversible
        // We are checking for specific violations and widening SHOULD NOT trigger "irreversible-migration"
        // If TypeChangeRewriteRule flags it, that's fine.
        assert!(
            v.iter()
                .all(|viol| viol.rule_id != "irreversible-migration"),
            "ReversibilityRule flagged widening as irreversible: {:?}",
            v.iter()
                .filter(|viol| viol.rule_id == "irreversible-migration")
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_skip_guard_drop_column() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze("CREATE TABLE t(id INT);", &mut state)
            .unwrap();
        assert!(
            engine
                .analyze("ALTER TABLE t DROP COLUMN IF EXISTS missing;", &mut state)
                .is_ok()
        );
    }

    #[test]
    fn test_skip_guard_drop_missing_objects() {
        let engine = setup_engine();
        let mut state = setup_state();

        assert!(
            engine
                .analyze("DROP TABLE IF EXISTS missing;", &mut state)
                .is_ok()
        );
        assert!(
            engine
                .analyze("DROP VIEW IF EXISTS missing;", &mut state)
                .is_ok()
        );
        assert!(
            engine
                .analyze("DROP MATERIALIZED VIEW IF EXISTS missing;", &mut state)
                .is_ok()
        );
        assert!(
            engine
                .analyze("DROP INDEX IF EXISTS missing;", &mut state)
                .is_ok()
        );
        assert!(
            engine
                .analyze("DROP SEQUENCE IF EXISTS missing;", &mut state)
                .is_ok()
        );
        assert!(
            engine
                .analyze("DROP DOMAIN IF EXISTS missing;", &mut state)
                .is_ok()
        );
    }

    #[test]
    fn schema_neutral_application_name_keeps_exact_confidence() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze("SET application_name = 'migration-check';", &mut state)
            .unwrap();

        assert!(violations.is_empty());
        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Exact
        );
    }

    #[test]
    fn unknown_scoped_target_in_multi_drop_preserves_known_targets() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        cache.metadata.schemas = Some(vec!["app".to_string()]);
        let table_id = object_id("app", "known_table");
        let view_id = object_id("app", "known_view");
        let materialized_view_id = object_id("app", "known_materialized_view");
        cache.insert_baseline(
            table_id.clone(),
            RelationState::new(
                table_id.clone(),
                object_id("", "postgres"),
                0,
                None,
                RelationKind::Table,
                Persistence::Permanent,
                0,
            ),
        );
        cache.insert_baseline(
            view_id.clone(),
            RelationState::new(
                view_id.clone(),
                object_id("", "postgres"),
                0,
                None,
                RelationKind::View,
                Persistence::Permanent,
                0,
            ),
        );
        cache.insert_baseline(
            materialized_view_id.clone(),
            RelationState::new(
                materialized_view_id.clone(),
                object_id("", "postgres"),
                0,
                None,
                RelationKind::MaterializedView,
                Persistence::Permanent,
                0,
            ),
        );
        let mut state = AnalysisState::new(cache);

        engine
            .analyze(
                "DROP TABLE IF EXISTS app.known_table, tenant.unknown_table;",
                &mut state,
            )
            .unwrap();
        engine
            .analyze("DROP VIEW app.known_view, tenant.unknown_view;", &mut state)
            .unwrap();
        engine
            .analyze(
                "DROP MATERIALIZED VIEW app.known_materialized_view, tenant.unknown_materialized_view;",
                &mut state,
            )
            .unwrap();

        assert!(state.relation_is_present(&table_id));
        assert!(state.relation_is_present(&view_id));
        assert!(state.relation_is_present(&materialized_view_id));
        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Tainted
        );
    }

    #[test]
    fn alter_view_set_default_does_not_taint() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE TABLE source (id int); CREATE VIEW v AS SELECT id FROM source;",
                &mut state,
            )
            .expect("view setup should analyze");
        engine
            .analyze("ALTER VIEW v ALTER COLUMN id SET DEFAULT 0;", &mut state)
            .expect("ALTER VIEW ALTER COLUMN SET DEFAULT should analyze");

        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Exact
        );
    }

    #[test]
    fn alter_view_drop_default_does_not_taint() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE TABLE source (id int); CREATE VIEW v AS SELECT id FROM source;",
                &mut state,
            )
            .expect("view setup should analyze");
        engine
            .analyze("ALTER VIEW v ALTER COLUMN id DROP DEFAULT;", &mut state)
            .expect("ALTER VIEW ALTER COLUMN DROP DEFAULT should analyze");

        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Exact
        );
    }

    #[test]
    fn alter_view_set_options_stays_exact_for_a_version_agnostic_option() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE TABLE source (id int); CREATE VIEW v AS SELECT id FROM source;",
                &mut state,
            )
            .expect("view setup should analyze");
        engine
            .analyze("ALTER VIEW v SET (security_barrier = true);", &mut state)
            .expect("ALTER VIEW SET OPTIONS should analyze");

        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Exact
        );
    }

    #[test]
    fn alter_view_set_options_taints_when_the_version_cannot_place_the_option() {
        // security_invoker arrived in PostgreSQL 15. Without a baseline the
        // version is unknown, so the option cannot be placed either way.
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE TABLE source (id int); CREATE VIEW v AS SELECT id FROM source;",
                &mut state,
            )
            .expect("view setup should analyze");
        engine
            .analyze("ALTER VIEW v SET (security_invoker = true);", &mut state)
            .expect("ALTER VIEW SET OPTIONS should analyze");

        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Tainted
        );
    }

    #[test]
    fn alter_view_reset_options_does_not_taint() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE TABLE source (id int); CREATE VIEW v AS SELECT id FROM source;",
                &mut state,
            )
            .expect("view setup should analyze");
        engine
            .analyze("ALTER VIEW v RESET (security_invoker);", &mut state)
            .expect("ALTER VIEW RESET OPTIONS should analyze");

        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Exact
        );
    }

    #[test]
    fn alter_view_rename_column_taints_instead_of_becoming_an_exact_noop() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE TABLE source (id int); CREATE VIEW v AS SELECT id FROM source;",
                &mut state,
            )
            .expect("view setup should analyze");
        engine
            .analyze("ALTER VIEW v RENAME COLUMN id TO renamed_id;", &mut state)
            .expect("typed but unsupported view alteration should analyze");

        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Tainted
        );
    }

    #[test]
    fn alter_materialized_view_metadata_actions_do_not_taint() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE TABLE t (id int);
                 CREATE MATERIALIZED VIEW mv AS SELECT id FROM t;",
                &mut state,
            )
            .expect("matview setup should analyze");

        for sql in [
            "ALTER MATERIALIZED VIEW mv SET (fillfactor = 90);",
            "ALTER MATERIALIZED VIEW mv RESET (fillfactor);",
        ] {
            engine.analyze(sql, &mut state).unwrap();
        }

        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Exact
        );
    }

    #[test]
    fn alter_materialized_view_unsupported_actions_taint_instead_of_failing() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE TABLE t (id int);
                 CREATE MATERIALIZED VIEW mv AS SELECT id FROM t;",
                &mut state,
            )
            .expect("matview setup should analyze");

        // This unsupported action produces OpaqueMutation::UnsupportedStatement and taints
        engine
            .analyze(
                "ALTER MATERIALIZED VIEW mv RENAME COLUMN id TO new_id;",
                &mut state,
            )
            .unwrap();

        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Tainted
        );
    }

    #[test]
    fn an_unmodeled_alter_materialized_view_action_keeps_its_own_transparency_signal() {
        let confidence = |sql: &str| {
            let engine = setup_engine();
            let mut state = setup_state();
            engine
                .analyze(
                    "CREATE TABLE t (id int);
                     CREATE MATERIALIZED VIEW mv AS SELECT id FROM t;",
                    &mut state,
                )
                .expect("matview setup should analyze");
            engine.analyze(sql, &mut state).unwrap();
            state.local.confidence
        };

        use safe_migrate::_internal::analysis::state::Confidence;
        // The first action alone is modeled and must not taint.
        assert_eq!(
            confidence("ALTER MATERIALIZED VIEW mv SET (fillfactor=70);"),
            Confidence::Exact
        );
        // The unmodeled action must taint when it is the only action.
        assert_eq!(
            confidence("ALTER MATERIALIZED VIEW mv RENAME COLUMN id TO new_id;"),
            Confidence::Tainted
        );
        // PostgreSQL applies every action, so a modeled action in front of an
        // unmodeled one must not hide the transparency signal.
        assert_eq!(
            confidence(
                "ALTER MATERIALIZED VIEW mv SET (fillfactor=70), RENAME COLUMN id TO new_id;"
            ),
            Confidence::Tainted
        );
    }

    #[test]
    fn all_tables_in_schema_grants_are_tainted_when_relation_scope_is_incomplete() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE SCHEMA app; CREATE TABLE app.entries (id int); GRANT SELECT ON ALL TABLES IN SCHEMA app TO reader;",
                &mut state,
            )
            .expect("schema-wide grant should analyze");

        assert_eq!(
            state.local.confidence,
            safe_migrate::_internal::analysis::state::Confidence::Tainted
        );
    }

    #[test]
    fn schema_cascade_skips_already_dropped_sequences_without_panicking() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE SCHEMA app; CREATE SEQUENCE app.counter; DROP SEQUENCE app.counter; DROP SCHEMA app CASCADE;",
                &mut state,
            )
            .expect("schema cascade after sequence drop should analyze");

        assert!(matches!(
            state.local.schemas.get("app"),
            Some(safe_migrate::_internal::model::schema::SchemaOverlay::Dropped)
        ));
    }

    #[test]
    fn conflicting_cascade_does_not_report_dependencies_that_were_not_dropped() {
        let engine = setup_engine();
        let mut state = setup_state();
        engine
            .analyze(
                "CREATE TABLE parent (id int PRIMARY KEY); CREATE TABLE child (id int REFERENCES parent(id));",
                &mut state,
            )
            .expect("dependency setup should analyze");

        let findings = engine
            .analyze("DROP TABLE parent, missing CASCADE;", &mut state)
            .expect("conflicting cascade should analyze");

        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == "chain-conflict")
        );
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule_id != "destructive-cascade")
        );
    }

    #[test]
    fn missing_unguarded_drop_aborts_following_transaction_statements() {
        let engine = setup_engine();
        let mut state = setup_state();

        let violations = engine
            .analyze(
                "BEGIN; DROP VIEW missing_view; CREATE TABLE should_not_exist(id int); COMMIT;",
                &mut state,
            )
            .unwrap();

        assert!(
            violations
                .iter()
                .any(|violation| violation.rule_id == "chain-conflict")
        );
        assert!(!state.relation_is_present(&object_id("public", "should_not_exist")));
    }

    #[test]
    fn guarded_drop_still_rejects_the_wrong_relation_kind() {
        let engine = setup_engine();
        let mut state = setup_state();
        engine
            .analyze("CREATE TABLE t(id int);", &mut state)
            .unwrap();

        let violations = engine
            .analyze("DROP VIEW IF EXISTS t;", &mut state)
            .unwrap();

        assert!(state.relation_is_present(&object_id("public", "t")));
        assert!(
            violations
                .iter()
                .any(|violation| violation.rule_id == "chain-conflict")
        );
    }

    #[test]
    fn test_skip_guard_create_index() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze("CREATE TABLE t(id int);", &mut state)
            .unwrap();
        engine
            .analyze("CREATE INDEX idx ON t(id);", &mut state)
            .unwrap();

        let edge_count = state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    safe_migrate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
                )
            })
            .count();
        engine
            .analyze("CREATE INDEX IF NOT EXISTS idx ON t(id);", &mut state)
            .unwrap();

        assert_eq!(
            state
                .local
                .graph
                .edges()
                .iter()
                .filter(|e| matches!(
                    e.kind,
                    safe_migrate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
                ))
                .count(),
            edge_count
        );
    }

    #[test]
    fn test_skip_guard_create_sequence() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine.analyze("CREATE SEQUENCE s;", &mut state).unwrap();
        let before = state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    safe_migrate::_internal::analysis::graph::DependencyKind::SequenceOwnedBy { .. }
                )
            })
            .count();
        engine
            .analyze(
                "CREATE SEQUENCE IF NOT EXISTS s OWNED BY foo.bar;",
                &mut state,
            )
            .unwrap();
        assert_eq!(
            state
                .local
                .graph
                .edges()
                .iter()
                .filter(|e| matches!(
                    e.kind,
                    safe_migrate::_internal::analysis::graph::DependencyKind::SequenceOwnedBy { .. }
                ))
                .count(),
            before
        );
    }

    #[test]
    fn partitioned_parent_with_zero_reltuples_aggregates_leaf_rows_for_size_aware_rules() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        let parent_id = object_id("public", "events");
        let mut parent = RelationState::new(
            parent_id.clone(),
            object_id("public", "postgres"),
            0,
            Some(0),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        parent.partition_type = Some("RANGE".to_string());
        parent.partition_by = Some("PARTITION BY RANGE (created_at)".to_string());
        parent.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "created_at".to_string(),
                data_type: Some("date".to_string()),
                not_null: true,
                default: None,
            },
        );
        parent.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "payload".to_string(),
                data_type: Some("text".to_string()),
                not_null: false,
                default: None,
            },
        );
        cache.insert_baseline(parent_id.clone(), parent);

        let leaf_id = object_id("public", "events_2025");
        let mut leaf = RelationState::new(
            leaf_id.clone(),
            object_id("public", "postgres"),
            0,
            Some(250_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        leaf.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "created_at".to_string(),
                data_type: Some("date".to_string()),
                not_null: true,
                default: None,
            },
        );
        leaf.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "payload".to_string(),
                data_type: Some("text".to_string()),
                not_null: false,
                default: None,
            },
        );
        cache.insert_baseline(leaf_id.clone(), leaf);
        let mut state = AnalysisState::new(cache);
        state.local.graph.add_edge(
            safe_migrate::_internal::analysis::graph::DependencyEdge::new(
                leaf_id,
                parent_id,
                safe_migrate::_internal::analysis::graph::DependencyKind::PartitionOf,
            ),
        );
        let v = engine
            .analyze(
                "ALTER TABLE events ADD COLUMN dyn text DEFAULT random()::text;
                 UPDATE events SET payload = 'x';",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter().any(|viol| viol.rule_id == "size-aware-add-column"
                && viol.tier == safe_migrate::_internal::report::violations::ViolationTier::Tier1),
            "partitioned parent with 250k leaf rows must trigger Tier1 size-aware-add-column: {v:?}"
        );
        assert!(
            v.iter().any(|viol| viol.rule_id == "unbounded-dml"
                && viol.tier == safe_migrate::_internal::report::violations::ViolationTier::Tier1),
            "partitioned parent with 250k leaf rows must trigger Tier1 unbounded-dml: {v:?}"
        );
    }

    #[test]
    fn array_type_change_and_serial_or_volatile_add_column_and_set_unlogged_flag_rewrites() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        let tid = object_id("public", "large_t");
        let mut rel = RelationState::new(
            tid.clone(),
            object_id("public", "postgres"),
            0,
            Some(250_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "tags".to_string(),
                data_type: Some("character varying(50)[]".to_string()),
                not_null: false,
                default: None,
            },
        );
        cache.insert_baseline(tid, rel);
        let mut state = AnalysisState::new(cache);

        let v = engine
            .analyze(
                "CREATE FUNCTION fn_vol() RETURNS int LANGUAGE plpgsql VOLATILE AS 'BEGIN RETURN 1; END;';
                 ALTER TABLE large_t ALTER COLUMN tags TYPE text[];
                 ALTER TABLE large_t ADD COLUMN seq_no bigserial;
                 ALTER TABLE large_t ADD COLUMN v_col int DEFAULT fn_vol();
                 ALTER TABLE large_t ADD COLUMN xid_col xid8 DEFAULT pg_current_xact_id();
                 ALTER TABLE large_t SET UNLOGGED;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter().any(|viol| viol.rule_id == "type-change-rewrite"
                && viol.tier == safe_migrate::_internal::report::violations::ViolationTier::Tier1),
            "varchar(50)[] -> text[] must trigger Tier1 type-change-rewrite: {v:?}"
        );
        assert!(
            v.iter()
                .any(|viol| viol.rule_id == "size-aware-add-column"
                    && viol.reason.contains("serial")),
            "ADD COLUMN bigserial must trigger size-aware-add-column: {v:?}"
        );
        assert!(
            v.iter().any(|viol| viol.rule_id == "size-aware-add-column"
                && viol.reason.contains("volatile DEFAULT")),
            "ADD COLUMN with user VOLATILE function must trigger size-aware-add-column: {v:?}"
        );
        assert!(
            v.iter()
                .any(|viol| viol.rule_id == "table-rewrite-access-method"
                    && viol.reason.contains("SET UNLOGGED")),
            "SET UNLOGGED on 250k-row table must trigger table-rewrite-access-method: {v:?}"
        );
    }

    #[test]
    fn dml_or_with_unindexed_branch_and_not_null_tautology_are_flagged() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        let tid = object_id("public", "orders");
        let mut rel = RelationState::new(
            tid.clone(),
            object_id("public", "postgres"),
            0,
            Some(250_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "id".to_string(),
                data_type: Some("bigint".to_string()),
                not_null: true,
                default: None,
            },
        );
        rel.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "user_id".to_string(),
                data_type: Some("bigint".to_string()),
                not_null: false,
                default: None,
            },
        );
        rel.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "status".to_string(),
                data_type: Some("text".to_string()),
                not_null: false,
                default: None,
            },
        );
        cache.insert_baseline(tid, rel);
        let mut state = AnalysisState::new(cache);

        let v = engine
            .analyze(
                "CREATE INDEX CONCURRENTLY idx_orders_id_user ON orders (id, user_id);
                 UPDATE orders SET status = 'a' WHERE id = 1 OR status = 'b';
                 UPDATE orders SET status = 'a' WHERE id IS NOT NULL;
                 UPDATE orders SET status = 'a' WHERE user_id = 5;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter().any(|viol| viol.rule_id == "unindexed-dml-scan"),
            "OR predicate with unindexed branch must trigger unindexed-dml-scan: {v:?}"
        );
        assert!(
            v.iter().any(|viol| viol.rule_id == "unbounded-dml"),
            "WHERE id IS NOT NULL on NOT NULL column must trigger unbounded-dml: {v:?}"
        );
        assert_eq!(
            v.iter()
                .filter(|viol| viol.rule_id == "unindexed-dml-scan")
                .count(),
            1,
            "2-column btree second column (WHERE user_id = 5) must not trigger a second unindexed-dml-scan: {v:?}"
        );
    }

    #[test]
    fn domain_base_type_conversion_and_sequence_owned_by_view_avoid_false_positives() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        let tid = object_id("public", "users");
        let mut rel = RelationState::new(
            tid.clone(),
            object_id("public", "postgres"),
            0,
            Some(250_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "id".to_string(),
                data_type: Some("integer".to_string()),
                not_null: true,
                default: None,
            },
        );
        cache.insert_baseline(tid, rel);
        let mut state = AnalysisState::new(cache);

        let v = engine
            .analyze(
                "CREATE DOMAIN int_dom AS integer;
                 ALTER TABLE users ALTER COLUMN id TYPE int_dom;
                 ALTER TABLE users ALTER COLUMN id TYPE integer;
                 CREATE VIEW users_v AS SELECT id FROM users;
                 CREATE SEQUENCE seq_v OWNED BY users_v.id;",
                &mut state,
            )
            .unwrap();
        assert!(
            !v.iter().any(|viol| viol.rule_id == "type-change-rewrite"),
            "unconstrained domain <-> base type conversion must not trigger type-change-rewrite: {v:?}"
        );
        assert!(
            !v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "CREATE SEQUENCE OWNED BY view.col must not trigger chain-conflict: {v:?}"
        );
    }

    #[test]
    fn catalog_preconditions_reject_invalid_ddl_and_dml_matching_postgresql() {
        let engine = setup_engine();
        let cases = [
            "CREATE TABLE p (id int PRIMARY KEY);
             CREATE TABLE c (pid int REFERENCES p(id));
             TRUNCATE TABLE p;",
            "CREATE TABLE ev (id int, dt date) PARTITION BY RANGE (dt);
             CREATE TABLE u (id int PRIMARY KEY);
             ALTER TABLE ev ADD CONSTRAINT fk_ev FOREIGN KEY (id) REFERENCES u(id) NOT VALID;",
            "CREATE TABLE ev (id int, dt date) PARTITION BY RANGE (dt);
             ALTER TABLE ev ADD PRIMARY KEY (id);",
            "CREATE TABLE u (id int PRIMARY KEY);
             ALTER TABLE u ALTER COLUMN id DROP NOT NULL;",
            "CREATE TABLE u (id bigint);
             CREATE VIEW v AS SELECT id FROM u;
             CREATE OR REPLACE VIEW v AS SELECT id::text AS id FROM u;",
            "CREATE TABLE ev (id int, dt date) PARTITION BY RANGE (dt);
             ALTER TABLE ONLY ev ADD COLUMN extra text;",
            "CREATE TABLE ev (id int, dt date, payload text) PARTITION BY RANGE (dt);
             CREATE TABLE ev_1 PARTITION OF ev FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');
             ALTER TABLE ev_1 DROP COLUMN payload;",
            "CREATE TABLE ev (id int, dt date) PARTITION BY RANGE (dt);
             ALTER TABLE ev ALTER COLUMN dt TYPE timestamp;",
            "CREATE TABLE u (age int);
             ALTER TABLE u ALTER COLUMN age SET STORAGE EXTERNAL;",
            "CREATE VIEW v_dup AS SELECT 1, 1;",
            "CREATE TABLE u (id int);
             CREATE VIEW v AS SELECT id FROM u;
             ALTER VIEW v RENAME COLUMN missing_col TO x;",
            "CREATE TABLE u (id int);
             CREATE INDEX idx_vol ON u ((random()));",
            "CREATE FUNCTION fn_bad(a int DEFAULT 1, b int) RETURNS int LANGUAGE sql AS 'SELECT 1';",
            "CREATE TABLE u (id int, status text);
             UPDATE u SET status = 'a' FROM u;",
            "CREATE TABLE t_chk (a int CHECK (missing_col > 0));",
            "CREATE TABLE t_excl (a int, EXCLUDE USING btree (missing_col WITH =));",
            "CREATE TABLE ev (id int, dt date) PARTITION BY RANGE (dt);
             CREATE TABLE inh () INHERITS (ev);",
            "CREATE TABLE ev (id int, dt date) PARTITION BY RANGE (dt);
             ALTER TABLE ev ADD CONSTRAINT c_excl EXCLUDE USING btree (id WITH =);",
        ];
        for sql in cases {
            let mut state = setup_state();
            let v = engine.analyze(sql, &mut state).unwrap();
            assert!(
                v.iter().any(|viol| viol.rule_id == "chain-conflict"),
                "expected chain-conflict for invalid SQL:\n{sql}\ngot: {v:?}"
            );
        }
    }
}
