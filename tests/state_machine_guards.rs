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
        cache.insert_baseline(tid.clone(), rel);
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
        cache.insert_baseline(tid.clone(), rel);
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
        // On PG < 18, B-tree skip scan does not exist so filtering on trailing column user_id
        // triggers unindexed-dml-scan. On PG 18+, skip scan supports it.
        assert_eq!(
            v.iter()
                .filter(|viol| viol.rule_id == "unindexed-dml-scan")
                .count(),
            2,
            "On PG < 18, 2-column btree trailing column (WHERE user_id = 5) must trigger unindexed-dml-scan: {v:?}"
        );
        let base_rel = state
            .local
            .relations
            .get(&tid)
            .and_then(|o| match o {
                safe_migrate::_internal::model::relation::RelationOverlay::Present(r) => {
                    Some(r.clone())
                }
                _ => None,
            })
            .unwrap();

        // On PG 18+ without leading-column n_distinct stats, skip scan cannot be assumed safe.
        let mut pg18_unknown_cache = crate::common::synced_cache();
        pg18_unknown_cache.pg_version_num = Some(180_000);
        pg18_unknown_cache.insert_baseline(tid.clone(), base_rel.clone());
        let mut pg18_unknown_state = AnalysisState::new(pg18_unknown_cache);
        let v18_unknown = engine
            .analyze(
                "CREATE INDEX CONCURRENTLY idx_orders_id_user ON orders (id, user_id);
                 UPDATE orders SET status = 'a' WHERE user_id = 5;",
                &mut pg18_unknown_state,
            )
            .unwrap();
        assert!(
            v18_unknown
                .iter()
                .any(|viol| viol.rule_id == "unindexed-dml-scan"),
            "On PG 18+ with unknown leading-column n_distinct, trailing-column DML must still trigger unindexed-dml-scan: {v18_unknown:?}"
        );

        // With low leading-column n_distinct stats, PG 18+ B-tree skip scan covers the trailing column.
        let mut low_ndv_rel = base_rel;
        low_ndv_rel.column_stats.insert(
            "id".to_string(),
            safe_migrate::_internal::model::column::ColumnStatsCache {
                n_distinct: Some(10.0),
                ..Default::default()
            },
        );
        let mut pg18_cache = crate::common::synced_cache();
        pg18_cache.pg_version_num = Some(180_000);
        pg18_cache.insert_baseline(tid.clone(), low_ndv_rel);
        let mut pg18_state = AnalysisState::new(pg18_cache);
        let v18 = engine
            .analyze(
                "CREATE INDEX CONCURRENTLY idx_orders_id_user ON orders (id, user_id);
                 UPDATE orders SET status = 'a' WHERE user_id = 5;",
                &mut pg18_state,
            )
            .unwrap();
        assert!(
            !v18.iter().any(|viol| viol.rule_id == "unindexed-dml-scan"),
            "On PG 18+ with low leading n_distinct, 2-column btree skip scan should not trigger unindexed-dml-scan: {v18:?}"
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

    #[test]
    fn pg18_named_not_null_not_valid_and_partitioned_not_valid_fk_succeed() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        cache.pg_version_num = Some(180_000);
        let mut state = AnalysisState::with_baseline(cache, true);

        let sql = "
            SET lock_timeout = '5s';
            CREATE TABLE t_nn (id int, label text);
            ALTER TABLE t_nn ADD CONSTRAINT nn_label NOT NULL label NOT VALID;
            ALTER TABLE t_nn VALIDATE CONSTRAINT nn_label;
            CREATE TABLE t_parent (id int PRIMARY KEY);
            CREATE TABLE t_part (id int, dt date) PARTITION BY RANGE (dt);
            ALTER TABLE t_part ADD CONSTRAINT fk_part FOREIGN KEY (id) REFERENCES t_parent(id) NOT VALID;
        ";
        let v = engine.analyze(sql, &mut state).unwrap();
        assert!(
            !v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "PG18 named NOT NULL NOT VALID + VALIDATE and partitioned NOT VALID FK must not conflict: {v:?}"
        );
    }

    #[test]
    fn binary_coercible_identity_using_bit_to_varbit_and_same_domain_skip_rewrite() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        let tid = object_id("public", "big_types");
        let mut rel = RelationState::new(
            tid.clone(),
            object_id("public", "postgres"),
            0,
            Some(250_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        for (col, ty) in [
            ("c_vc", "character varying(20)"),
            ("c_bit", "bit(4)"),
            ("c_dom", "public.pos_int"),
        ] {
            rel.apply_column_action(
                &safe_migrate::_internal::model::relation::ColumnAction::Add {
                    name: col.to_string(),
                    data_type: Some(ty.to_string()),
                    not_null: false,
                    default: None,
                },
            );
        }
        cache.relations.insert(tid, rel);
        let mut state = AnalysisState::with_baseline(cache, true);

        let sql = "
            SET lock_timeout = '5s';
            CREATE DOMAIN public.pos_int AS integer CHECK (VALUE > 0);
            ALTER TABLE public.big_types ALTER COLUMN c_vc TYPE text USING c_vc::text;
            ALTER TABLE public.big_types ALTER COLUMN c_bit TYPE varbit;
            ALTER TABLE public.big_types ALTER COLUMN c_dom TYPE public.pos_int;
        ";
        let v = engine.analyze(sql, &mut state).unwrap();
        assert!(
            !v.iter().any(|viol| viol.rule_id == "type-change-rewrite"),
            "identity USING, bit(n)->varbit, and identical domain must not emit type-change-rewrite: {v:?}"
        );
    }

    #[test]
    fn permissive_rls_using_true_warns_and_policy_column_blocks_drop_column_without_cascade() {
        let engine = setup_engine();
        let mut state = setup_state();
        let sql = "
            CREATE TABLE secret_docs (id int, tenant_id int);
            ALTER TABLE secret_docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY open_all ON secret_docs AS PERMISSIVE FOR SELECT USING (true);
            CREATE POLICY by_tenant ON secret_docs FOR SELECT USING (tenant_id = 1);
            ALTER TABLE secret_docs DROP COLUMN tenant_id;
        ";
        let v = engine.analyze(sql, &mut state).unwrap();
        assert!(
            v.iter().any(|viol| viol.rule_id == "overbroad-grant"),
            "permissive USING (true) policy must emit overbroad-grant: {v:?}"
        );
        assert!(
            v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "DROP COLUMN referenced by RLS policy without CASCADE must emit chain-conflict: {v:?}"
        );

        let mut state_cascade = setup_state();
        let sql_cascade = "
            CREATE TABLE secret_docs (id int, tenant_id int);
            CREATE POLICY by_tenant ON secret_docs FOR SELECT USING (tenant_id = 1);
            ALTER TABLE secret_docs DROP COLUMN tenant_id CASCADE;
        ";
        let vc = engine.analyze(sql_cascade, &mut state_cascade).unwrap();
        assert!(
            !vc.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "DROP COLUMN CASCADE on policy-referenced column must succeed: {vc:?}"
        );
    }

    #[test]
    fn quoted_mixed_case_index_columns_and_embedded_create_schema_elements_resolve() {
        let engine = setup_engine();
        let mut state = setup_state();
        let sql = r#"
            CREATE TABLE "CamelTable" ("Id" int, "Name" text);
            CREATE INDEX idx_camel ON "CamelTable" ("Id");
            CREATE SCHEMA s_embed CREATE TABLE t_emb (id int);
            INSERT INTO s_embed.t_emb VALUES (1);
        "#;
        let v = engine.analyze(sql, &mut state).unwrap();
        assert!(
            !v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "quoted mixed-case index column and CREATE SCHEMA embedded table must not conflict: {v:?}"
        );
    }

    #[test]
    fn version_gates_reject_newer_pg_syntax_even_with_assumed_version_and_no_cache() {
        let engine = setup_engine();
        let pg14_cases = [
            "ALTER TABLE unknown_tbl ADD CONSTRAINT c_ne CHECK (id > 0) NOT ENFORCED;",
            "ALTER DATABASE appdb REFRESH COLLATION VERSION;",
            "VACUUM (PROCESS_MAIN FALSE);",
            "COPY t FROM '/tmp/x' WITH (ON_ERROR ignore);",
            "UPDATE t SET val = 1 WHERE id = 1 RETURNING old.val, new.val;",
        ];
        for sql in pg14_cases {
            let mut state =
                AnalysisState::with_baseline(crate::_internal::db::cache::DbCache::new(), false)
                    .with_asserted_pg_version(Some(140_000));
            let v = engine.analyze(sql, &mut state).unwrap();
            assert!(
                v.iter().any(|viol| viol.rule_id == "chain-conflict"),
                "PG14 assumed version must reject newer syntax with chain-conflict:\n{sql}\ngot: {v:?}"
            );
        }
    }

    #[test]
    fn non_sargable_dml_predicates_trigger_unindexed_dml_scan() {
        let engine = setup_engine();
        let cases = [
            "UPDATE big_t SET status = 'x' WHERE val + 1 = 11;",
            "UPDATE big_t SET status = 'x' WHERE coalesce(val, 0) = 10;",
            "UPDATE big_t SET status = 'x' WHERE val <> 1;",
            "UPDATE big_t SET status = 'x' WHERE val IS DISTINCT FROM 1;",
        ];
        for sql in cases {
            let mut cache = crate::common::synced_cache();
            let tid = object_id("public", "big_t");
            let mut rel = RelationState::new(
                tid.clone(),
                object_id("public", "postgres"),
                0,
                Some(250_000),
                RelationKind::Table,
                Persistence::Permanent,
                0,
            );
            for (col, ty) in [("val", "integer"), ("status", "text")] {
                rel.apply_column_action(
                    &safe_migrate::_internal::model::relation::ColumnAction::Add {
                        name: col.to_string(),
                        data_type: Some(ty.to_string()),
                        not_null: false,
                        default: None,
                    },
                );
            }
            cache.relations.insert(tid, rel);
            let mut state = AnalysisState::with_baseline(cache, true);
            let full_sql = format!("CREATE INDEX idx_val ON big_t (val);\n{sql}");
            let v = engine.analyze(&full_sql, &mut state).unwrap();
            assert!(
                v.iter().any(|viol| viol.rule_id == "unindexed-dml-scan"),
                "expected unindexed-dml-scan for non-sargable predicate:\n{sql}\ngot: {v:?}"
            );
        }
    }

    #[test]
    fn partitioned_only_add_check_before_trigger_transition_tables_and_syntax_guards_reject() {
        let engine = setup_engine();
        let conflict_cases = [
            "CREATE TABLE ev (id int, dt date) PARTITION BY RANGE (dt);
             CREATE TABLE ev_2025 PARTITION OF ev FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');
             ALTER TABLE ONLY ev ADD CONSTRAINT chk_id CHECK (id > 0);",
            "CREATE TABLE ev_ni (id int, dt date) PARTITION BY RANGE (dt);
             ALTER TABLE ev_ni ADD CONSTRAINT chk_id CHECK (id > 0) NO INHERIT;",
            "CREATE FUNCTION tr_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
             CREATE TABLE t_tr (id int);
             CREATE TRIGGER bad_tr BEFORE INSERT ON t_tr REFERENCING NEW TABLE AS nt FOR EACH STATEMENT EXECUTE FUNCTION tr_fn();",
        ];
        for sql in conflict_cases {
            let mut state = setup_state();
            let v = engine.analyze(sql, &mut state).unwrap();
            assert!(
                v.iter().any(|viol| viol.rule_id == "chain-conflict"),
                "expected chain-conflict for:\n{sql}\ngot: {v:?}"
            );
        }
        let mut state_lit = setup_state();
        assert!(
            engine
                .analyze(
                    "CREATE TABLE t_lit (id int);\nCREATE INDEX idx_lit ON t_lit (1);",
                    &mut state_lit,
                )
                .is_err(),
            "expected parse error for bare literal index expression"
        );

        // UTF-8 BOM and reverted PG17 MERGE PARTITIONS / SPLIT PARTITION must fail with syntax error.
        let mut state_bom = setup_state();
        assert!(engine.analyze("\u{FEFF}SELECT 1;", &mut state_bom).is_err());

        let mut state_merge = setup_state();
        assert!(
            engine
                .analyze(
                    "ALTER TABLE p MERGE PARTITIONS (p1, p2) INTO p_merged;",
                    &mut state_merge
                )
                .is_err()
        );

        // Idempotency checks for DROP PROCEDURE, CREATE RULE, DROP RULE.
        let mut state_idem = setup_state();
        let v_idem = engine
            .analyze(
                "CREATE TABLE t_r (id int);
                 CREATE PROCEDURE my_p() LANGUAGE sql AS $$ SELECT 1; $$;
                 DROP PROCEDURE my_p;
                 CREATE RULE r_ins AS ON INSERT TO t_r DO NOTHING;
                 DROP RULE r_ins ON t_r;",
                &mut state_idem,
            )
            .unwrap();
        let idem_count = v_idem
            .iter()
            .filter(|viol| viol.rule_id == "missing-idempotency")
            .count();
        assert!(
            idem_count >= 4,
            "expected missing-idempotency on CREATE/DROP PROCEDURE and CREATE/DROP RULE, got {idem_count}: {v_idem:?}"
        );
    }

    #[test]
    fn expression_index_policy_and_constraint_validation_guards() {
        use crate::_internal::model::column::Column;
        use crate::_internal::model::relation::{
            Persistence, RelationKind, RelationOverlay, RelationState,
        };
        use safe_migrate::_internal::ast::identifiers::ObjectId;
        use safe_migrate::_internal::db::cache::DbCache;

        let engine = setup_engine();

        // #3: Parenthesized constant expression index `((1))` is valid in PG; bare `(1)` is rejected.
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE t_expr_idx (id int);
                 CREATE INDEX ix_paren_const ON t_expr_idx ((1));",
                &mut st,
            )
            .unwrap();
        assert!(
            !v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "parenthesized constant index ((1)) should be accepted, got: {v:?}"
        );

        // #4: ALTER POLICY replaces only the supplied clause's column deps.
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE t_pol (a int, b int, c int);
                 CREATE POLICY p_pol ON t_pol FOR ALL USING (a = 1) WITH CHECK (b = 1);
                 ALTER POLICY p_pol ON t_pol USING (c = 1);
                 ALTER TABLE t_pol DROP COLUMN a;",
                &mut st,
            )
            .unwrap();
        assert!(
            !v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "DROP COLUMN a should succeed after ALTER POLICY replaced USING(a=1) with USING(c=1), got: {v:?}"
        );
        // Column b (preserved WITH CHECK) and c (new USING) must still block DROP COLUMN without CASCADE.
        let v_b = engine
            .analyze("ALTER TABLE t_pol DROP COLUMN b;", &mut st)
            .unwrap();
        assert!(
            v_b.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "DROP COLUMN b should still conflict via preserved WITH CHECK dep"
        );
        let v_c = engine
            .analyze("ALTER TABLE t_pol DROP COLUMN c;", &mut st)
            .unwrap();
        assert!(
            v_c.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "DROP COLUMN c should conflict via updated USING dep"
        );

        // #5 (and PR #38 round-2 #12): Detach child before DROP COLUMN so the inherited-column
        // guard does not mask the renamed policy dependency check.
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE p_inh (a int);
                 CREATE TABLE c_inh () INHERITS (p_inh);
                 CREATE POLICY pol_c ON c_inh FOR SELECT USING (a = 1);
                 ALTER TABLE p_inh RENAME COLUMN a TO a2;
                 ALTER TABLE c_inh NO INHERIT p_inh;
                 ALTER TABLE c_inh DROP COLUMN a2;",
                &mut st,
            )
            .unwrap();
        assert!(
            v.iter().any(|viol| {
                viol.rule_id == "chain-conflict" && viol.reason.contains("dependent objects")
            }),
            "detached descendant policy_columns should be renamed to a2 so DROP COLUMN a2 conflicts on dependent objects, got: {v:?}"
        );

        // #6: Named ADD CONSTRAINT ... NOT NULL (NOT VALID and validated) registers ConstraintOnRelation
        // so DROP CONSTRAINT clears is_nullable back to true.
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE t_nn (label text);
                 ALTER TABLE t_nn ADD CONSTRAINT nn_label NOT NULL label NOT VALID;
                 ALTER TABLE t_nn DROP CONSTRAINT nn_label;",
                &mut st,
            )
            .unwrap();
        assert!(
            !v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "named NOT NULL NOT VALID + DROP CONSTRAINT should succeed, got: {v:?}"
        );
        let rel_nn = match st.local.relations.get(&ObjectId::new("public", "t_nn")) {
            Some(RelationOverlay::Present(r)) => r,
            other => panic!("expected t_nn present, got {other:?}"),
        };
        assert!(
            rel_nn
                .columns
                .iter()
                .find(|c| c.name == "label")
                .unwrap()
                .is_nullable,
            "DROP CONSTRAINT nn_label should restore label.is_nullable = true"
        );

        // #7: ALTER TABLE ONLY on childless partitioned table succeeds in PostgreSQL.
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE ev_empty (id int, dt date) PARTITION BY RANGE (dt);
                 ALTER TABLE ONLY ev_empty ADD CONSTRAINT chk_pos CHECK (id > 0);",
                &mut st,
            )
            .unwrap();
        assert!(
            !v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "ALTER TABLE ONLY ADD CHECK on childless partitioned table should succeed, got: {v:?}"
        );

        // #8 & #9: USING identity cast with CAST(... AS ...), (col)::ty, and quoted case sensitivity.
        let mut cache = DbCache::new();
        let mut t_cast = RelationState::new(
            ObjectId::new("public", "t_cast"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        t_cast.estimated_rows = Some(500_000);
        t_cast.columns = vec![
            Column::migration_created(
                "payload".to_string(),
                Some("varchar(10)".to_string()),
                true,
                None,
            ),
            Column::migration_created(
                "Payload".to_string(),
                Some("varchar(10)".to_string()),
                true,
                None,
            ),
        ];
        cache.relations.insert(t_cast.id.clone(), t_cast);
        let mut st = AnalysisState::new(cache.clone());
        let v_cast = engine
            .analyze(
                "ALTER TABLE t_cast ALTER COLUMN payload TYPE text USING CAST(payload AS text);",
                &mut st,
            )
            .unwrap();
        assert!(
            !v_cast
                .iter()
                .any(|viol| viol.rule_id == "type-change-rewrite"),
            "USING CAST(payload AS text) should be recognized as identity cast, got: {v_cast:?}"
        );
        let mut st_paren = AnalysisState::new(cache.clone());
        let v_paren = engine
            .analyze(
                "ALTER TABLE t_cast ALTER COLUMN payload TYPE text USING (payload)::text;",
                &mut st_paren,
            )
            .unwrap();
        assert!(
            !v_paren
                .iter()
                .any(|viol| viol.rule_id == "type-change-rewrite"),
            "USING (payload)::text should be recognized as identity cast, got: {v_paren:?}"
        );
        let mut st_case_bad = AnalysisState::new(cache.clone());
        let v_case_bad = engine
            .analyze(
                r#"ALTER TABLE t_cast ALTER COLUMN "Payload" TYPE text USING payload;"#,
                &mut st_case_bad,
            )
            .unwrap();
        assert!(
            v_case_bad
                .iter()
                .any(|viol| viol.rule_id == "type-change-rewrite"),
            "USING payload on quoted \"Payload\" column must NOT be treated as identity cast"
        );
        let mut st_case_ok = AnalysisState::new(cache);
        let v_case_ok = engine
            .analyze(
                r#"ALTER TABLE t_cast ALTER COLUMN "Payload" TYPE text USING "Payload"::text;"#,
                &mut st_case_ok,
            )
            .unwrap();
        assert!(
            !v_case_ok
                .iter()
                .any(|viol| viol.rule_id == "type-change-rewrite"),
            "USING \"Payload\"::text on quoted \"Payload\" column should be identity cast, got: {v_case_ok:?}"
        );

        // #10, #11, #12, #16: CREATE SCHEMA ordering, explicit qualifier check, search_path, and AUTHORIZATION role.
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE ROLE app;
                 CREATE SCHEMA s AUTHORIZATION app
                     CREATE INDEX ix ON t (id)
                     CREATE TABLE t (id int)
                     CREATE VIEW v AS SELECT id FROM t;",
                &mut st,
            )
            .unwrap();
        let v_after = engine
            .analyze("CREATE TABLE public.after_s (id int);", &mut st)
            .unwrap();
        assert!(
            !v_after.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "subsequent CREATE TABLE after CREATE SCHEMA AUTHORIZATION should succeed, got: {v_after:?}"
        );
        assert!(
            !v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "CREATE SCHEMA with reordered elements + view referencing t should succeed, got: {v:?}"
        );
        let rel_st = match st.local.relations.get(&ObjectId::new("s", "t")) {
            Some(RelationOverlay::Present(r)) => r,
            other => panic!("expected s.t present, got {other:?}"),
        };
        assert_eq!(
            rel_st.owner.name, "app",
            "s.t must be owned by AUTHORIZATION role 'app'"
        );
        let rel_after = match st.local.relations.get(&ObjectId::new("public", "after_s")) {
            Some(RelationOverlay::Present(r)) => r,
            other => panic!("expected public.after_s present, got {other:?}"),
        };
        assert_eq!(
            rel_after.owner.name, "postgres",
            "caller role must be restored after CREATE SCHEMA AUTHORIZATION"
        );

        let mut st_bad_qual = setup_state();
        let v_bad_qual = engine
            .analyze(
                "CREATE SCHEMA s_bad CREATE TABLE public.t_wrong (id int);",
                &mut st_bad_qual,
            )
            .unwrap();
        assert!(
            v_bad_qual
                .iter()
                .any(|viol| viol.rule_id == "chain-conflict"),
            "mismatched explicit schema qualifier inside CREATE SCHEMA must conflict"
        );

        // #13, #14, #15: Version gates for COPY ON_ERROR, RETURNING OLD/NEW, and transaction-abort propagation.
        let mut cache_pg16 = DbCache::new();
        cache_pg16.pg_version_num = Some(160_000);
        let mut st16 = AnalysisState::new(cache_pg16.clone());
        let v_copy_ok = engine
            .analyze(
                "CREATE TABLE t_cp (a text);
                 COPY t_cp FROM '/tmp/x' WITH (NULL 'ON_ERROR');",
                &mut st16,
            )
            .unwrap();
        assert!(
            !v_copy_ok
                .iter()
                .any(|viol| viol.rule_id == "chain-conflict"),
            "COPY WITH (NULL 'ON_ERROR') must not false-positive on PG 16, got: {v_copy_ok:?}"
        );
        let mut st16_tx = AnalysisState::new(cache_pg16);
        let v_tx_abort = engine
            .analyze(
                "CREATE TABLE t_cp2 (a text);
                 BEGIN;
                 COPY t_cp2 FROM '/tmp/x' WITH (ON_ERROR ignore);
                 CREATE TABLE should_not_exist (id int);
                 COMMIT;",
                &mut st16_tx,
            )
            .unwrap();
        assert!(
            v_tx_abort
                .iter()
                .any(|viol| viol.rule_id == "chain-conflict"),
            "COPY ON_ERROR on PG 16 must conflict"
        );
        assert!(
            !st16_tx
                .local
                .relations
                .contains_key(&ObjectId::new("public", "should_not_exist")),
            "version conflict inside BEGIN..COMMIT must abort transaction so subsequent DDL does not apply"
        );

        let mut cache_pg17 = DbCache::new();
        cache_pg17.pg_version_num = Some(170_000);
        let mut st17 = AnalysisState::new(cache_pg17);
        let v_ret_ok = engine
            .analyze(
                "CREATE TABLE t_ret (id int);
                 UPDATE t_ret SET id = 2 RETURNING ' old.id';
                 UPDATE t_ret AS old SET id = 3 RETURNING old.id;",
                &mut st17,
            )
            .unwrap();
        assert!(
            !v_ret_ok.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "string literal ' old.id' and alias `AS old` must not trigger PG 18 RETURNING OLD gate, got: {v_ret_ok:?}"
        );
        let v_ret_bad = engine
            .analyze("UPDATE t_ret SET id = 4 RETURNING old.id;", &mut st17)
            .unwrap();
        assert!(
            v_ret_bad
                .iter()
                .any(|viol| viol.rule_id == "chain-conflict"),
            "RETURNING old.id on PG 17 without alias `old` must conflict"
        );

        // #17: Quoted mixed-case constrained domains must not be folded case-insensitively.
        let mut cache_dom = DbCache::new();
        let mut t_dom = RelationState::new(
            ObjectId::new("public", "t_dom"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        t_dom.estimated_rows = Some(500_000);
        t_dom.columns = vec![Column::migration_created(
            "val".to_string(),
            Some(r#"public."Positive""#.to_string()),
            true,
            None,
        )];
        cache_dom.relations.insert(t_dom.id.clone(), t_dom);
        let mut st_dom = AnalysisState::new(cache_dom);
        let v_dom = engine
            .analyze(
                r#"CREATE DOMAIN public."Positive" AS int CHECK (VALUE > 0);
                   CREATE DOMAIN public."positive" AS int CHECK (VALUE > 10);
                   ALTER TABLE public.t_dom ALTER COLUMN val TYPE public."positive";"#,
                &mut st_dom,
            )
            .unwrap();
        assert!(
            v_dom
                .iter()
                .any(|viol| viol.rule_id == "type-change-rewrite"),
            "altering between distinct quoted domains \"Positive\" and \"positive\" must trigger type-change-rewrite, got: {v_dom:?}"
        );

        // #18: NOT (id < 10) is sargable (PG normalizes to id >= 10), while NOT (id = 10) is not.
        let mut st_dml = setup_state();
        let v_dml = engine
            .analyze(
                "CREATE TABLE big_t (id int PRIMARY KEY, v int);",
                &mut st_dml,
            )
            .unwrap();
        assert!(!v_dml.iter().any(|viol| viol.rule_id == "chain-conflict"));
        if let Some(RelationOverlay::Present(r)) = st_dml
            .local
            .relations
            .get_mut(&ObjectId::new("public", "big_t"))
        {
            r.generation = 0;
            r.estimated_rows = Some(500_000);
        }
        let v_sarg = engine
            .analyze("UPDATE big_t SET v = 1 WHERE NOT (id < 10);", &mut st_dml)
            .unwrap();
        assert!(
            !v_sarg
                .iter()
                .any(|viol| viol.rule_id == "unindexed-dml-scan"),
            "NOT (id < 10) on indexed id should be sargable, got: {v_sarg:?}"
        );
        let v_nonsarg = engine
            .analyze("UPDATE big_t SET v = 1 WHERE NOT (id = 10);", &mut st_dml)
            .unwrap();
        assert!(
            v_nonsarg
                .iter()
                .any(|viol| viol.rule_id == "unindexed-dml-scan"),
            "NOT (id = 10) on indexed id must still trigger unindexed-dml-scan"
        );
    }

    #[test]
    fn cascade_generated_column_policy_and_state_invariants() {
        use crate::_internal::ast::identifiers::ObjectId;
        use crate::_internal::db::cache::DbCache;
        use crate::_internal::model::column::Column;
        use crate::_internal::model::relation::{
            Persistence, RelationKind, RelationOverlay, RelationState,
        };

        let engine = setup_engine();

        // Round-2 #3: DROP COLUMN ... CASCADE removes policies referencing cascade-dropped generated columns.
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE t_gen (a int, g int GENERATED ALWAYS AS (a + 1) STORED);
                 CREATE POLICY p_gen ON t_gen FOR SELECT USING (g > 0);
                 ALTER TABLE t_gen DROP COLUMN a CASCADE;
                 CREATE POLICY p_gen ON t_gen FOR SELECT USING (true);",
                &mut st,
            )
            .unwrap();
        assert!(
            !v.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "recreating policy p_gen after DROP COLUMN a CASCADE should succeed, got: {v:?}"
        );

        // Round-2 #4 & #5: Duplicate explicit NOT NULL constraint name conflicts; unnamed avoids collision.
        let mut st = setup_state();
        let v_dup = engine
            .analyze(
                "CREATE TABLE t_nn_dup (id int, label text, CONSTRAINT guard CHECK (id > 0));
                 ALTER TABLE t_nn_dup ADD CONSTRAINT guard NOT NULL label NOT VALID;",
                &mut st,
            )
            .unwrap();
        assert!(
            v_dup.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "duplicate named ADD CONSTRAINT ... NOT NULL must conflict, got: {v_dup:?}"
        );
        let mut st_auto = setup_state();
        let v_auto = engine
            .analyze(
                "CREATE TABLE t_nn_auto (id int, label text, CONSTRAINT t_nn_auto_label_not_null CHECK (id > 0));
                 ALTER TABLE t_nn_auto ADD NOT NULL label NOT VALID;
                 ALTER TABLE t_nn_auto DROP CONSTRAINT t_nn_auto_label_not_null;",
                &mut st_auto,
            )
            .unwrap();
        assert!(
            !v_auto.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "unnamed ADD NOT NULL should avoid colliding with existing CHECK name, got: {v_auto:?}"
        );
        let rel_auto = match st_auto
            .local
            .relations
            .get(&ObjectId::new("public", "t_nn_auto"))
        {
            Some(RelationOverlay::Present(r)) => r,
            other => panic!("expected t_nn_auto present, got {other:?}"),
        };
        assert!(
            !rel_auto
                .columns
                .iter()
                .find(|c| c.name == "label")
                .unwrap()
                .is_nullable,
            "PG18 NOT VALID NOT NULL sets attnotnull immediately while remaining unvalidated"
        );
        assert!(
            st_auto.local.constraints.iter().any(|((tbl, name), c)| tbl
                == &ObjectId::new("public", "t_nn_auto")
                && name != "t_nn_auto_label_not_null"
                && c.kind == crate::_internal::model::constraint::ConstraintKind::NotNull
                && !c.validated),
            "dropping the CHECK constraint must not remove the collision-avoided NOT NULL constraint"
        );

        // Round-2 #6: Quote-aware type identity in USING CAST(c AS public."d") vs TYPE public."D".
        let mut cache_q = DbCache::new();
        let mut t_q = RelationState::new(
            ObjectId::new("public", "t_q"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        t_q.columns = vec![Column::migration_created(
            "c".to_string(),
            Some(r#"public."D""#.to_string()),
            true,
            None,
        )];
        cache_q.relations.insert(t_q.id.clone(), t_q);
        let mut st_q = AnalysisState::new(cache_q);
        let v_q = engine
            .analyze(
                r#"CREATE DOMAIN public."D" AS text;
                   CREATE DOMAIN public."d" AS text CHECK (length(VALUE) > 0);
                   ALTER TABLE public.t_q ALTER COLUMN c TYPE public."D" USING CAST(c AS public."d");"#,
                &mut st_q,
            )
            .unwrap();
        assert!(
            v_q.iter().any(|viol| viol.rule_id == "type-change-rewrite"),
            "USING CAST(c AS public.\"d\") must not be treated as identity cast for public.\"D\", got: {v_q:?}"
        );

        // Round-2 #7: Disallowed embedded CREATE SCHEMA element (e.g. CREATE COLLATION) conflicts.
        let mut st_col = setup_state();
        let v_col = engine
            .analyze(
                r#"CREATE SCHEMA s_col CREATE COLLATION c_col FROM "C";"#,
                &mut st_col,
            )
            .unwrap();
        assert!(
            v_col.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "CREATE COLLATION inside CREATE SCHEMA must conflict, got: {v_col:?}"
        );

        // Round-2 #8: Composite column access `RETURNING (old).id` is valid on PG 17.
        let mut cache_17 = DbCache::new();
        cache_17.pg_version_num = Some(170_000);
        let mut st_17 = AnalysisState::new(cache_17);
        let v_comp = engine
            .analyze(
                "CREATE TYPE pair_t AS (id int);
                 CREATE TABLE t_comp (n int, old pair_t);
                 UPDATE t_comp SET n = 1 RETURNING (old).id;",
                &mut st_17,
            )
            .unwrap();
        assert!(
            !v_comp.iter().any(|viol| viol.rule_id == "chain-conflict"),
            "RETURNING (old).id composite access must not trigger PG 18 RETURNING OLD gate, got: {v_comp:?}"
        );

        // Round-2 #10: Unresolved CREATE SCHEMA must not apply embedded elements as caller.
        let mut cache_scoped = DbCache::new();
        let mut t_pub = RelationState::new(
            ObjectId::new("public", "t_pub"),
            ObjectId::new("public", "postgres"),
            0,
            Some(10),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        t_pub.columns = vec![Column::migration_created(
            "id".to_string(),
            Some("int".to_string()),
            true,
            None,
        )];
        cache_scoped.relations.insert(t_pub.id.clone(), t_pub);
        let mut st_scoped = AnalysisState::new(cache_scoped);
        st_scoped.baseline_schemas = Some(["public".to_string()].into_iter().collect());
        let v_scoped = engine
            .analyze(
                "CREATE ROLE app;
                 CREATE SCHEMA s_unscoped AUTHORIZATION app GRANT SELECT ON public.t_pub TO PUBLIC;",
                &mut st_scoped,
            )
            .unwrap();
        assert!(
            !v_scoped
                .iter()
                .any(|viol| viol.rule_id == "overbroad-grant"),
            "embedded GRANT must not execute when outer CREATE SCHEMA is unresolved, got: {v_scoped:?}"
        );

        // Round-2 #11: Captured column type_id prevents search_path shadowing from suppressing rewrite.
        let mut cache_sp = DbCache::new();
        for s in ["public", "other"] {
            cache_sp.schemas.insert(
                s.to_string(),
                crate::_internal::model::schema::SchemaState {
                    name: s.to_string(),
                    owner: ObjectId::new("", "postgres"),
                    generation: 0,
                },
            );
        }
        let mut t_sp = RelationState::new(
            ObjectId::new("public", "t_sp"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        t_sp.columns = vec![Column::migration_created(
            "val".to_string(),
            Some("int".to_string()),
            true,
            None,
        )];
        cache_sp.relations.insert(t_sp.id.clone(), t_sp);
        let mut st_sp = AnalysisState::new(cache_sp);
        let v_sp = engine
            .analyze(
                "CREATE DOMAIN public.d AS int;
                 CREATE DOMAIN other.d AS int CHECK (VALUE > 0);
                 SET search_path = public;
                 ALTER TABLE public.t_sp ALTER COLUMN val TYPE d;
                 SET search_path = other, public;
                 ALTER TABLE public.t_sp ALTER COLUMN val TYPE d;",
                &mut st_sp,
            )
            .unwrap();
        assert!(
            v_sp.iter()
                .any(|viol| viol.rule_id == "type-change-rewrite"),
            "changing from public.d to other.d after SET search_path must trigger type-change-rewrite, got: {v_sp:?}"
        );
    }
}
