mod destructive_rule_tests {
    use crate::common::*;
    use safe_migrate::_internal::analysis::state::AnalysisState;
    use safe_migrate::_internal::ast::identifiers::ObjectId;
    use safe_migrate::_internal::model::column::Column;
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
    use safe_migrate::_internal::report::violations::ViolationTier;

    #[test]
    fn test_rule_drop_view_cascade() {
        let engine = setup_engine();
        let mut state = setup_state();

        engine
            .analyze(
                "CREATE TABLE t(id int); CREATE VIEW v AS SELECT * FROM t;",
                &mut state,
            )
            .unwrap();

        // Drop view with cascade
        let v = engine.analyze("DROP VIEW v CASCADE;", &mut state).unwrap();

        assert!(
            v.iter().any(|v| v.rule_id == "destructive-general-cascade"),
            "DROP VIEW CASCADE should trigger GeneralCascadeRule"
        );
    }

    #[test]
    fn test_rule_drop_database() {
        let engine = setup_engine();
        let mut state = setup_state();

        let v = engine
            .analyze("DROP DATABASE test_db;", &mut state)
            .unwrap();

        assert!(
            v.iter().any(|v| v.rule_id == "drop-database"),
            "DROP DATABASE should trigger DropDatabaseRule"
        );
    }

    #[test]
    fn test_rule_create_table_as_select() {
        let engine = setup_engine();
        let mut state = setup_state();

        let v = engine
            .analyze(
                "CREATE TABLE backup AS SELECT * FROM source_table;",
                &mut state,
            )
            .unwrap();

        assert!(
            v.iter().any(|v| v.rule_id == "create-table-as-select"),
            "CREATE TABLE AS SELECT should trigger CreateTableAsSelectRule"
        );
    }

    #[test]
    fn test_rule_type_change_rewrite_varchar_to_text() {
        let engine = setup_engine();

        let mut cache = crate::common::synced_cache();
        let mut relation = safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        relation.columns.push(Column {
            name: "data".into(),
            data_type: Some("character varying(100)".into()),
            type_id: None,
            is_nullable: false,
            default: None,
            avg_width: None,
            default_expr_text: None,
            type_modifier: Some(104),
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        });
        cache.insert_baseline(object_id("public", "t"), relation);

        let mut state = AnalysisState::new(cache);

        let v = engine
            .analyze("ALTER TABLE t ALTER COLUMN data TYPE text;", &mut state)
            .unwrap();

        assert!(
            !v.iter()
                .any(|violation| violation.rule_id == "type-change-rewrite"),
            "varchar to text must not be reported as a rewrite"
        );
    }

    #[test]
    fn test_rule_type_change_narrow_varchar_unbounded() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        let tid = object_id("public", "t");
        let mut rel = RelationState::new(
            tid.clone(),
            object_id("public", "postgres"),
            0,
            Some(100),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "val".to_string(),
                data_type: Some("varchar".to_string()),
                not_null: false,
                default: None,
            },
        );
        cache.insert_baseline(tid, rel);
        let mut state = AnalysisState::new(cache);

        let v = engine
            .analyze(
                "ALTER TABLE t ALTER COLUMN val TYPE varchar(10);",
                &mut state,
            )
            .unwrap();

        assert!(
            v.iter().any(|viol| viol.rule_id == "type-change-rewrite"
                && viol.reason.contains("lossy narrowing")),
            "Unbounded to bounded varchar change should be flagged as lossy narrowing: {:?}",
            v
        );
    }

    /// Varchar narrowing: 255→50 should be flagged as lossy, 50→255 should not
    #[test]
    fn test_rule_varchar_narrowing_lossy() {
        let engine = setup_engine();

        let mut cache = crate::common::synced_cache();
        let mut rel = safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        // Column with varchar(255): atttypmod = 255 + 4 = 259
        rel.columns.push(Column {
            name: "data".into(),
            data_type: Some("character varying(255)".into()),
            type_id: None,
            is_nullable: true,
            default: None,
            avg_width: None,
            default_expr_text: None,
            type_modifier: Some(259),
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        });
        cache.insert_baseline(object_id("public", "t"), rel);

        let mut state = AnalysisState::new(cache);

        // Already has baseline column with type_modifier=259 (varchar(255))
        // Now try narrowing to varchar(50): atttypmod = 50 + 4 = 54
        let v = engine
            .analyze(
                "ALTER TABLE t ALTER COLUMN data TYPE varchar(50);",
                &mut state,
            )
            .unwrap();

        assert!(
            v.iter()
                .any(|v| v.rule_id == "type-change-rewrite" && v.reason.contains("lossy narrowing")),
            "255→50 should be flagged as lossy VARCHAR narrowing"
        );

        // Now try widening: varchar(50) → varchar(255) should NOT flag as lossy
        let mut cache2 = crate::common::synced_cache();
        let mut rel2 = safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel2.columns.push(Column {
            name: "data".into(),
            data_type: Some("character varying(50)".into()),
            type_id: None,
            is_nullable: true,
            default: None,
            avg_width: None,
            default_expr_text: None,
            type_modifier: Some(54),
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        });
        cache2.insert_baseline(object_id("public", "t"), rel2);
        let mut state2 = AnalysisState::new(cache2);

        let v2 = engine
            .analyze(
                "ALTER TABLE t ALTER COLUMN data TYPE varchar(255);",
                &mut state2,
            )
            .unwrap();

        // Should NOT be flagged as a rewrite
        assert!(
            !v2.iter().any(|v| v.rule_id == "type-change-rewrite"),
            "50→255 should be safe and NOT trigger type-change-rewrite: {:?}",
            v2
        );
    }

    /// text -> varchar(n) is a narrowing change and should be flagged
    #[test]
    fn test_rule_text_to_varchar_narrowing() {
        let engine = setup_engine();

        let mut cache = crate::common::synced_cache();
        let mut rel = safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel.columns.push(Column {
            name: "data".into(),
            data_type: Some("text".into()),
            type_id: None,
            is_nullable: true,
            default: None,
            avg_width: None,
            default_expr_text: None,
            type_modifier: None, // text has no modifier
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        });
        cache.insert_baseline(object_id("public", "t"), rel);

        let mut state = AnalysisState::new(cache);

        let v = engine
            .analyze(
                "ALTER TABLE t ALTER COLUMN data TYPE varchar(50);",
                &mut state,
            )
            .unwrap();

        assert!(
            v.iter()
                .any(|v| v.rule_id == "type-change-rewrite" && v.reason.contains("lossy narrowing")),
            "text->varchar(50) should be flagged as lossy narrowing: {:?}",
            v
        );
    }

    /// `character(n)` -> `character(m)` is not metadata-only: `bpchar`'s length
    /// coercion has no support function, so PostgreSQL rewrites the table even
    /// when the length grows (verified live on 18.6).
    #[test]
    fn test_rule_bpchar_length_change_rewrites() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        let mut rel = safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel.columns.push(Column {
            name: "data".into(),
            data_type: Some("character(5)".into()),
            type_id: None,
            is_nullable: true,
            default: None,
            avg_width: None,
            default_expr_text: None,
            type_modifier: Some(9),
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        });
        cache.insert_baseline(object_id("public", "t"), rel);
        let mut state = AnalysisState::new(cache);

        let v = engine
            .analyze("ALTER TABLE t ALTER COLUMN data TYPE char(10);", &mut state)
            .unwrap();
        assert!(
            v.iter().any(|v| v.rule_id == "type-change-rewrite"),
            "char(5) -> char(10) rewrites the table: {v:?}"
        );
    }

    /// DriftDetectionRule: DROP TABLE that doesn't exist in baseline → Tier 1
    #[test]
    fn test_rule_drift_detection_drop_missing_table() {
        // Simulate a live DB cache with table "existing_tbl"
        let mut cache = crate::common::synced_cache();
        cache.insert_baseline(
            object_id("public", "existing_tbl"),
            safe_migrate::_internal::model::relation::RelationState::new(
                object_id("public", "existing_tbl"),
                ObjectId::new("public", "postgres"),
                0,
                Some(100),
                RelationKind::Table,
                Persistence::Permanent,
                0,
            ),
        );
        let engine = setup_engine();
        let mut state = AnalysisState::new(cache);

        // DROP TABLE that is NOT in baseline
        let v = engine
            .analyze("DROP TABLE nonexistent_tbl;", &mut state)
            .unwrap();

        assert!(
            v.iter().any(|v| v.rule_id == "schema-drift"),
            "DriftDetectionRule should flag DROP on table not in baseline"
        );
        // The cache is authoritative for this schema. Taint produced by this
        // statement must not downgrade the statement's own drift evidence.
        assert_eq!(
            v.iter().find(|v| v.rule_id == "schema-drift").unwrap().tier,
            ViolationTier::Tier1,
            "An exact baseline proves this missing DROP is production drift"
        );
    }

    /// DriftDetectionRule: ALTER TABLE that doesn't exist in baseline → Tier 1
    #[test]
    fn test_rule_drift_detection_alter_missing_table() {
        let mut cache = crate::common::synced_cache();
        cache.insert_baseline(
            object_id("public", "existing_tbl"),
            safe_migrate::_internal::model::relation::RelationState::new(
                object_id("public", "existing_tbl"),
                ObjectId::new("public", "postgres"),
                0,
                Some(100),
                RelationKind::Table,
                Persistence::Permanent,
                0,
            ),
        );
        let engine = setup_engine();
        let mut state = AnalysisState::new(cache);

        // ALTER TABLE that is NOT in baseline
        let v = engine
            .analyze("ALTER TABLE nonexistent_tbl ADD COLUMN x int;", &mut state)
            .unwrap();

        assert!(
            v.iter().any(|v| v.rule_id == "schema-drift"),
            "DriftDetectionRule should flag ALTER on table not in baseline"
        );
        assert_eq!(
            v.iter().find(|v| v.rule_id == "schema-drift").unwrap().tier,
            ViolationTier::Tier1,
            "Drift should be Tier1"
        );
    }

    #[test]
    fn test_rule_drift_detection_drop_existing_table() {
        let mut cache = crate::common::synced_cache();
        cache.insert_baseline(
            object_id("public", "existing_tbl"),
            safe_migrate::_internal::model::relation::RelationState::new(
                object_id("public", "existing_tbl"),
                ObjectId::new("public", "postgres"),
                0,
                Some(100),
                RelationKind::Table,
                Persistence::Permanent,
                0,
            ),
        );
        let engine = setup_engine();
        let mut state = AnalysisState::new(cache);

        // DROP TABLE that is in baseline should NOT flag schema-drift
        let v = engine
            .analyze("DROP TABLE existing_tbl;", &mut state)
            .unwrap();

        assert!(
            !v.iter().any(|v| v.rule_id == "schema-drift"),
            "DriftDetectionRule should NOT flag DROP on table present in baseline: {:?}",
            v
        );
    }

    #[test]
    fn test_rule_drift_detection_non_table_objects() {
        let engine = setup_engine();
        let mut state = setup_state();

        // 1. DROP INDEX
        let v = engine
            .analyze("DROP INDEX nonexistent_idx;", &mut state)
            .unwrap();
        assert!(
            v.iter()
                .any(|v| v.rule_id == "schema-drift" && v.reason.contains("index"))
        );

        // 2. DROP SEQUENCE
        let v = engine
            .analyze("DROP SEQUENCE nonexistent_seq;", &mut state)
            .unwrap();
        assert!(
            v.iter()
                .any(|v| v.rule_id == "schema-drift" && v.reason.contains("sequence"))
        );

        // 3. ALTER TYPE
        let v = engine
            .analyze("ALTER TYPE nonexistent_type ADD VALUE 'val';", &mut state)
            .unwrap();
        assert!(
            v.iter()
                .any(|v| v.rule_id == "schema-drift" && v.reason.contains("type"))
        );

        // 4. ALTER FUNCTION
        let v = engine
            .analyze("ALTER FUNCTION nonexistent_func() IMMUTABLE;", &mut state)
            .unwrap();
        assert!(
            v.iter()
                .any(|v| v.rule_id == "schema-drift" && v.reason.contains("function"))
        );
    }

    #[test]
    fn test_rule_type_change_rewrite_unsafe_small() {
        let engine = setup_engine();

        let mut cache = crate::common::synced_cache();
        let mut relation = safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        relation.columns.push(Column {
            name: "data".into(),
            data_type: Some("integer".into()),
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
        cache.insert_baseline(object_id("public", "t"), relation);

        let mut state = AnalysisState::new(cache);

        let v = engine
            .analyze("ALTER TABLE t ALTER COLUMN data TYPE text;", &mut state)
            .unwrap();

        assert!(
            v.iter().any(|v| v.rule_id == "type-change-rewrite"),
            "int to text should trigger type-change-rewrite"
        );

        // For very small tables (< tier2_threshold 10,000), it should step down to Tier3
        if let Some(viol) = v.iter().find(|v| v.rule_id == "type-change-rewrite") {
            assert_eq!(
                viol.tier,
                ViolationTier::Tier3,
                "Very small table (< tier2_threshold) unsafe type change should be Tier3"
            );
        }
    }

    #[test]
    fn test_add_column_inline_constraints_and_if_not_exists_skip() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();

        let users_id = object_id("public", "users");
        let mut users = RelationState::new(
            users_id.clone(),
            ObjectId::new("public", "postgres"),
            0,
            Some(1_500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        users.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "id".to_string(),
                data_type: Some("bigint".to_string()),
                not_null: true,
                default: None,
            },
        );
        cache.insert_baseline(users_id.clone(), users);
        cache.constraints.push(
            safe_migrate::_internal::model::constraint::ConstraintState {
                table_id: users_id.clone(),
                name: "users_pkey".to_string(),
                kind: safe_migrate::_internal::model::constraint::ConstraintKind::PrimaryKey,
                validated: true,
                enforced: true,
                definition: None,
                backing_index: Some(object_id("public", "users_pkey")),
            },
        );
        cache
            .constraint_keys
            .push(safe_migrate::_internal::db::cache::ConstraintKeyCache {
                table_id: users_id.clone(),
                constraint_name: "users_pkey".to_string(),
                columns: vec!["id".to_string()],
                is_primary: true,
            });

        let orders_id = object_id("public", "orders");
        let mut orders = RelationState::new(
            orders_id.clone(),
            ObjectId::new("public", "postgres"),
            0,
            Some(2_000_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        orders.apply_column_action(
            &safe_migrate::_internal::model::relation::ColumnAction::Add {
                name: "existing_col".to_string(),
                data_type: Some("bigint".to_string()),
                not_null: false,
                default: None,
            },
        );
        cache.insert_baseline(orders_id, orders);

        let mut state = AnalysisState::new(cache);

        // 1. Inline REFERENCES on ADD COLUMN fires blocking-constraint (Tier 1) and registers FK
        let v_fk = engine
            .analyze(
                "ALTER TABLE orders ADD COLUMN user_id bigint REFERENCES users(id);",
                &mut state,
            )
            .unwrap();
        assert!(
            v_fk.iter()
                .any(|v| v.rule_id == "blocking-constraint" && v.tier == ViolationTier::Tier1),
            "Inline REFERENCES on large table must fire Tier 1 blocking-constraint: {v_fk:?}"
        );

        // 2. Inline CHECK and UNIQUE on ADD COLUMN fire blocking-constraint and blocking-index-constraint
        let v_chk_uq = engine
            .analyze(
                "ALTER TABLE orders ADD COLUMN amount numeric CHECK (amount >= 0), ADD COLUMN code text UNIQUE;",
                &mut state,
            )
            .unwrap();
        assert!(
            v_chk_uq
                .iter()
                .any(|v| v.rule_id == "blocking-constraint" && v.tier == ViolationTier::Tier1),
            "Inline CHECK on large table must fire Tier 1 blocking-constraint: {v_chk_uq:?}"
        );
        assert!(
            v_chk_uq
                .iter()
                .any(|v| v.rule_id == "blocking-index-constraint" && v.tier == ViolationTier::Tier1),
            "Inline UNIQUE on large table must fire Tier 1 blocking-index-constraint: {v_chk_uq:?}"
        );

        // 3. ADD COLUMN IF NOT EXISTS on an already-present column skips subsidiary inline constraints
        let v_skip = engine
            .analyze(
                "ALTER TABLE orders ADD COLUMN IF NOT EXISTS existing_col bigint REFERENCES users(id);",
                &mut state,
            )
            .unwrap();
        assert!(
            !v_skip.iter().any(|v| v.rule_id == "blocking-constraint"),
            "Skipped ADD COLUMN IF NOT EXISTS must not queue inline FK constraint: {v_skip:?}"
        );
    }

    #[test]
    fn test_add_column_not_null_without_default_and_three_tier_thresholds() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();

        for (name, rows) in [
            ("small_tbl", 3_u64),
            ("med_tbl", 25_000),
            ("big_tbl", 500_000),
            ("empty_tbl", 0),
        ] {
            let id = object_id("public", name);
            let mut rel = RelationState::new(
                id.clone(),
                ObjectId::new("public", "postgres"),
                0,
                Some(rows),
                RelationKind::Table,
                Persistence::Permanent,
                0,
            );
            rel.apply_column_action(
                &safe_migrate::_internal::model::relation::ColumnAction::Add {
                    name: "val".to_string(),
                    data_type: Some("integer".to_string()),
                    not_null: true,
                    default: None,
                },
            );
            cache.insert_baseline(id, rel);
        }

        let mut state = AnalysisState::new(cache);

        // 1. VACUUM FULL 3-tier ladder
        let vf_small = engine
            .analyze("VACUUM FULL small_tbl;", &mut state)
            .unwrap();
        assert_eq!(
            vf_small
                .iter()
                .find(|v| v.rule_id == "vacuum-full")
                .map(|v| &v.tier),
            Some(&ViolationTier::Tier3)
        );
        let vf_med = engine.analyze("VACUUM FULL med_tbl;", &mut state).unwrap();
        assert_eq!(
            vf_med
                .iter()
                .find(|v| v.rule_id == "vacuum-full")
                .map(|v| &v.tier),
            Some(&ViolationTier::Tier2)
        );
        let vf_big = engine.analyze("VACUUM FULL big_tbl;", &mut state).unwrap();
        assert_eq!(
            vf_big
                .iter()
                .find(|v| v.rule_id == "vacuum-full")
                .map(|v| &v.tier),
            Some(&ViolationTier::Tier1)
        );

        // 2. ADD COLUMN ... NOT NULL without DEFAULT
        let nn_populated = engine
            .analyze(
                "ALTER TABLE small_tbl ADD COLUMN req text NOT NULL;",
                &mut state,
            )
            .unwrap();
        assert_eq!(
            nn_populated
                .iter()
                .find(|v| v.rule_id == "size-aware-add-column")
                .map(|v| &v.tier),
            Some(&ViolationTier::Tier1),
            "Populated baseline table ADD COLUMN NOT NULL without DEFAULT must be Tier 1: {nn_populated:?}"
        );

        let nn_empty = engine
            .analyze(
                "ALTER TABLE empty_tbl ADD COLUMN req text NOT NULL;",
                &mut state,
            )
            .unwrap();
        assert_eq!(
            nn_empty
                .iter()
                .find(|v| v.rule_id == "size-aware-add-column")
                .map(|v| &v.tier),
            Some(&ViolationTier::Tier2),
            "Empty baseline table ADD COLUMN NOT NULL without DEFAULT must be Tier 2: {nn_empty:?}"
        );

        let nn_new = engine
            .analyze(
                "CREATE TABLE brand_new (id int); ALTER TABLE brand_new ADD COLUMN req text NOT NULL;",
                &mut state,
            )
            .unwrap();
        assert!(
            !nn_new.iter().any(|v| v.rule_id == "size-aware-add-column"),
            "Newly created table in the same migration must not fire size-aware-add-column: {nn_new:?}"
        );

        // 3. Baseline rename and drop warnings
        let rename_col = engine
            .analyze(
                "ALTER TABLE small_tbl RENAME COLUMN val TO val_v2;",
                &mut state,
            )
            .unwrap();
        assert!(
            rename_col
                .iter()
                .any(|v| v.rule_id == "backwards-incompatible-rename"
                    && v.tier == ViolationTier::Tier2),
            "Renaming a baseline column must emit backwards-incompatible-rename: {rename_col:?}"
        );

        let drop_nn = engine
            .analyze(
                "ALTER TABLE med_tbl ALTER COLUMN val DROP NOT NULL;",
                &mut state,
            )
            .unwrap();
        assert!(
            drop_nn
                .iter()
                .any(|v| v.rule_id == "destructive-object-drop" && v.tier == ViolationTier::Tier2),
            "Dropping NOT NULL on a baseline column must emit destructive-object-drop: {drop_nn:?}"
        );
    }

    fn build_dml_state() -> AnalysisState {
        let engine = setup_engine();
        let cache = crate::common::synced_cache();
        let mut state = AnalysisState::new(cache);
        engine
            .analyze(
                "CREATE TABLE users (
                    id int GENERATED ALWAYS AS IDENTITY,
                    email text NOT NULL,
                    status text DEFAULT 'pending',
                    gen_slug text GENERATED ALWAYS AS (lower(email)) STORED
                );",
                &mut state,
            )
            .unwrap();
        if let Some(safe_migrate::_internal::analysis::state::RelationOverlay::Present(rel)) =
            state.local.relations.get_mut(&object_id("public", "users"))
        {
            rel.estimated_rows = Some(2_000_000);
            rel.generation = 0;
        }
        state
    }

    #[test]
    fn deterministic_dml_runtime_checks_catch_postgres_errors() {
        let engine = setup_engine();

        // 1. Missing column on UPDATE / after DROP COLUMN
        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "ALTER TABLE users DROP COLUMN status; UPDATE users SET status = 'active' WHERE id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter().any(|x| {
                x.rule_id == "chain-conflict"
                    && x.reason.contains("column \"status\" of relation")
                    && x.reason.contains("does not exist")
            }),
            "got violations: {v:?}"
        );

        // 2. Generated & GENERATED ALWAYS AS IDENTITY column checks
        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "INSERT INTO users (id, email) VALUES (1, 'a@b.com');",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| {
            x.rule_id == "chain-conflict"
                && x.reason
                    .contains("cannot insert a non-DEFAULT value into column \"id\"")
        }));

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "INSERT INTO users (id, email) OVERRIDING SYSTEM VALUE VALUES (1, 'a@b.com');",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));

        let mut state = build_dml_state();
        let v = engine
            .analyze("UPDATE users SET gen_slug = 'x' WHERE id = 1;", &mut state)
            .unwrap();
        assert!(v.iter().any(|x| {
            x.rule_id == "chain-conflict"
                && x.reason
                    .contains("column \"gen_slug\" can only be updated to DEFAULT")
        }));

        // 3. Unconditional NOT NULL violation on INSERT (omitted required column email) and UPDATE (SET email = NULL)
        let mut state = build_dml_state();
        let v = engine
            .analyze("INSERT INTO users (status) VALUES ('active');", &mut state)
            .unwrap();
        assert!(v.iter().any(|x| {
            x.rule_id == "chain-conflict"
                && x.reason
                    .contains("null value in column \"email\" of relation")
                && x.reason.contains("violates not-null constraint")
        }));

        let mut state = build_dml_state();
        let v = engine
            .analyze("UPDATE users SET email = NULL WHERE id = 1;", &mut state)
            .unwrap();
        assert!(v.iter().any(|x| {
            x.rule_id == "chain-conflict"
                && x.reason
                    .contains("null value in column \"email\" of relation")
                && x.reason.contains("violates not-null constraint")
        }));

        // 4. INSERT ... ON CONFLICT arbiter validation
        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "INSERT INTO users (email) VALUES ('a@b.com') ON CONFLICT (email) DO NOTHING;",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| x.rule_id == "chain-conflict"
            && x.reason.contains(
                "there is no unique or exclusion constraint matching the ON CONFLICT specification"
            )));

        // 5. Logical replication REPLICA IDENTITY enforcement
        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE PUBLICATION pub_all FOR ALL TABLES; UPDATE users SET status = 'ok' WHERE id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| {
            x.rule_id == "chain-conflict"
                && x.reason
                    .contains("because it does not have a replica identity and publishes updates")
        }));
    }

    #[test]
    fn dml_rules_detect_unbounded_unindexed_cascade_and_lock_amplification() {
        let engine = setup_engine();

        // 1. unbounded-dml on 2M row table -> Tier 1
        let mut state = build_dml_state();
        let v = engine
            .analyze("UPDATE users SET status = 'archived';", &mut state)
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "unbounded-dml" && x.tier == ViolationTier::Tier1)
        );

        // 2. unindexed-dml-scan when WHERE filters on unindexed column vs silence when indexed
        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "UPDATE users SET status = 'archived' WHERE email = 'a@b.com';",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "unindexed-dml-scan" && x.tier == ViolationTier::Tier1)
        );

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE INDEX CONCURRENTLY idx_users_email ON users (email); UPDATE users SET status = 'archived' WHERE email = 'a@b.com';",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "unindexed-dml-scan"));

        // 3. unindexed-fk-cascade-scan & cascading-delete-blast-radius
        let mut state = build_dml_state();
        engine
            .analyze(
                "ALTER TABLE users ADD CONSTRAINT users_pkey PRIMARY KEY (id);
                 CREATE TABLE orders (id int PRIMARY KEY, user_id int REFERENCES users(id) ON DELETE CASCADE);",
                &mut state,
            )
            .unwrap();
        if let Some(safe_migrate::_internal::analysis::state::RelationOverlay::Present(orders)) =
            state
                .local
                .relations
                .get_mut(&object_id("public", "orders"))
        {
            orders.estimated_rows = Some(1_500_000);
            orders.generation = 0;
        }
        let v = engine
            .analyze("DELETE FROM users WHERE id = 42;", &mut state)
            .unwrap();
        assert!(v.iter().any(|x| x.rule_id == "unindexed-fk-cascade-scan" && x.tier == ViolationTier::Tier1));
        assert!(v.iter().any(
            |x| x.rule_id == "cascading-delete-blast-radius" && x.tier == ViolationTier::Tier1
        ));

        // 4. dml-after-access-exclusive-lock inside a transaction
        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "BEGIN;
                 ALTER TABLE users ADD COLUMN tag text;
                 UPDATE users SET tag = 'v1' WHERE id = 1;
                 COMMIT;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "dml-after-access-exclusive-lock"
                    && x.tier == ViolationTier::Tier1)
        );
    }

    #[test]
    fn dml_update_from_positional_column_alias_and_derived_subquery() {
        let engine = setup_engine();

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE TABLE s (a text);
                 UPDATE users SET status = k FROM s AS src(k) WHERE users.id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "UPDATE users SET status = k FROM (SELECT 'ok'::text AS k) AS src WHERE users.id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));
    }

    #[test]
    fn dml_insert_select_zero_row_where_false_and_limit_zero() {
        let engine = setup_engine();
        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "INSERT INTO users (status) SELECT 'active' WHERE FALSE;
                 INSERT INTO users (email) SELECT NULL::text LIMIT 0;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));
    }

    #[test]
    fn dml_modifying_cte_triggers_unbounded_dml() {
        let engine = setup_engine();
        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE TABLE flags (done boolean);
                 WITH gone AS (DELETE FROM users) UPDATE flags SET done = true WHERE done = false;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "unbounded-dml" && x.tier == ViolationTier::Tier1)
        );
    }

    #[test]
    fn dml_partial_index_predicate_implication_on_unindexed_scan() {
        let engine = setup_engine();

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE INDEX CONCURRENTLY idx_users_email_active ON users (email) WHERE status = 'active';
                 DELETE FROM users WHERE email = 'a@b.com' AND status = 'archived';",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| x.rule_id == "unindexed-dml-scan"));

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE INDEX CONCURRENTLY idx_users_email_active ON users (email) WHERE status = 'active';
                 DELETE FROM users WHERE email = 'a@b.com' AND status = 'active';",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "unindexed-dml-scan"));
    }

    #[test]
    fn dml_on_conflict_where_false_and_overriding_user_value() {
        let engine = setup_engine();

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "ALTER TABLE users ADD CONSTRAINT users_pkey PRIMARY KEY (id);
                 INSERT INTO users (id, email) OVERRIDING SYSTEM VALUE VALUES (1, 'a@b.com')
                 ON CONFLICT (id) DO UPDATE SET email = NULL WHERE FALSE;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "INSERT INTO users (id, email) OVERRIDING USER VALUE VALUES (NULL, 'a@b.com');",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));
    }

    #[test]
    fn dml_unequal_values_row_widths_without_target_columns_conflict() {
        let engine = setup_engine();
        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE TABLE pair_t (a int, b int);
                 INSERT INTO pair_t VALUES (1), (2, 3);",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| {
            x.rule_id == "chain-conflict"
                && x.reason
                    .contains("VALUES lists must all be the same length")
        }));
    }

    #[test]
    fn dml_multi_hop_on_delete_and_on_update_cascade_fk_index_coverage() {
        let engine = setup_engine();

        let mut state = build_dml_state();
        engine
            .analyze(
                "ALTER TABLE users ADD CONSTRAINT users_pkey PRIMARY KEY (id);
                 CREATE TABLE orders (id int PRIMARY KEY, user_id int REFERENCES users(id) ON DELETE CASCADE);
                 CREATE INDEX idx_orders_user_id ON orders (user_id);
                 CREATE TABLE order_items (id int PRIMARY KEY, order_id int REFERENCES orders(id) ON DELETE CASCADE);",
                &mut state,
            )
            .unwrap();
        if let Some(safe_migrate::_internal::analysis::state::RelationOverlay::Present(items)) =
            state
                .local
                .relations
                .get_mut(&object_id("public", "order_items"))
        {
            items.estimated_rows = Some(50_000);
            items.generation = 0;
        }
        let v = engine
            .analyze(
                "CREATE INDEX idx_order_items_partial ON order_items (order_id) WHERE id > 0;
                 DELETE FROM users WHERE id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| {
            x.rule_id == "unindexed-fk-cascade-scan" && x.object_name.contains("order_items")
        }));
        let v_full = engine
            .analyze(
                "CREATE INDEX idx_order_items_full ON order_items (order_id);
                 DELETE FROM users WHERE id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(!v_full.iter().any(|x| {
            x.rule_id == "unindexed-fk-cascade-scan" && x.object_name.contains("order_items")
        }));

        // Multi-hop ON UPDATE CASCADE with leading expression index on grandchild
        let mut state = build_dml_state();
        engine
            .analyze(
                "ALTER TABLE users ADD CONSTRAINT users_email_key UNIQUE (email);
                 CREATE TABLE orders (id int PRIMARY KEY, user_email text UNIQUE REFERENCES users(email) ON UPDATE CASCADE);
                 CREATE TABLE order_items (id int PRIMARY KEY, label text, user_email text REFERENCES orders(user_email) ON UPDATE CASCADE);
                 CREATE INDEX idx_order_items_expr_first ON order_items (lower(label), user_email);",
                &mut state,
            )
            .unwrap();
        if let Some(safe_migrate::_internal::analysis::state::RelationOverlay::Present(items)) =
            state
                .local
                .relations
                .get_mut(&object_id("public", "order_items"))
        {
            items.estimated_rows = Some(50_000);
            items.generation = 0;
        }
        let v = engine
            .analyze(
                "UPDATE users SET email = 'new@b.com' WHERE email = 'a@b.com';",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| {
            x.rule_id == "unindexed-fk-cascade-scan" && x.object_name.contains("order_items")
        }));
    }

    #[test]
    fn dml_unbounded_and_const_false_predicate_filters() {
        let engine = setup_engine();

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE TABLE one_row (id int);
                 DELETE FROM users USING one_row;",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| x.rule_id == "unbounded-dml"));

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "DELETE FROM users AS dst USING users AS src WHERE src.id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| x.rule_id == "unbounded-dml"));

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "UPDATE users SET status = 'archived' WHERE id = id;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "unbounded-dml" && x.tier == ViolationTier::Tier1)
        );

        let mut state = build_dml_state();
        engine
            .analyze(
                "ALTER TABLE users ADD CONSTRAINT users_pkey PRIMARY KEY (id);
                 CREATE TABLE orders (id int PRIMARY KEY, user_id int REFERENCES users(id) ON DELETE CASCADE);",
                &mut state,
            )
            .unwrap();
        if let Some(safe_migrate::_internal::analysis::state::RelationOverlay::Present(orders)) =
            state
                .local
                .relations
                .get_mut(&object_id("public", "orders"))
        {
            orders.estimated_rows = Some(200_000);
            orders.generation = 0;
        }
        let v = engine
            .analyze("DELETE FROM users WHERE FALSE;", &mut state)
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "unindexed-fk-cascade-scan"));
        assert!(
            !v.iter()
                .any(|x| x.rule_id == "cascading-delete-blast-radius")
        );
    }

    #[test]
    fn dml_after_delete_trigger_ctid_and_replica_identity_full() {
        let engine = setup_engine();

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE FUNCTION trg_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
                 CREATE TRIGGER trg_after_del AFTER DELETE ON users FOR EACH ROW EXECUTE FUNCTION trg_fn();
                 UPDATE users SET email = NULL WHERE id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| x.rule_id == "chain-conflict"));

        let mut state = build_dml_state();
        let v = engine
            .analyze("DELETE FROM users WHERE ctid = '(0,1)';", &mut state)
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE PUBLICATION pub_all FOR ALL TABLES;
                 ALTER TABLE users REPLICA IDENTITY FULL;
                 UPDATE users SET status = 'ok' WHERE id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));
    }

    #[test]
    fn dml_after_access_exclusive_lock_tracks_lock_modes_and_table_renames() {
        let engine = setup_engine();

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "BEGIN;
                 LOCK TABLE users IN ACCESS SHARE MODE;
                 UPDATE users SET status = 'ok' WHERE id = 1;
                 COMMIT;",
                &mut state,
            )
            .unwrap();
        assert!(
            !v.iter()
                .any(|x| x.rule_id == "dml-after-access-exclusive-lock")
        );

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "BEGIN;
                 ALTER TABLE users RENAME TO accounts;
                 UPDATE accounts SET status = 'ok' WHERE id = 1;
                 COMMIT;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "dml-after-access-exclusive-lock")
        );

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "BEGIN;
                 UPDATE users SET status = 'ok' WHERE id = 1;
                 LOCK TABLE users IN ACCESS EXCLUSIVE MODE;
                 COMMIT;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "dml-after-access-exclusive-lock")
        );
    }

    #[test]
    fn add_column_not_null_default_null_domain_default_and_prior_insert() {
        let engine = setup_engine();

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "ALTER TABLE users ADD COLUMN bad_col text NOT NULL DEFAULT NULL;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "size-aware-add-column" && x.tier == ViolationTier::Tier1)
        );

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE DOMAIN non_null_int AS integer DEFAULT 1;
                 ALTER TABLE users ADD COLUMN dom_col non_null_int NOT NULL;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "size-aware-add-column"));

        let mut state = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE fresh_t (id int);
                 INSERT INTO fresh_t VALUES (1);
                 ALTER TABLE fresh_t ADD COLUMN req text NOT NULL;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "size-aware-add-column" && x.tier == ViolationTier::Tier1)
        );
    }

    #[test]
    fn add_column_wide_toast_escalates_tier3_to_tier1() {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        let tid = object_id("public", "wide_small");
        let mut rel = RelationState::new(
            tid.clone(),
            object_id("public", "postgres"),
            0,
            Some(500),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel.columns.push(Column {
            name: "payload".into(),
            data_type: Some("jsonb".into()),
            type_id: None,
            is_nullable: true,
            default: None,
            avg_width: Some(2048),
            default_expr_text: None,
            type_modifier: None,
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        });
        cache.insert_baseline(tid, rel);
        let mut state = AnalysisState::new(cache);
        let v = engine
            .analyze(
                "ALTER TABLE wide_small ADD COLUMN token text DEFAULT random()::text;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "size-aware-add-column" && x.tier == ViolationTier::Tier1)
        );
    }

    #[test]
    fn vacuum_full_multi_target_and_partitioned_parent_sizing() {
        let engine = setup_engine();

        let mut state = build_dml_state();
        let v = engine
            .analyze(
                "CREATE TABLE tiny_t (id int);
                 VACUUM FULL tiny_t, users;",
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "vacuum-full" && x.tier == ViolationTier::Tier1)
        );

        let mut state = setup_state();
        engine
            .analyze(
                "CREATE TABLE part_parent (id int) PARTITION BY RANGE (id);
                 CREATE TABLE part_leaf PARTITION OF part_parent FOR VALUES FROM (1) TO (1000);",
                &mut state,
            )
            .unwrap();
        if let Some(safe_migrate::_internal::analysis::state::RelationOverlay::Present(leaf)) =
            state
                .local
                .relations
                .get_mut(&object_id("public", "part_leaf"))
        {
            leaf.estimated_rows = Some(25_000);
            leaf.generation = 0;
        }
        if let Some(safe_migrate::_internal::analysis::state::RelationOverlay::Present(parent)) =
            state
                .local
                .relations
                .get_mut(&object_id("public", "part_parent"))
        {
            parent.estimated_rows = Some(0);
            parent.generation = 0;
        }
        let v = engine
            .analyze("VACUUM FULL part_parent;", &mut state)
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "vacuum-full" && x.tier == ViolationTier::Tier2)
        );
    }

    #[test]
    fn drop_column_auto_drops_multi_column_check_and_cleans_self_fk() {
        let engine = setup_engine();

        let mut state = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE chk_t (x int, y int, CONSTRAINT chk_xy CHECK (x > y));
                 ALTER TABLE chk_t DROP COLUMN x;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));

        let mut state = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE emp (id int UNIQUE, manager_id int REFERENCES emp(id));
                 ALTER TABLE emp DROP COLUMN id CASCADE;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));
    }

    #[test]
    fn add_column_inline_constraints_order_independent_and_rename_updates_index_predicate() {
        let engine = setup_engine();

        let mut cache = crate::common::synced_cache();
        let tid = object_id("public", "zero_col_t");
        let rel = RelationState::new(
            tid.clone(),
            object_id("public", "postgres"),
            0,
            Some(0),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        cache.insert_baseline(tid, rel);
        let mut state = AnalysisState::new(cache);
        let v = engine
            .analyze(
                "ALTER TABLE zero_col_t
                 ADD COLUMN parent_id int REFERENCES zero_col_t(id),
                 ADD COLUMN id int PRIMARY KEY;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"));

        let mut state = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE items (id int, flag boolean);
                 CREATE INDEX idx_items_flag ON items (id) WHERE flag;
                 ALTER TABLE items RENAME COLUMN flag TO is_active;
                 ALTER TABLE items ALTER COLUMN is_active TYPE integer USING 1;",
                &mut state,
            )
            .unwrap();
        assert!(v.iter().any(|x| x.rule_id == "chain-conflict"));
    }

    use safe_migrate::_internal::db::cache::{CatalogCoverage, DbCache, SchemaCoverage};
    use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
    use safe_migrate::_internal::model::schema::SchemaState;
    use safe_migrate::api::Config;

    /// A synced baseline holding schema `public` and no relations.
    fn synced_empty_baseline() -> DbCache {
        let mut cache = crate::common::synced_cache();
        cache.metadata.schemas = Some(vec!["public".to_string()]);
        cache.coverage = CatalogCoverage {
            schema_scope: SchemaCoverage::from_sync_scope(Some(&["public".to_string()])),
            families: cache.coverage.families.clone(),
        };
        cache.schemas.insert(
            "public".to_string(),
            SchemaState {
                name: "public".to_string(),
                owner: safe_migrate::_internal::ast::identifiers::ObjectId::new(
                    "pg_catalog",
                    "postgres",
                ),
                generation: 0,
            },
        );
        cache
    }

    #[test]
    fn missing_baseline_object_is_reported_as_schema_drift() {
        let engine = SafeMigrateEngine::new(Config::default());
        let mut state = AnalysisState::with_baseline(synced_empty_baseline(), true);
        let violations = engine
            .analyze("ALTER TABLE absent_table ADD COLUMN x int;", &mut state)
            .unwrap();

        let drift = violations
            .iter()
            .find(|violation| violation.rule_id == "schema-drift")
            .expect("a table absent from a synced baseline is schema drift");
        assert!(
            drift.reason.contains("absent_table"),
            "drift must name the missing object: {}",
            drift.reason
        );
    }

    #[test]
    fn unknown_object_is_not_drift_without_a_synced_baseline() {
        // Without a baseline the object is unknown, so drift would be a false alarm.
        let engine = SafeMigrateEngine::new(Config::default());
        let mut state = AnalysisState::with_baseline(crate::common::synced_cache(), false);
        let violations = engine
            .analyze("ALTER TABLE absent_table ADD COLUMN x int;", &mut state)
            .unwrap();

        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "schema-drift"),
            "absence is unknown, so drift must not be claimed"
        );
    }

    #[test]
    fn object_created_earlier_in_the_migration_is_never_drift() {
        let engine = SafeMigrateEngine::new(Config::default());
        let mut state = AnalysisState::with_baseline(synced_empty_baseline(), true);
        let violations = engine
            .analyze(
                "CREATE TABLE fresh_table (id int);
             ALTER TABLE fresh_table ADD COLUMN x int;",
                &mut state,
            )
            .unwrap();

        let drift: Vec<_> = violations
            .iter()
            .filter(|violation| violation.rule_id == "schema-drift")
            .collect();
        assert!(
            drift.is_empty(),
            "a table created in the same migration is present in local state, got: {:?}",
            drift
                .iter()
                .map(|violation| violation.reason.clone())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn alter_sequence_if_exists_does_not_claim_drift_for_an_absent_sequence() {
        let engine = SafeMigrateEngine::new(Config::default());
        let mut state = AnalysisState::with_baseline(synced_empty_baseline(), true);

        let violations = engine
            .analyze(
                "ALTER SEQUENCE IF EXISTS absent_seq MAXVALUE 10;",
                &mut state,
            )
            .unwrap();
        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "schema-drift"),
            "the statement is a no-op, so absence is not drift: {violations:#?}"
        );

        let violations = engine
            .analyze("ALTER SEQUENCE absent_seq MAXVALUE 10;", &mut state)
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|violation| violation.rule_id == "schema-drift"),
            "without IF EXISTS the statement is drift: {violations:#?}"
        );
    }
}

#[test]
fn pg14_18_audit_false_positives_and_version_gates() {
    use crate::_internal::analysis::state::AnalysisState;
    use crate::_internal::engine::engine::SafeMigrateEngine;
    use crate::api::Config;

    let engine = SafeMigrateEngine::new(Config::default());

    let state_for_version = |ver: u32| {
        let mut cache = crate::common::synced_cache();
        cache.pg_version_num = Some(ver);
        AnalysisState::with_baseline(cache, true)
    };

    // FP-1: DROP TABLE on partitioned parent auto-drops attached partitions without CASCADE
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "CREATE TABLE ev (id int) PARTITION BY RANGE (id);
             CREATE TABLE ev_1 PARTITION OF ev FOR VALUES FROM (0) TO (10);
             DROP TABLE ev;",
            &mut s,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "FP-1: {v:?}"
    );

    // FP-2: DROP COLUMN on unreferenced PK column auto-drops PK without CASCADE
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "CREATE TABLE ord (id bigint PRIMARY KEY, note text);
             ALTER TABLE ord DROP COLUMN id;",
            &mut s,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "FP-2: {v:?}"
    );

    // FP-4: LOCK TABLE on a view is valid
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "CREATE TABLE t_v (id int);
             CREATE VIEW v_t AS SELECT id FROM t_v;
             LOCK TABLE v_t IN ACCESS SHARE MODE;",
            &mut s,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "FP-4: {v:?}"
    );

    // FP-5 & FP-6: DROP TRIGGER IF EXISTS and ALTER TABLE IF EXISTS on absent table are NoOp
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "DROP TRIGGER IF EXISTS trg_missing ON no_such_tbl;
             ALTER TABLE IF EXISTS no_such_tbl ADD CONSTRAINT c_x CHECK (a > 0);",
            &mut s,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| matches!(
            x.rule_id,
            "chain-conflict" | "blocking-constraint" | "lock-risk"
        )),
        "FP-5/FP-6: {v:?}"
    );

    // FP-7 & FP-9: UTC timestamp<->timestamptz and timestamp(3)->timestamp(6) are zero-rewrite
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "SET TIME ZONE 'UTC';
             CREATE TABLE ts_t (a timestamp(3), b timestamp);
             ALTER TABLE ts_t ALTER COLUMN a TYPE timestamp(6);
             ALTER TABLE ts_t ALTER COLUMN b TYPE timestamptz;",
            &mut s,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|x| matches!(x.rule_id, "type-change-rewrite" | "opaque-dynamic-sql")),
        "FP-7/FP-9: {v:?}"
    );

    // FP-8: SET ACCESS METHOD heap on heap table does not emit table-rewrite-access-method
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "CREATE TABLE heap_t (id int);
             ALTER TABLE heap_t SET ACCESS METHOD heap;",
            &mut s,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "table-rewrite-access-method"),
        "FP-8: {v:?}"
    );

    // FP-10 & FP-11: PG 18 NOT ENFORCED and ADD CONSTRAINT ... NOT NULL NOT VALID
    let mut s18 = state_for_version(180_000);
    let v18 = engine
        .analyze(
            "CREATE TABLE c_t (id int, bio text, amount int);
             ALTER TABLE c_t ADD CONSTRAINT chk_ne CHECK (amount > 0) NOT ENFORCED;
             ALTER TABLE c_t ADD CONSTRAINT c_t_bio_nn NOT NULL bio NOT VALID;",
            &mut s18,
        )
        .unwrap();
    assert!(
        !v18.iter().any(|x| matches!(
            x.rule_id,
            "chain-conflict" | "blocking-constraint" | "opaque-dynamic-sql"
        )),
        "FP-10/FP-11 PG18: {v18:?}"
    );
    let mut s17 = state_for_version(170_000);
    let v17 = engine
        .analyze(
            "CREATE TABLE c_t (id int, amount int);
             ALTER TABLE c_t ADD CONSTRAINT chk_ne CHECK (amount > 0) NOT ENFORCED;",
            &mut s17,
        )
        .unwrap();
    assert!(
        v17.iter().any(|x| x.rule_id == "chain-conflict"),
        "FP-10 PG17 gate: {v17:?}"
    );

    // FP-13: set_config('lock_timeout', ...) satisfies require-lock-timeout
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "CREATE TABLE t_cfg (id int);
             SELECT set_config('lock_timeout', '2s', false);
             SELECT set_config('statement_timeout', '10s', false);
             ALTER TABLE t_cfg ADD COLUMN x text;",
            &mut s,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|x| matches!(x.rule_id, "require-lock-timeout" | "opaque-dynamic-sql")),
        "FP-13: {v:?}"
    );

    // VER-1..VER-5 version gates
    let mut s14 = state_for_version(140_000);
    let v14 = engine
        .analyze(
            "CREATE TABLE t_nnd (id int, code text UNIQUE NULLS NOT DISTINCT);",
            &mut s14,
        )
        .unwrap();
    assert!(
        v14.iter().any(|x| x.rule_id == "chain-conflict"),
        "VER-1 PG14: {v14:?}"
    );

    let mut s17v = state_for_version(170_000);
    let v17v = engine
        .analyze(
            "CREATE TABLE vg_t (a int, b int GENERATED ALWAYS AS (a + 1) VIRTUAL);",
            &mut s17v,
        )
        .unwrap();
    assert!(
        v17v.iter().any(|x| x.rule_id == "chain-conflict"),
        "VER-3 PG17: {v17v:?}"
    );

    let mut s18u = state_for_version(180_000);
    let v18u = engine
        .analyze(
            "CREATE UNLOGGED TABLE up_t (id int) PARTITION BY RANGE (id);",
            &mut s18u,
        )
        .unwrap();
    assert!(
        v18u.iter().any(|x| x.rule_id == "chain-conflict"),
        "VER-4 PG18: {v18u:?}"
    );

    // FN-H1: CHECK-constrained domain triggers size-aware-add-column rewrite
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "CREATE DOMAIN pos_int AS integer CHECK (VALUE > 0);
             CREATE TABLE dom_t (id int);
             ALTER TABLE dom_t ADD COLUMN score pos_int;",
            &mut s,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "size-aware-add-column"
            && x.reason.contains("CHECK-constrained domain")),
        "FN-H1: {v:?}"
    );

    // FN-H3 & FN-H4: RLS policy safety and REPLICA IDENTITY NOTHING on published table
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "CREATE TABLE rls_t (id int);
             ALTER TABLE rls_t ENABLE ROW LEVEL SECURITY;
             CREATE PUBLICATION pub_rls FOR TABLE rls_t;
             ALTER TABLE rls_t REPLICA IDENTITY NOTHING;",
            &mut s,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "rls-default-deny"),
        "FN-H3: {v:?}"
    );
    assert!(
        v.iter().any(|x| x.rule_id == "destructive-object-drop"
            && x.reason.contains("REPLICA IDENTITY NOTHING")),
        "FN-H4: {v:?}"
    );

    // ERR-1..5, ERR-8, ERR-9, ERR-15, ERR-20
    for (label, sql) in [
        (
            "ERR-1",
            "CREATE TABLE p (id int) PARTITION BY RANGE (id); CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (0) TO (10); CREATE TABLE p2 PARTITION OF p FOR VALUES FROM (5) TO (15);",
        ),
        (
            "ERR-2",
            "CREATE TABLE p (id int) PARTITION BY RANGE (id); CREATE TABLE p1 PARTITION OF p FOR VALUES IN (1);",
        ),
        (
            "ERR-3",
            "CREATE TABLE p (id int) PARTITION BY RANGE (id); CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (10) TO (5);",
        ),
        (
            "ERR-4",
            "CREATE TABLE p (id int) PARTITION BY RANGE (id); CREATE TABLE pd1 PARTITION OF p DEFAULT; CREATE TABLE pd2 PARTITION OF p DEFAULT;",
        ),
        (
            "ERR-5",
            "CREATE TABLE p (id int) PARTITION BY HASH (id); CREATE TABLE p1 PARTITION OF p FOR VALUES WITH (MODULUS 0, REMAINDER 0);",
        ),
        (
            "ERR-8",
            "CREATE TABLE t (bio text); ALTER TABLE t ALTER COLUMN bio TYPE integer;",
        ),
        (
            "ERR-9",
            "CREATE TABLE t (id int); ALTER TABLE t ADD COLUMN bad integer DEFAULT 'not_an_int';",
        ),
        (
            "ERR-15",
            "CREATE TYPE st AS ENUM ('paid'); ALTER TYPE st ADD VALUE 'paid';",
        ),
        ("ERR-20", "CREATE TABLE t (a int NULL NOT NULL);"),
    ] {
        let mut s = state_for_version(180_000);
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "{label} must conflict: {v:?}"
        );
    }

    // FN-M4 & FN-M7: Bare LOCK TABLE, IN SHARE MODE, SUPERUSER/BYPASSRLS, ALTER DEFAULT PRIVILEGES TO PUBLIC
    let mut s = state_for_version(180_000);
    let v = engine
        .analyze(
            "CREATE TABLE l_t (id int);
             LOCK TABLE l_t;
             LOCK TABLE l_t IN SHARE MODE;
             CREATE ROLE bad_super SUPERUSER BYPASSRLS;
             ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO PUBLIC;",
            &mut s,
        )
        .unwrap();
    assert_eq!(
        v.iter().filter(|x| x.rule_id == "table-lock").count(),
        2,
        "FN-M4: {v:?}"
    );
    assert!(
        !v.iter().any(|x| x.rule_id == "opaque-dynamic-sql"),
        "FN-M4 no opaque: {v:?}"
    );
    assert!(
        v.iter().filter(|x| x.rule_id == "overbroad-grant").count() >= 2,
        "FN-M7: {v:?}"
    );
}
