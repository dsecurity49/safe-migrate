use super::*;
use safe_migrate::_internal::db::cache::IndexCache;
use safe_migrate::_internal::model::column::ColumnStatsCache;
use safe_migrate::_internal::model::index::{IndexDefinition, IndexKey};

fn build_events_cache() -> (safe_migrate::_internal::db::cache::DbCache, ObjectId) {
    let mut cache = synced_cache();
    let events_id = ObjectId::new("public", "events");
    let mut rel = RelationState::new(
        events_id.clone(),
        ObjectId::new("", "postgres"),
        0,
        Some(1_000_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns_complete = true;
    rel.columns.push(Column::migration_created(
        "id".to_string(),
        Some("bigint".to_string()),
        false,
        None,
    ));
    rel.columns.push(Column::migration_created(
        "user_id".to_string(),
        Some("bigint".to_string()),
        false,
        None,
    ));
    rel.columns.push(Column::migration_created(
        "status".to_string(),
        Some("text".to_string()),
        false,
        None,
    ));
    rel.columns.push(Column::migration_created(
        "active".to_string(),
        Some("boolean".to_string()),
        false,
        None,
    ));
    rel.columns.push(Column::migration_created(
        "deleted_at".to_string(),
        Some("timestamptz".to_string()),
        true,
        None,
    ));
    rel.columns.push(Column::migration_created(
        "priority".to_string(),
        Some("integer".to_string()),
        false,
        None,
    ));
    rel.column_stats.insert(
        "id".to_string(),
        ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(-1.0),
            most_common_vals: Vec::new(),
            most_common_freqs: Vec::new(),
            histogram_bounds: vec![
                "1".to_string(),
                "250000".to_string(),
                "500000".to_string(),
                "750000".to_string(),
                "1000000".to_string(),
            ],
        },
    );
    rel.column_stats.insert(
        "active".to_string(),
        ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(2.0),
            most_common_vals: vec!["t".to_string(), "f".to_string()],
            most_common_freqs: vec![0.99, 0.01],
            histogram_bounds: Vec::new(),
        },
    );
    rel.column_stats.insert(
        "deleted_at".to_string(),
        ColumnStatsCache {
            null_frac: Some(0.99),
            n_distinct: Some(1000.0),
            most_common_vals: Vec::new(),
            most_common_freqs: Vec::new(),
            histogram_bounds: Vec::new(),
        },
    );
    rel.column_stats.insert(
        "priority".to_string(),
        ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(3.0),
            most_common_vals: vec!["1".to_string(), "2".to_string(), "3".to_string()],
            most_common_freqs: vec![0.5, 0.3, 0.2],
            histogram_bounds: Vec::new(),
        },
    );
    cache.insert_baseline(events_id.clone(), rel);
    cache.indexes.push(IndexCache {
        index_id: ObjectId::new("public", "events_pkey"),
        table_id: events_id.clone(),
        definition: IndexDefinition::new(vec![IndexKey::column("id")]),
        dependency_columns: vec!["id".to_string()],
        dependency_columns_known: true,
        is_immediate: true,
    });
    cache.indexes.push(IndexCache {
        index_id: ObjectId::new("public", "events_user_idx"),
        table_id: events_id.clone(),
        definition: IndexDefinition::new(vec![IndexKey::column("user_id")]),
        dependency_columns: vec!["user_id".to_string()],
        dependency_columns_known: true,
        is_immediate: true,
    });
    cache.capability_bits |= safe_migrate::_internal::db::cache::CAPABILITY_COLUMN_STATS;
    (cache, events_id)
}

#[test]
fn and_range_bounds_merge_selectivity_for_batched_pk_updates() {
    let engine = setup_engine();
    let (cache, _) = build_events_cache();
    let mut state = AnalysisState::new(cache);

    let violations = engine
        .analyze(
            "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             UPDATE events SET status = 'done' WHERE id >= 500000 AND id < 501000;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "unbounded-dml"),
        "batched PK range (1,000 rows) must not fire unbounded-dml: {violations:#?}"
    );
}

#[test]
fn is_null_and_boolean_mcv_selectivity_flag_wide_updates() {
    let engine = setup_engine();
    let (cache, _) = build_events_cache();

    let mut state1 = AnalysisState::new(cache.clone());
    let v_null = engine
        .analyze(
            "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             UPDATE events SET status = 'archived' WHERE deleted_at IS NULL;",
            &mut state1,
        )
        .unwrap();
    assert!(
        v_null
            .iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "WHERE deleted_at IS NULL with 99% null_frac must fire Tier1 unbounded-dml: {v_null:#?}"
    );

    let mut state2 = AnalysisState::new(cache);
    let v_bool = engine
        .analyze(
            "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             UPDATE events SET status = 'archived' WHERE active = true;",
            &mut state2,
        )
        .unwrap();
    assert!(
        v_bool
            .iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "WHERE active = true matching 99% MCV ('t') must fire Tier1 unbounded-dml: {v_bool:#?}"
    );
}

#[test]
fn mcv_only_range_not_between_and_symmetric_between_flag_wide_dml() {
    let engine = setup_engine();
    let (cache, _) = build_events_cache();

    for sql in [
        "UPDATE events SET status = 'x' WHERE priority >= 1;",
        "DELETE FROM events WHERE id NOT BETWEEN 1 AND 10;",
        "DELETE FROM events WHERE id BETWEEN SYMMETRIC 1000000 AND 1;",
    ] {
        let mut state = AnalysisState::new(cache.clone());
        let v = engine
            .analyze(
                &format!("SET lock_timeout = '5s'; SET statement_timeout = '30s'; {sql}"),
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "unbounded-dml" && x.tier == ViolationTier::Tier1),
            "wide predicate `{sql}` must fire Tier1 unbounded-dml: {v:#?}"
        );
    }
}

#[test]
fn delete_using_handles_uppercase_alias_schema_qualifier_and_table_name_collision() {
    let engine = setup_engine();
    let (mut cache, _) = build_events_cache();
    for tbl in ["users", "status"] {
        let tid = ObjectId::new("public", tbl);
        let mut r = RelationState::new(
            tid.clone(),
            ObjectId::new("", "postgres"),
            0,
            Some(50),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        r.columns_complete = true;
        r.columns.push(Column::migration_created(
            "id".to_string(),
            Some("bigint".to_string()),
            false,
            None,
        ));
        r.columns.push(Column::migration_created(
            "user_id".to_string(),
            Some("bigint".to_string()),
            false,
            None,
        ));
        cache.insert_baseline(tid, r);
    }

    for sql in [
        "DELETE FROM events AS E USING users u WHERE E.user_id = u.id;",
        "DELETE FROM public.events USING users u WHERE public.events.user_id = u.id;",
        "DELETE FROM events e USING status WHERE e.user_id = status.user_id;",
    ] {
        let mut state = AnalysisState::new(cache.clone());
        let v = engine
            .analyze(
                &format!("SET lock_timeout = '5s'; SET statement_timeout = '30s'; {sql}"),
                &mut state,
            )
            .unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "unindexed-dml-scan"),
            "`{sql}` uses indexed events.user_id and must not fire unindexed-dml-scan: {v:#?}"
        );
        assert!(
            !v.iter().any(|x| x.rule_id == "unbounded-dml"),
            "`{sql}` has a target join predicate and must not fire unbounded-dml: {v:#?}"
        );
    }
}

#[test]
fn or_branch_with_non_sargable_indexed_column_flags_unindexed_scan() {
    let engine = setup_engine();
    let (cache, _) = build_events_cache();
    let mut state = AnalysisState::new(cache);

    let v = engine
        .analyze(
            "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             DELETE FROM events WHERE id = 1 OR abs(id) = 2;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "unindexed-dml-scan"),
        "non-sargable OR branch `abs(id) = 2` must fire unindexed-dml-scan: {v:#?}"
    );
}

#[test]
fn insert_select_handles_ctes_aggregates_where_before_limit_and_partitions() {
    let engine = setup_engine();
    let (mut cache, _) = build_events_cache();
    let archive_id = ObjectId::new("public", "archive");
    let mut archive = RelationState::new(
        archive_id.clone(),
        ObjectId::new("", "postgres"),
        0,
        Some(0),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    archive.columns_complete = true;
    archive.columns.push(Column::migration_created(
        "id".to_string(),
        Some("bigint".to_string()),
        false,
        None,
    ));
    cache.insert_baseline(archive_id, archive);

    // Safe cases: single-row aggregate, CTE shadowing with LIMIT, selective WHERE with high LIMIT, parenthesized LIMIT.
    for safe_sql in [
        "INSERT INTO archive (id) SELECT count(*) FROM events;",
        "WITH events AS (SELECT id FROM events LIMIT 10) INSERT INTO archive (id) SELECT id FROM events;",
        "INSERT INTO archive (id) SELECT id FROM events WHERE id = 42 LIMIT 100000;",
        "INSERT INTO archive (id) SELECT id FROM events LIMIT (100);",
    ] {
        let mut state = AnalysisState::new(cache.clone());
        let v = engine
            .analyze(
                &format!("SET lock_timeout = '5s'; SET statement_timeout = '30s'; {safe_sql}"),
                &mut state,
            )
            .unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "unbounded-dml"),
            "`{safe_sql}` must not fire unbounded-dml: {v:#?}"
        );
    }

    // Unsafe case: unbounded CTE wrapping large source table.
    let mut state = AnalysisState::new(cache);
    let v_cte = engine
        .analyze(
            "SET lock_timeout = '5s';
             SET statement_timeout = '30s';
             WITH big AS (SELECT id FROM events)
             INSERT INTO archive (id) SELECT id FROM big;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_cte
            .iter()
            .any(|x| x.rule_id == "unbounded-dml" && x.tier == ViolationTier::Tier1),
        "unbounded CTE over large table must fire Tier1 unbounded-dml: {v_cte:#?}"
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
fn where_between_on_primary_key_is_sargable() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let tid = object_id("public", "events");
    cache.insert_baseline(
        tid.clone(),
        large_table_with_cols(
            "events",
            2_000_000,
            &[("id", "bigint", false), ("status", "text", true)],
        ),
    );
    cache.indexes.push(IndexCache {
        index_id: object_id("public", "events_pkey"),
        table_id: tid,
        definition: IndexDefinition::new(vec![IndexKey::column("id")]),
        dependency_columns: vec!["id".into()],
        dependency_columns_known: true,
        is_immediate: true,
    });
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    let violations = engine
        .analyze(
            "UPDATE events SET status = 'done' WHERE id BETWEEN 1 AND 1000;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "unindexed-dml-scan"),
        "WHERE id BETWEEN 1 AND 1000 on PK must not fire unindexed-dml-scan: {violations:#?}"
    );
}

#[test]
fn delete_using_on_indexed_column_is_sargable() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let events_id = object_id("public", "events");
    let users_id = object_id("public", "users");
    cache.insert_baseline(
        events_id.clone(),
        large_table_with_cols(
            "events",
            2_000_000,
            &[("id", "bigint", false), ("user_id", "bigint", false)],
        ),
    );
    cache.insert_baseline(
        users_id,
        large_table_with_cols(
            "users",
            500,
            &[("id", "bigint", false), ("banned", "boolean", false)],
        ),
    );
    cache.indexes.push(IndexCache {
        index_id: object_id("public", "events_user_idx"),
        table_id: events_id,
        definition: IndexDefinition::new(vec![IndexKey::column("user_id")]),
        dependency_columns: vec!["user_id".into()],
        dependency_columns_known: true,
        is_immediate: true,
    });
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    let violations = engine
        .analyze(
            "DELETE FROM events USING users u WHERE events.user_id = u.id AND u.banned = true;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "unindexed-dml-scan"),
        "DELETE ... USING joining on indexed events.user_id must not fire unindexed-dml-scan: {violations:#?}"
    );
}

#[test]
fn selectivity_flags_wide_indexed_predicates_and_allows_narrow_ranges() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let tid = object_id("public", "events");
    let mut rel = large_table_with_cols(
        "events",
        2_000_000,
        &[("id", "bigint", false), ("status", "text", false)],
    );
    rel.column_stats.insert(
        "id".into(),
        crate::_internal::model::column::ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(-1.0),
            most_common_vals: Vec::new(),
            most_common_freqs: Vec::new(),
            histogram_bounds: vec![
                "1".into(),
                "500000".into(),
                "1000000".into(),
                "1500000".into(),
                "2000000".into(),
            ],
        },
    );
    rel.column_stats.insert(
        "status".into(),
        crate::_internal::model::column::ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(2.0),
            most_common_vals: vec!["active".into(), "archived".into()],
            most_common_freqs: vec![0.95, 0.05],
            histogram_bounds: Vec::new(),
        },
    );
    cache.insert_baseline(tid.clone(), rel);
    cache.indexes.push(IndexCache {
        index_id: object_id("public", "events_pkey"),
        table_id: tid.clone(),
        definition: IndexDefinition::new(vec![IndexKey::column("id")]),
        dependency_columns: vec!["id".into()],
        dependency_columns_known: true,
        is_immediate: true,
    });
    cache.indexes.push(IndexCache {
        index_id: object_id("public", "events_status_idx"),
        table_id: tid,
        definition: IndexDefinition::new(vec![IndexKey::column("status")]),
        dependency_columns: vec!["status".into()],
        dependency_columns_known: true,
        is_immediate: true,
    });
    let mut state = AnalysisState::new(cache.clone());
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    // WHERE id > 0 matches ~2M rows despite PK index -> Tier1 HALT.
    let wide = engine
        .analyze(
            "UPDATE events SET status = 'archived' WHERE id > 0;",
            &mut state,
        )
        .unwrap();
    assert!(
        wide.iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "WHERE id > 0 matching 2M rows must fire Tier1 unbounded-dml: {wide:#?}"
    );

    // Prior UPDATE mutated `status`, so baseline `status` stats must be invalidated.
    let after_mutation = engine
        .analyze("DELETE FROM events WHERE status = 'active';", &mut state)
        .unwrap();
    assert!(
        !after_mutation
            .iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "stale status MCV stats must not fire after prior UPDATE mutated status: {after_mutation:#?}"
    );

    // Fresh baseline: WHERE status = 'active' matches 95% (~1.9M rows) via MCV -> Tier1 HALT.
    let mut state_mcv = AnalysisState::new(cache.clone());
    let _ = engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state_mcv,
        )
        .unwrap();
    let mcv_wide = engine
        .analyze(
            "DELETE FROM events WHERE status = 'active';",
            &mut state_mcv,
        )
        .unwrap();
    assert!(
        mcv_wide
            .iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "WHERE status = 'active' (95% MCV) must fire Tier1 unbounded-dml: {mcv_wide:#?}"
    );

    // Fresh baseline: WHERE id BETWEEN 1 AND 1000 matches ~1000 rows -> SAFE.
    let mut state_narrow = AnalysisState::new(cache);
    let _ = engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state_narrow,
        )
        .unwrap();
    let narrow = engine
        .analyze(
            "UPDATE events SET status = 'archived' WHERE id BETWEEN 1 AND 1000;",
            &mut state_narrow,
        )
        .unwrap();
    assert!(
        !narrow
            .iter()
            .any(|v| v.tier == ViolationTier::Tier1 || v.tier == ViolationTier::Tier2),
        "WHERE id BETWEEN 1 AND 1000 (~0.05% selectivity) must be SAFE: {narrow:#?}"
    );
}

#[test]
fn large_insert_select_halts_while_limited_insert_select_is_safe() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let mut orders = large_table_with_cols("orders", 2_000_000, &[("id", "bigint", false)]);
    orders.columns[0].default_expr_text = Some("nextval('orders_id_seq'::regclass)".into());
    cache.insert_baseline(object_id("public", "orders"), orders);
    cache.insert_baseline(
        object_id("public", "orders_archive"),
        large_table_with_cols("orders_archive", 0, &[("id", "bigint", false)]),
    );
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    // Unbounded INSERT ... SELECT copying 2M rows -> Tier1 HALT.
    let bulk = engine
        .analyze(
            "INSERT INTO orders_archive SELECT id FROM orders;",
            &mut state,
        )
        .unwrap();
    assert!(
        bulk.iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "Bulk INSERT ... SELECT from 2M-row table must fire Tier1 unbounded-dml: {bulk:#?}"
    );

    // INSERT ... SELECT with WHERE id > 0 on sequence column -> Tier1 HALT.
    let wide_where = engine
        .analyze(
            "INSERT INTO orders_archive SELECT id FROM orders WHERE id > 0;",
            &mut state,
        )
        .unwrap();
    assert!(
        wide_where
            .iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "INSERT ... SELECT WHERE id > 0 on sequence column must fire Tier1 unbounded-dml: {wide_where:#?}"
    );

    // Bounded INSERT ... SELECT with LIMIT 500 -> SAFE.
    let limited = engine
        .analyze(
            "INSERT INTO orders_archive SELECT id FROM orders LIMIT 500;",
            &mut state,
        )
        .unwrap();
    assert!(
        !limited.iter().any(|v| v.rule_id == "unbounded-dml"),
        "INSERT ... SELECT with LIMIT 500 must not fire unbounded-dml: {limited:#?}"
    );
}

#[test]
fn partitioned_parent_wide_dml_uses_effective_rows_and_leaf_selectivity() {
    let engine = setup_engine();

    let make_stats = |old_freq: f32, rare_freq: f32| {
        let mut stats = std::collections::BTreeMap::new();
        stats.insert(
            "status".to_string(),
            ColumnStatsCache {
                null_frac: Some(0.0),
                n_distinct: Some(2.0),
                most_common_vals: vec!["old".to_string(), "rare".to_string()],
                most_common_freqs: vec![old_freq, rare_freq],
                histogram_bounds: vec![],
            },
        );
        stats
    };

    let build_state = |parent_has_stats: bool, leaves_have_stats: bool| {
        let mut cache = synced_cache();
        cache.capability_bits |= safe_migrate::_internal::db::cache::CAPABILITY_COLUMN_STATS;
        let parent_id = object_id("public", "events");
        let mut parent = large_table_with_cols(
            "events",
            0,
            &[("id", "bigint", false), ("status", "text", false)],
        );
        parent.partition_type = Some("RANGE".to_string());
        if parent_has_stats {
            parent.column_stats = make_stats(0.5, 0.001);
        }
        cache.insert_baseline(parent_id.clone(), parent);

        for leaf_name in ["events_2025", "events_2026"] {
            let mut leaf = large_table_with_cols(
                leaf_name,
                150_000,
                &[("id", "bigint", false), ("status", "text", false)],
            );
            if leaves_have_stats {
                leaf.column_stats = make_stats(0.5, 0.001);
            }
            cache.insert_baseline(object_id("public", leaf_name), leaf);
        }
        cache.indexes.push(IndexCache {
            index_id: object_id("public", "idx_events_status"),
            table_id: parent_id.clone(),
            definition: IndexDefinition::new(vec![IndexKey::column("status")]),
            dependency_columns: vec!["status".to_string()],
            dependency_columns_known: true,
            is_immediate: true,
        });

        let mut state = AnalysisState::new(cache);
        for leaf_name in ["events_2025", "events_2026"] {
            state.local.graph.add_edge(
                safe_migrate::_internal::analysis::graph::DependencyEdge::new(
                    object_id("public", leaf_name),
                    parent_id.clone(),
                    safe_migrate::_internal::analysis::graph::DependencyKind::PartitionOf,
                ),
            );
        }
        engine
            .analyze(
                "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
                &mut state,
            )
            .unwrap();
        state
    };

    // Case A: Parent has pg_stats but reltuples = 0 (PostgreSQL partitioned parent default).
    {
        let mut s = build_state(true, false);
        let v = engine
            .analyze("DELETE FROM public.events WHERE status = 'old';", &mut s)
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "unbounded-dml" && x.tier == ViolationTier::Tier1),
            "wide DELETE on partitioned parent with parent stats must fire Tier1 unbounded-dml: {v:#?}"
        );
    }

    // Case B: Parent has NO pg_stats, only leaf partitions have pg_stats.
    {
        let mut s = build_state(false, true);
        let v = engine
            .analyze("DELETE FROM public.events WHERE status = 'old';", &mut s)
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "unbounded-dml" && x.tier == ViolationTier::Tier1),
            "wide DELETE on partitioned parent with leaf-only stats must fire Tier1 unbounded-dml: {v:#?}"
        );
    }

    // Case C: Narrow selective DELETE (~300 rows) stays silent.
    {
        let mut s = build_state(false, true);
        let v = engine
            .analyze("DELETE FROM public.events WHERE status = 'rare';", &mut s)
            .unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "unbounded-dml"),
            "narrow selective DELETE on partitioned parent must not fire unbounded-dml: {v:#?}"
        );
    }
}

#[test]
fn insert_select_distinct_with_limit_is_evaluated_and_3col_skip_scan_works() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut src = RelationState::new(
        object_id("public", "src_events"),
        object_id("public", "postgres"),
        0,
        Some(500_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    for col in ["tenant_id", "user_id", "created_at"] {
        src.columns.push(Column::migration_created(
            col.into(),
            Some("bigint".into()),
            false,
            None,
        ));
    }
    src.column_stats.insert(
        "tenant_id".into(),
        ColumnStatsCache {
            n_distinct: Some(10.0),
            ..Default::default()
        },
    );
    let mut dst = RelationState::new(
        object_id("public", "dst_events"),
        object_id("public", "postgres"),
        0,
        Some(0),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    dst.columns.push(Column::migration_created(
        "user_id".into(),
        Some("bigint".into()),
        false,
        None,
    ));
    cache.insert_baseline(object_id("public", "src_events"), src);
    cache.insert_baseline(object_id("public", "dst_events"), dst);

    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "INSERT INTO public.dst_events (user_id) SELECT DISTINCT user_id FROM public.src_events LIMIT 200000;
             CREATE INDEX CONCURRENTLY idx_src_3col ON public.src_events (tenant_id, user_id, created_at);
             UPDATE public.src_events SET created_at = 1 WHERE user_id = 42;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "unbounded-dml"),
        "INSERT ... SELECT DISTINCT ... LIMIT 200000 must still be evaluated by unbounded-dml: {v:#?}"
    );
    assert!(
        !v.iter().any(|x| x.rule_id == "unindexed-dml-scan"),
        "PG 18+ 3-column btree with low-cardinality leading column must support skip scan on 2nd column: {v:#?}"
    );
}

#[test]
fn not_in_with_null_evaluates_to_zero_selectivity() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut cache = synced_cache();
    let mut rel = RelationState::new(
        object_id("public", "orders"),
        object_id("public", "postgres"),
        0,
        Some(500_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns.push(Column::migration_created(
        "status".into(),
        Some("text".into()),
        true,
        None,
    ));
    rel.column_stats.insert(
        "status".into(),
        ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(5.0),
            most_common_vals: vec!["open".into(), "closed".into()],
            most_common_freqs: vec![0.5, 0.5],
            ..Default::default()
        },
    );
    cache.insert_baseline(object_id("public", "orders"), rel);

    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "UPDATE public.orders SET status = 'archived' WHERE status NOT IN ('open', NULL);
             UPDATE public.orders SET status = 'archived' WHERE NOT (status IN ('open', NULL));",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "unbounded-dml"),
        "NOT IN (..., NULL) and NOT (col IN (..., NULL)) match 0 rows in SQL 3VL and must not fire unbounded-dml: {v:#?}"
    );
}

#[test]
fn partitioned_leaf_selectivity_divides_by_covered_rows() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut cache = synced_cache();

    let mut parent = RelationState::new(
        object_id("public", "logs"),
        object_id("public", "postgres"),
        0,
        Some(1_000_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    parent.partition_type = Some("RANGE".into());
    parent.columns.push(Column::migration_created(
        "level".into(),
        Some("text".into()),
        false,
        None,
    ));
    cache.insert_baseline(object_id("public", "logs"), parent);

    let mut leaf = RelationState::new(
        object_id("public", "logs_2025"),
        object_id("public", "postgres"),
        0,
        Some(200_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    leaf.columns.push(Column::migration_created(
        "level".into(),
        Some("text".into()),
        false,
        None,
    ));
    leaf.column_stats.insert(
        "level".into(),
        ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(2.0),
            most_common_vals: vec!["info".into(), "error".into()],
            most_common_freqs: vec![0.9, 0.1],
            ..Default::default()
        },
    );
    cache.insert_baseline(object_id("public", "logs_2025"), leaf);

    let mut state = AnalysisState::new(cache);
    state
        .local
        .graph
        .add_edge(safe_migrate::_internal::analysis::graph::DependencyEdge {
            dependent: object_id("public", "logs_2025"),
            referenced: object_id("public", "logs"),
            kind: safe_migrate::_internal::analysis::graph::DependencyKind::PartitionOf,
        });

    let v = engine
        .analyze("DELETE FROM public.logs WHERE level = 'info';", &mut state)
        .unwrap();
    let dml = v
        .iter()
        .find(|x| x.rule_id == "unbounded-dml")
        .expect("Partitioned DELETE matching 90% of covered leaf rows must trigger unbounded-dml");
    assert!(
        dml.reason.contains("900000"),
        "Expected ~900000 estimated rows (0.90 * 1,000,000) using covered_rows denominator, got: {}",
        dml.reason
    );
}
