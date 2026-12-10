//! Regression tests for v0.16.0 empirical false positives and blind spots.

use crate::_internal::analysis::graph::{DependencyEdge, DependencyKind};
use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::db::cache::IndexCache;
use crate::_internal::model::column::Column;
use crate::_internal::model::function::{FunctionOverlay, FunctionState, RoutineKind};
use crate::_internal::model::index::{IndexDefinition, IndexKey};
use crate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use crate::_internal::report::violations::ViolationTier;
use crate::common::*;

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
fn fp1_validate_constraint_standalone_is_safe_and_escalated_is_halt() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "orders"),
        large_table_with_cols(
            "orders",
            2_000_000,
            &[("id", "bigint", false), ("amount", "integer", false)],
        ),
    );
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    engine
        .analyze(
            "ALTER TABLE orders ADD CONSTRAINT orders_amount_pos CHECK (amount > 0) NOT VALID;",
            &mut state,
        )
        .unwrap();

    // Standalone VALIDATE CONSTRAINT acquires SHARE UPDATE EXCLUSIVE (non-blocking) -> Tier3 (SAFE).
    let standalone = engine
        .analyze(
            "ALTER TABLE orders VALIDATE CONSTRAINT orders_amount_pos;",
            &mut state,
        )
        .unwrap();
    assert!(
        !standalone
            .iter()
            .any(|v| v.tier == ViolationTier::Tier1 || v.tier == ViolationTier::Tier2),
        "standalone VALIDATE CONSTRAINT must not be HALT or WARN: {standalone:#?}"
    );

    // Escalated VALIDATE CONSTRAINT inside a transaction after an ACCESS EXCLUSIVE lock MUST still HALT.
    engine
        .analyze(
            "ALTER TABLE orders ADD CONSTRAINT orders_amount_max CHECK (amount < 1000000) NOT VALID;",
            &mut state,
        )
        .unwrap();
    let escalated = engine
        .analyze(
            "BEGIN;
             ALTER TABLE orders ADD COLUMN note text;
             ALTER TABLE orders VALIDATE CONSTRAINT orders_amount_max;
             COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        escalated
            .iter()
            .any(|v| v.rule_id == "blocking-constraint" && v.tier == ViolationTier::Tier1),
        "VALIDATE CONSTRAINT escalated by prior ACCESS EXCLUSIVE lock must still HALT: {escalated:#?}"
    );
}

#[test]
fn fp2_where_between_on_primary_key_is_not_unindexed() {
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
fn fp3_delete_using_on_indexed_column_is_not_unindexed() {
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
fn fp4_drop_unused_baseline_function_is_safe() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let fn_id = object_id("public", "legacy_helper()");
    cache.functions.insert(
        fn_id.clone(),
        FunctionState::with_inputs(fn_id, RoutineKind::Function, Vec::new()),
    );
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    let violations = engine
        .analyze("DROP FUNCTION legacy_helper();", &mut state)
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.tier == ViolationTier::Tier1 || v.tier == ViolationTier::Tier2),
        "DROP FUNCTION on unused baseline function must not be HALT or WARN: {violations:#?}"
    );
    assert!(matches!(
        state
            .local
            .functions
            .get(&object_id("public", "legacy_helper()")),
        Some(FunctionOverlay::Dropped)
    ));
}

#[test]
fn fp5_detach_partition_concurrently_does_not_fire_blocking_partition_mutation() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let mut parent = large_table_with_cols("logs", 2_000_000, &[("id", "bigint", false)]);
    parent.partition_type = Some("RANGE".into());
    cache.insert_baseline(object_id("public", "logs"), parent);
    let child = large_table_with_cols("logs_2025", 500_000, &[("id", "bigint", false)]);
    cache.insert_baseline(object_id("public", "logs_2025"), child);
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();
    state.local.graph.add_edge(DependencyEdge {
        dependent: object_id("public", "logs_2025"),
        referenced: object_id("public", "logs"),
        kind: DependencyKind::PartitionOf,
    });

    let violations = engine
        .analyze(
            "ALTER TABLE logs DETACH PARTITION logs_2025 CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "blocking-partition-mutation"),
        "DETACH PARTITION CONCURRENTLY must not fire blocking-partition-mutation: {violations:#?}"
    );
    assert!(
        !violations
            .iter()
            .any(|v| v.tier == ViolationTier::Tier1 || v.tier == ViolationTier::Tier2),
        "DETACH PARTITION CONCURRENTLY outside a transaction must be SAFE: {violations:#?}"
    );
}

#[test]
fn fp6_autovacuum_enabled_false_is_not_halt_or_warn() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "archive_events"),
        large_table_with_cols("archive_events", 500_000, &[("id", "bigint", false)]),
    );
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    let violations = engine
        .analyze(
            "ALTER TABLE archive_events SET (autovacuum_enabled = false);",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.tier == ViolationTier::Tier1 || v.tier == ViolationTier::Tier2),
        "autovacuum_enabled = false must not be HALT or WARN: {violations:#?}"
    );
}

#[test]
fn fn1_do_block_catches_volatile_add_column_and_perform_sleep() {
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
fn fn3_pg_sleep_in_transaction_holding_lock_on_tiny_table_halts() {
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
fn fn2_selectivity_flags_wide_indexed_predicates_and_allows_narrow_ranges() {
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
    let mut state = AnalysisState::new(cache);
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

    // WHERE status = 'active' matches 95% (~1.9M rows) via MCV -> Tier1 HALT.
    let mcv_wide = engine
        .analyze("DELETE FROM events WHERE status = 'active';", &mut state)
        .unwrap();
    assert!(
        mcv_wide
            .iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "WHERE status = 'active' (95% MCV) must fire Tier1 unbounded-dml: {mcv_wide:#?}"
    );

    // WHERE id BETWEEN 1 AND 1000 matches ~1000 rows -> SAFE.
    let narrow = engine
        .analyze(
            "UPDATE events SET status = 'archived' WHERE id BETWEEN 1 AND 1000;",
            &mut state,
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
fn fn2_large_insert_select_halts_while_limited_insert_select_is_safe() {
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
fn fn2_v12_4_cache_roundtrips_column_stats() {
    let mut cache = synced_cache();
    let tid = object_id("public", "metrics");
    let mut rel = large_table_with_cols("metrics", 1_000_000, &[("id", "bigint", false)]);
    rel.column_stats.insert(
        "id".into(),
        crate::_internal::model::column::ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(-1.0),
            most_common_vals: vec!["42".into()],
            most_common_freqs: vec![0.1],
            histogram_bounds: vec!["1".into(), "1000000".into()],
        },
    );
    cache.insert_baseline(tid.clone(), rel);
    cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_COLUMN_STATS;

    let versioned = crate::_internal::db::cache::DbCacheVersioned::current(cache);
    let bytes = bincode::serde::encode_to_vec(&versioned, bincode::config::standard())
        .expect("serialize V12.4 cache");
    let (decoded, _): (crate::_internal::db::cache::DbCacheVersioned, usize) =
        bincode::serde::decode_from_slice(&bytes, bincode::config::standard())
            .expect("deserialize V12.4 cache");
    let restored = decoded.into_cache().expect("into_cache");
    let stats = restored
        .relations
        .get(&tid)
        .and_then(|r| r.column_stats.get("id"))
        .expect("restored column stats");
    assert_eq!(stats.histogram_bounds, vec!["1", "1000000"]);
    assert_eq!(stats.most_common_vals, vec!["42"]);
    assert_eq!(stats.most_common_freqs, vec![0.1]);
}
