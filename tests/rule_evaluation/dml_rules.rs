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
