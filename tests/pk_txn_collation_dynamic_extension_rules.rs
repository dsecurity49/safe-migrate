//! Integration tests for primary-key, transaction-block, PG 19 sequence replication,
//! failover slot WAL retention, implicit libc collation, dynamic EXECUTE concatenation,
//! and extension lifecycle governance rules.

use crate::common::*;
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
use safe_migrate::_internal::model::column::Column;
use safe_migrate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use safe_migrate::_internal::model::relation::{
    IdentityGeneration, Persistence, RelationKind, RelationState,
};
use safe_migrate::_internal::report::violations::ViolationTier;
use safe_migrate::api::config::{Config, RuleConfig};

fn config_with_opt_in(rule_ids: &[&str]) -> Config {
    let mut cfg = Config::default();
    for id in rule_ids {
        cfg.rules.insert(
            (*id).to_string(),
            RuleConfig {
                disabled: Some(false),
                ..Default::default()
            },
        );
    }
    cfg
}

fn make_table(name: &str, cols: &[(&str, &str)], rows: u64) -> RelationState {
    let mut rel = RelationState::new(
        ObjectId::new("public", name),
        ObjectId::new("", "postgres"),
        0,
        Some(rows),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns = cols
        .iter()
        .map(|(n, ty)| {
            Column::migration_created((*n).to_string(), Some((*ty).to_string()), false, None)
        })
        .collect();
    rel.columns_complete = true;
    rel
}

fn insert_pk(cache: &mut safe_migrate::_internal::db::cache::DbCache, table: &str, _col: &str) {
    let tid = ObjectId::new("public", table);
    let cname = format!("{table}_pkey");
    cache.constraints.push(ConstraintState {
        table_id: tid,
        name: cname.clone(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: Some(ObjectId::new("public", cname)),
    });
}

#[test]
fn require_primary_key_opt_in_and_exemptions() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let mut parent = make_table("events_parent", &[("id", "bigint"), ("ts", "date")], 0);
    parent.partition_type = Some("RANGE".to_string());
    parent.partition_keys = vec![("id".to_string(), "bigint".to_string())];
    cache.insert_baseline(parent.id.clone(), parent);
    insert_pk(&mut cache, "events_parent", "id");

    // Disabled by default
    let default_engine = SafeMigrateEngine::new(Config::default());
    let mut s_def = AnalysisState::new(cache.clone());
    let v_def = default_engine
        .analyze("CREATE TABLE public.no_pk (name text);", &mut s_def)
        .unwrap();
    assert!(
        !v_def.iter().any(|v| v.rule_id == "require-primary-key"),
        "require-primary-key must be disabled by default: {v_def:#?}"
    );

    // Enabled via opt-in
    let engine = SafeMigrateEngine::new(config_with_opt_in(&["require-primary-key"]));

    let mut s_bad = AnalysisState::new(cache.clone());
    let v_bad = engine
        .analyze("CREATE TABLE public.no_pk (name text);", &mut s_bad)
        .unwrap();
    assert!(
        v_bad
            .iter()
            .any(|v| v.rule_id == "require-primary-key" && v.tier == ViolationTier::Tier2),
        "permanent table without PK must fire require-primary-key: {v_bad:#?}"
    );

    let mut s_like_constraints = AnalysisState::new(cache.clone());
    let v_like_constraints = engine
        .analyze(
            "CREATE TABLE public.cloned_constraints (LIKE public.events_parent INCLUDING CONSTRAINTS);",
            &mut s_like_constraints,
        )
        .unwrap();
    assert!(
        v_like_constraints
            .iter()
            .any(|v| v.rule_id == "require-primary-key"),
        "LIKE ... INCLUDING CONSTRAINTS copies CHECK constraints only, not PRIMARY KEY: {v_like_constraints:#?}"
    );

    for safe_sql in [
        "CREATE TABLE public.inline_pk (id bigint PRIMARY KEY, name text);",
        "CREATE TABLE public.table_pk (id bigint, name text, PRIMARY KEY (id));",
        "CREATE TEMP TABLE scratch_work (name text);",
        "CREATE TABLE public.events_p1 PARTITION OF public.events_parent FOR VALUES FROM (1) TO (100);",
        "CREATE TABLE public.cloned_indexes (LIKE public.events_parent INCLUDING INDEXES);",
        "CREATE TABLE public.cloned_all (LIKE public.events_parent INCLUDING ALL);",
    ] {
        let mut st = AnalysisState::new(cache.clone());
        let v = engine.analyze(safe_sql, &mut st).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "require-primary-key"),
            "must not fire require-primary-key for `{safe_sql}`: {v:#?}"
        );
    }
}

#[test]
fn concurrent_in_transaction_covers_non_transactional_statements_only() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(190_000);
    let tbl = make_table("orders", &[("id", "bigint")], 100);
    cache.insert_baseline(tbl.id.clone(), tbl);
    insert_pk(&mut cache, "orders", "id");
    let engine = SafeMigrateEngine::new(Config::default());

    for forbidden_in_tx in [
        "BEGIN; CREATE DATABASE analytics; COMMIT;",
        "BEGIN; DROP DATABASE analytics; COMMIT;",
        "BEGIN; ALTER DATABASE app SET TABLESPACE fast_ssd; COMMIT;",
        "BEGIN; CREATE TABLESPACE fast_ssd LOCATION '/pg/fast'; COMMIT;",
        "BEGIN; DROP TABLESPACE fast_ssd; COMMIT;",
        "BEGIN; ALTER SYSTEM SET work_mem = '64MB'; COMMIT;",
        "BEGIN; VACUUM public.orders; COMMIT;",
        "BEGIN; VACUUM FULL public.orders; COMMIT;",
        "BEGIN; REINDEX DATABASE app; COMMIT;",
        "BEGIN; REINDEX SCHEMA public; COMMIT;",
        "BEGIN; REINDEX SYSTEM app; COMMIT;",
        "BEGIN; REPACK (CONCURRENTLY) public.orders; COMMIT;",
    ] {
        let mut st = AnalysisState::new(cache.clone());
        let v = engine.analyze(forbidden_in_tx, &mut st).unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "concurrent-in-transaction" && x.tier == ViolationTier::Tier1),
            "expected Tier1 concurrent-in-transaction for `{forbidden_in_tx}`: {v:#?}"
        );
    }

    // Statements PostgreSQL ALLOWS inside a transaction block must NOT fire concurrent-in-transaction.
    for allowed_in_tx in [
        "BEGIN; CLUSTER public.orders; COMMIT;",
        "BEGIN; REINDEX TABLE public.orders; COMMIT;",
        "BEGIN; REINDEX INDEX public.orders_pkey; COMMIT;",
        "BEGIN; ALTER DATABASE app SET work_mem = '64MB'; COMMIT;",
    ] {
        let mut st = AnalysisState::new(cache.clone());
        let v = engine.analyze(allowed_in_tx, &mut st).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "concurrent-in-transaction"),
            "must not fire concurrent-in-transaction for `{allowed_in_tx}`: {v:#?}"
        );
    }
}

#[test]
fn unreplicated_sequence_warning_checks_pg19_all_sequences_per_publication() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(190_000);
    let mut tbl = make_table("invoices", &[("id", "bigint")], 100);
    tbl.identity_columns
        .insert("id".to_string(), IdentityGeneration::Always);
    cache.insert_baseline(tbl.id.clone(), tbl);
    let engine = SafeMigrateEngine::new(Config::default());

    let mut s_no_seq = AnalysisState::new(cache.clone());
    let v_no_seq = engine
        .analyze(
            "CREATE PUBLICATION pub_tables_only FOR TABLE public.invoices;",
            &mut s_no_seq,
        )
        .unwrap();
    assert!(
        v_no_seq
            .iter()
            .any(|v| v.rule_id == "unreplicated-sequence-warning"),
        "PG 19 publication without FOR ALL SEQUENCES must still warn: {v_no_seq:#?}"
    );

    let mut s_all_seq = AnalysisState::new(cache);
    let v_all_seq = engine
        .analyze(
            "CREATE PUBLICATION pub_with_seq FOR ALL TABLES, ALL SEQUENCES;",
            &mut s_all_seq,
        )
        .unwrap();
    assert!(
        !v_all_seq
            .iter()
            .any(|v| v.rule_id == "unreplicated-sequence-warning"),
        "PG 19 publication with ALL SEQUENCES must be silent: {v_all_seq:#?}"
    );
}

#[test]
fn failover_slot_wal_retention_opt_in_checks_create_and_alter_subscription() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let default_engine = SafeMigrateEngine::new(Config::default());
    let mut s_def = AnalysisState::new(cache.clone());
    let v_def = default_engine
        .analyze(
            "CREATE SUBSCRIPTION sub_f CONNECTION 'host=pub dbname=app' PUBLICATION pub_a WITH (connect = false, failover = true);",
            &mut s_def,
        )
        .unwrap();
    assert!(
        !v_def
            .iter()
            .any(|v| v.rule_id == "failover-slot-wal-retention"),
        "failover-slot-wal-retention must be disabled by default: {v_def:#?}"
    );

    let engine = SafeMigrateEngine::new(config_with_opt_in(&["failover-slot-wal-retention"]));

    let mut s_create = AnalysisState::new(cache.clone());
    let v_create = engine
        .analyze(
            "CREATE SUBSCRIPTION sub_f CONNECTION 'host=pub dbname=app' PUBLICATION pub_a WITH (connect = false, failover = true);",
            &mut s_create,
        )
        .unwrap();
    assert!(
        v_create.iter().any(|v| {
            v.rule_id == "failover-slot-wal-retention" && v.tier == ViolationTier::Tier2
        }),
        "CREATE SUBSCRIPTION with failover = true must fire: {v_create:#?}"
    );

    let mut s_alter = AnalysisState::new(cache.clone());
    let v_alter = engine
        .analyze(
            "CREATE SUBSCRIPTION sub_a CONNECTION 'host=pub dbname=app' PUBLICATION pub_a WITH (connect = false, failover = false);
             ALTER SUBSCRIPTION sub_a SET (failover = true);",
            &mut s_alter,
        )
        .unwrap();
    assert!(
        v_alter.iter().any(|v| {
            v.rule_id == "failover-slot-wal-retention" && v.tier == ViolationTier::Tier2
        }),
        "ALTER SUBSCRIPTION SET (failover = true) must fire: {v_alter:#?}"
    );

    let mut s_safe = AnalysisState::new(cache);
    let v_safe = engine
        .analyze(
            "CREATE SUBSCRIPTION sub_ok CONNECTION 'host=pub dbname=app' PUBLICATION pub_a WITH (connect = false, failover = false);",
            &mut s_safe,
        )
        .unwrap();
    assert!(
        !v_safe
            .iter()
            .any(|v| v.rule_id == "failover-slot-wal-retention"),
        "failover = false must be silent: {v_safe:#?}"
    );
}

#[test]
fn implicit_libc_collation_opt_in_checks_database_and_range_partitions() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(180_000);
    cache.collations = Some(
        crate::_internal::model::collation::CollationCatalogue::from_entries(
            [
                "C.UTF-8",
                "en-x-icu",
                "und-x-icu",
                "pg_c_utf8",
                "pg_unicode_fast",
                "en_US.utf8",
            ]
            .into_iter()
            .map(|name| crate::_internal::model::index::ResolvedName {
                schema: "pg_catalog".to_string(),
                name: name.to_string(),
            })
            .collect(),
        ),
    );
    let engine = SafeMigrateEngine::new(config_with_opt_in(&["implicit-libc-collation"]));

    for bad_sql in [
        "CREATE DATABASE app_default;",
        "CREATE DATABASE app_libc WITH LOCALE_PROVIDER = libc;",
        "CREATE TABLE public.logs_by_region (region text, id bigint) PARTITION BY RANGE (region);",
        "CREATE TABLE public.logs_by_code (code varchar(16), id bigint) PARTITION BY RANGE (code);",
        "CREATE TABLE public.logs_multi_mixed (a text, b text) PARTITION BY RANGE (a COLLATE \"C\", b);",
        "CREATE TABLE public.logs_collate_ident (collate_key text) PARTITION BY RANGE (collate_key);",
        "CREATE TABLE public.logs_libc_explicit (region text COLLATE \"default\") PARTITION BY RANGE (region);",
        "CREATE TABLE public.logs_libc_en_us (region text COLLATE \"en_US.utf8\") PARTITION BY RANGE (region);",
    ] {
        let mut st = AnalysisState::new(cache.clone());
        let v = engine.analyze(bad_sql, &mut st).unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "implicit-libc-collation" && x.tier == ViolationTier::Tier2),
            "expected Tier2 implicit-libc-collation for `{bad_sql}`: {v:#?}"
        );
    }

    for safe_sql in [
        "CREATE DATABASE app_icu WITH LOCALE_PROVIDER = icu;",
        "CREATE DATABASE app_builtin WITH LOCALE_PROVIDER = builtin;",
        "CREATE TABLE public.logs_c (region text COLLATE \"C\", id bigint) PARTITION BY RANGE (region);",
        "CREATE TABLE public.logs_part_c (region text, id bigint) PARTITION BY RANGE (region COLLATE \"C\");",
        "CREATE TABLE public.logs_multi_safe (a text, b text) PARTITION BY RANGE (a COLLATE \"C\", b COLLATE \"und-x-icu\");",
        "CREATE TABLE public.logs_c_utf8 (region text COLLATE \"C.UTF-8\") PARTITION BY RANGE (region);",
        "CREATE TABLE public.logs_pg_cat_c_utf8 (region text) PARTITION BY RANGE (region COLLATE pg_catalog.\"C.UTF-8\");",
        "CREATE TABLE public.logs_unicode_fast (region text COLLATE pg_unicode_fast) PARTITION BY RANGE (region);",
        "CREATE TABLE public.logs_icu (region text COLLATE \"en-x-icu\", id bigint) PARTITION BY RANGE (region);",
        "CREATE TABLE public.logs_int (id bigint, body text) PARTITION BY RANGE (id);",
        "CREATE TEMP TABLE tmp_logs (region text, id bigint) PARTITION BY RANGE (region);",
    ] {
        let mut st = AnalysisState::new(cache.clone());
        let v = engine.analyze(safe_sql, &mut st).unwrap();
        assert!(
            !v.iter()
                .any(|x| x.rule_id == "implicit-libc-collation" || x.rule_id == "chain-conflict"),
            "must not fire implicit-libc-collation or chain-conflict for `{safe_sql}`: {v:#?}"
        );
    }
}

#[test]
fn dynamic_execute_concatenation_opt_in_uses_ast_not_regex() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let default_engine = SafeMigrateEngine::new(Config::default());
    let mut s_def = AnalysisState::new(cache.clone());
    let v_def = default_engine
        .analyze(
            "DO $$ DECLARE t text := 'users'; BEGIN EXECUTE 'DROP TABLE ' || t; END $$;",
            &mut s_def,
        )
        .unwrap();
    assert!(
        !v_def
            .iter()
            .any(|v| v.rule_id == "dynamic-execute-concatenation"),
        "dynamic-execute-concatenation must be disabled by default: {v_def:#?}"
    );

    let engine = SafeMigrateEngine::new(config_with_opt_in(&["dynamic-execute-concatenation"]));

    for bad_sql in [
        "DO $$ DECLARE t text := 'users'; BEGIN EXECUTE 'DROP TABLE ' || t; END $$;",
        "DO $$ DECLARE t text := 'users'; BEGIN EXECUTE format('DROP TABLE %s', t); END $$;",
        "DO $$ DECLARE t text := 'users'; BEGIN EXECUTE format('SELECT * FROM %1$s', t); END $$;",
    ] {
        let mut st = AnalysisState::new(cache.clone());
        let v = engine.analyze(bad_sql, &mut st).unwrap();
        assert!(
            v.iter().any(|x| {
                x.rule_id == "dynamic-execute-concatenation" && x.tier == ViolationTier::Tier2
            }),
            "expected Tier2 dynamic-execute-concatenation for `{bad_sql}`: {v:#?}"
        );
    }

    for safe_sql in [
        "DO $$ DECLARE t text := 'users'; BEGIN EXECUTE 'DROP TABLE ' || quote_ident(t); END $$;",
        "DO $$ DECLARE val text := 'abc'; BEGIN EXECUTE 'SELECT ' || quote_literal(val); END $$;",
        "DO $$ DECLARE t text := 'users'; BEGIN EXECUTE format('DROP TABLE %I', t); END $$;",
        "DO $$ DECLARE v text := 'x'; BEGIN EXECUTE format('SELECT %L', v); END $$;",
        "DO $$ BEGIN EXECUTE format('SELECT ''100%%s'''); END $$;",
        "DO $$ BEGIN EXECUTE 'SELECT 1'; END $$;",
    ] {
        let mut st = AnalysisState::new(cache.clone());
        let v = engine.analyze(safe_sql, &mut st).unwrap();
        assert!(
            !v.iter()
                .any(|x| x.rule_id == "dynamic-execute-concatenation"),
            "must not fire dynamic-execute-concatenation for `{safe_sql}`: {v:#?}"
        );
    }
}

#[test]
fn ban_drop_and_alter_extension_opt_in_rules() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let default_engine = SafeMigrateEngine::new(Config::default());
    let mut s_def = AnalysisState::new(cache.clone());
    let v_def = default_engine
        .analyze(
            "CREATE EXTENSION citext; ALTER EXTENSION citext UPDATE; DROP EXTENSION citext;",
            &mut s_def,
        )
        .unwrap();
    assert!(
        !v_def
            .iter()
            .any(|v| v.rule_id == "ban-drop-extension" || v.rule_id == "ban-alter-extension"),
        "ban-drop-extension and ban-alter-extension must be disabled by default: {v_def:#?}"
    );

    let engine = SafeMigrateEngine::new(config_with_opt_in(&[
        "ban-drop-extension",
        "ban-alter-extension",
    ]));
    let mut st = AnalysisState::new(cache.clone());
    let v = engine
        .analyze(
            "CREATE EXTENSION citext; ALTER EXTENSION citext UPDATE; DROP EXTENSION citext;",
            &mut st,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "ban-alter-extension" && x.tier == ViolationTier::Tier2),
        "ALTER EXTENSION must fire ban-alter-extension: {v:#?}"
    );
    assert!(
        v.iter()
            .any(|x| x.rule_id == "ban-drop-extension" && x.tier == ViolationTier::Tier2),
        "DROP EXTENSION must fire ban-drop-extension: {v:#?}"
    );

    let mut s_noop = AnalysisState::new(cache);
    let v_noop = engine
        .analyze("DROP EXTENSION IF EXISTS nonexistent_ext;", &mut s_noop)
        .unwrap();
    assert!(
        !v_noop.iter().any(|x| x.rule_id == "ban-drop-extension"),
        "NoOp DROP EXTENSION IF EXISTS must be silent: {v_noop:#?}"
    );
}
