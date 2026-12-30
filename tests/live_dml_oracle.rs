use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::db::cache::{CACHE_MAGIC, DbCache, DbCacheVersioned};
use crate::_internal::engine::engine::SafeMigrateEngine;
use crate::_internal::sync::sync_cache_with_database_url;
use crate::api::Config;
use crate::common::database_hosts_are_local;
use postgres::{Config as PostgresConfig, NoTls};

fn dml_live_url_and_client() -> (
    crate::internal_tests::LiveDatabaseGuard,
    String,
    postgres::Client,
) {
    let guard = crate::internal_tests::live_database_test_lock();
    let database_url = guard
        .url()
        .expect("DATABASE_URL is required for live DML EXPLAIN oracle");
    let config: PostgresConfig = database_url
        .parse()
        .expect("live DML oracle DATABASE_URL is invalid");
    assert!(
        database_hosts_are_local(&config),
        "live DML oracle accepts only localhost or Unix-socket databases"
    );
    let mut client = config.connect(NoTls).expect("connect for live DML oracle");
    let database: String = client
        .query_one("SELECT current_database()", &[])
        .expect("identify live DML database")
        .get(0);
    assert_eq!(
        database, "safe_migrate",
        "live DML oracle refuses to modify a database not named safe_migrate"
    );
    (guard, database_url, client)
}

fn sync_v13_cache(database_url: &str, schemas: &[String]) -> DbCache {
    let cache_file = tempfile::NamedTempFile::new().expect("temp V13 cache");
    sync_cache_with_database_url(cache_file.path(), Some(schemas), false, database_url)
        .expect("sync V13 cache from live PostgreSQL");
    let raw = std::fs::read(cache_file.path()).expect("read synced V13 cache");
    let bytes = zstd::stream::decode_all(raw.as_slice()).expect("decompress V13 cache");
    let payload = bytes
        .strip_prefix(CACHE_MAGIC)
        .expect("synced cache must have SMCACHE15 magic");
    let cfg = bincode::config::standard().with_variable_int_encoding();
    let ver: DbCacheVersioned = bincode::serde::decode_from_slice(payload, cfg)
        .expect("decode V13 cache")
        .0;
    ver.into_cache().expect("validate V13 cache")
}

/// Recursively collects every PostgreSQL planner `Node Type` in an `EXPLAIN (FORMAT JSON)` tree.
fn collect_plan_node_types(val: &serde_json::Value, out: &mut Vec<String>, max_rows: &mut f64) {
    if let Some(obj) = val.as_object() {
        if let Some(nt) = obj.get("Node Type").and_then(|v| v.as_str()) {
            out.push(nt.to_string());
        }
        if let Some(rows) = obj.get("Plan Rows").and_then(|v| v.as_f64()) {
            *max_rows = max_rows.max(rows);
        }
        if let Some(plan) = obj.get("Plan") {
            collect_plan_node_types(plan, out, max_rows);
        }
        if let Some(plans) = obj.get("Plans").and_then(|v| v.as_array()) {
            for child in plans {
                collect_plan_node_types(child, out, max_rows);
            }
        }
    } else if let Some(arr) = val.as_array() {
        for item in arr {
            collect_plan_node_types(item, out, max_rows);
        }
    }
}

fn explain_plan_nodes(client: &mut postgres::Client, sql: &str) -> (Vec<String>, f64) {
    let msgs = client
        .simple_query(&format!("EXPLAIN (FORMAT JSON) {sql}"))
        .unwrap_or_else(|err| panic!("EXPLAIN failed for `{sql}`: {err}"));
    let raw: String = msgs
        .into_iter()
        .filter_map(|m| match m {
            postgres::SimpleQueryMessage::Row(r) => r.get(0).map(str::to_string),
            _ => None,
        })
        .collect();
    let plan_json: serde_json::Value = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("parse EXPLAIN JSON for `{sql}`: {err}"));
    let mut nodes = Vec::new();
    let mut max_rows = 0.0_f64;
    collect_plan_node_types(&plan_json, &mut nodes, &mut max_rows);
    (nodes, max_rows)
}

#[test]
#[ignore = "requires a live local PostgreSQL database via DATABASE_URL"]
fn dml_rules_match_live_postgresql_explain_plans() {
    let (_guard, database_url, mut client) = dml_live_url_and_client();
    const SCHEMA: &str = "sm_dml_oracle";

    client
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {SCHEMA} CASCADE;
             CREATE SCHEMA {SCHEMA};
             CREATE TABLE {SCHEMA}.orders (
                 id integer PRIMARY KEY,
                 indexed_code text NOT NULL,
                 unindexed_region text NOT NULL,
                 status text NOT NULL
             );
             CREATE INDEX orders_code_idx ON {SCHEMA}.orders (indexed_code);
             INSERT INTO {SCHEMA}.orders (id, indexed_code, unindexed_region, status)
             SELECT g, 'code_' || g::text, 'reg_' || (g % 10)::text, 'open'
             FROM generate_series(1, 20000) AS g;

             CREATE TABLE {SCHEMA}.order_items (
                 id integer PRIMARY KEY,
                 order_id integer NOT NULL REFERENCES {SCHEMA}.orders(id) ON DELETE CASCADE,
                 qty integer NOT NULL
             );
             INSERT INTO {SCHEMA}.order_items (id, order_id, qty)
             SELECT g, g, 1 FROM generate_series(1, 20000) AS g;

             ANALYZE {SCHEMA}.orders;
             ANALYZE {SCHEMA}.order_items;"
        ))
        .expect("seed DML oracle tables");

    let baseline = sync_v13_cache(&database_url, &[SCHEMA.to_string()]);
    let engine = SafeMigrateEngine::new(Config::default());
    let analyze = |sql: &str| -> Vec<String> {
        let mut state = AnalysisState::new(baseline.clone());
        engine
            .analyze(sql, &mut state)
            .expect("analyze DML")
            .into_iter()
            .map(|v| v.rule_id.to_string())
            .collect()
    };

    // 1. Unbounded UPDATE: PG plans Seq Scan over ~20,000 rows; safe-migrate fires unbounded-dml.
    let sql_unbounded = format!("UPDATE {SCHEMA}.orders SET status = 'closed';");
    let (nodes, rows) = explain_plan_nodes(&mut client, &sql_unbounded);
    assert!(
        nodes.iter().any(|n| n == "Seq Scan") && rows >= 10_000.0,
        "expected PostgreSQL Seq Scan over >=10k rows for unbounded UPDATE, got nodes={nodes:?} rows={rows}"
    );
    let rules = analyze(&sql_unbounded);
    assert!(
        rules.iter().any(|r| r == "unbounded-dml"),
        "expected unbounded-dml, got {rules:?}"
    );

    // 2. Unindexed WHERE predicate: PG plans Seq Scan; safe-migrate fires unindexed-dml-scan.
    let sql_unindexed =
        format!("UPDATE {SCHEMA}.orders SET status = 'closed' WHERE unindexed_region = 'reg_1';");
    let (nodes, _) = explain_plan_nodes(&mut client, &sql_unindexed);
    assert!(
        nodes.iter().any(|n| n == "Seq Scan"),
        "expected PostgreSQL Seq Scan for unindexed predicate, got {nodes:?}"
    );
    let rules = analyze(&sql_unindexed);
    assert!(
        rules.iter().any(|r| r == "unindexed-dml-scan"),
        "expected unindexed-dml-scan, got {rules:?}"
    );

    // 3. Indexed selective WHERE predicate: PG plans Index Scan (no Seq Scan); safe-migrate stays silent.
    let sql_indexed =
        format!("UPDATE {SCHEMA}.orders SET status = 'closed' WHERE indexed_code = 'code_42';");
    let (nodes, _) = explain_plan_nodes(&mut client, &sql_indexed);
    assert!(
        nodes.iter().any(|n| n.contains("Index")),
        "expected PostgreSQL Index Scan for indexed selective predicate, got {nodes:?}"
    );
    let rules = analyze(&sql_indexed);
    assert!(
        !rules
            .iter()
            .any(|r| r == "unindexed-dml-scan" || r == "unbounded-dml"),
        "indexed point UPDATE must not fire unindexed-dml-scan or unbounded-dml, got {rules:?}"
    );

    // 4. Parent DELETE with unindexed ON DELETE CASCADE child: PG plans Seq Scan on child FK check;
    //    safe-migrate fires both unindexed-fk-cascade-scan and cascading-delete-blast-radius.
    let sql_fk_probe = format!("SELECT 1 FROM {SCHEMA}.order_items WHERE order_id = 42;");
    let (nodes, _) = explain_plan_nodes(&mut client, &sql_fk_probe);
    assert!(
        nodes.iter().any(|n| n == "Seq Scan"),
        "expected PostgreSQL Seq Scan on unindexed FK child lookup, got {nodes:?}"
    );
    let sql_delete_parent = format!("DELETE FROM {SCHEMA}.orders WHERE id = 42;");
    let rules = analyze(&sql_delete_parent);
    assert!(
        rules.iter().any(|r| r == "unindexed-fk-cascade-scan"),
        "expected unindexed-fk-cascade-scan, got {rules:?}"
    );
    assert!(
        rules.iter().any(|r| r == "cascading-delete-blast-radius"),
        "expected cascading-delete-blast-radius, got {rules:?}"
    );

    let _ = client.batch_execute(&format!("DROP SCHEMA IF EXISTS {SCHEMA} CASCADE;"));
}
