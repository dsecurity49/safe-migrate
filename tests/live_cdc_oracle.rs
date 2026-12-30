use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::db::cache::{
    CACHE_MAGIC, CAPABILITY_LOGICAL_SLOTS, CAPABILITY_PUB_REL_COLUMNS, CAPABILITY_SERVER_TIMEZONE,
    DbCache, DbCacheVersioned,
};
use crate::_internal::engine::engine::SafeMigrateEngine;
use crate::_internal::sync::sync_cache_with_database_url;
use crate::api::Config;
use crate::common::database_hosts_are_local;
use postgres::{Config as PostgresConfig, NoTls};

fn cdc_live_url_and_client() -> (
    crate::internal_tests::LiveDatabaseGuard,
    String,
    postgres::Client,
) {
    let guard = crate::internal_tests::live_database_test_lock();
    let database_url = std::env::var("PUBLISHER_DATABASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| guard.url())
        .expect("PUBLISHER_DATABASE_URL or DATABASE_URL is required for live CDC oracle");
    let config: PostgresConfig = database_url
        .parse()
        .expect("live CDC oracle DATABASE_URL is invalid");
    assert!(
        database_hosts_are_local(&config),
        "live CDC oracle accepts only localhost or Unix-socket databases"
    );
    let mut client = config.connect(NoTls).expect("connect for live CDC oracle");
    let database: String = client
        .query_one("SELECT current_database()", &[])
        .expect("identify live CDC database")
        .get(0);
    assert_eq!(
        database, "safe_migrate",
        "live CDC oracle refuses to modify a database not named safe_migrate"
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

struct CdcCleanupGuard<'a> {
    client: &'a mut postgres::Client,
    schema: &'static str,
    slot: &'static str,
    pubs: &'static [&'static str],
    role: Option<&'static str>,
}

impl Drop for CdcCleanupGuard<'_> {
    fn drop(&mut self) {
        let _ = self.client.batch_execute(&format!(
            "SELECT pg_drop_replication_slot('{slot}')
             FROM pg_replication_slots
             WHERE slot_name = '{slot}';",
            slot = self.slot
        ));
        for pub_name in self.pubs {
            let _ = self
                .client
                .batch_execute(&format!("DROP PUBLICATION IF EXISTS {pub_name};"));
        }
        let _ = self
            .client
            .batch_execute(&format!("DROP SCHEMA IF EXISTS {} CASCADE;", self.schema));
        if let Some(role) = self.role {
            let _ = self
                .client
                .batch_execute(&format!("DROP ROLE IF EXISTS {role};"));
        }
    }
}

#[test]
#[ignore = "requires a live local PostgreSQL database with wal_level=logical"]
fn cdc_publisher_rules_match_live_postgresql_sqlstates_and_catalog() {
    let (_guard, database_url, mut client) = cdc_live_url_and_client();
    let wal_level: String = client
        .query_one("SHOW wal_level", &[])
        .expect("read wal_level")
        .get(0);
    assert_eq!(
        wal_level, "logical",
        "CDC publisher oracle requires wal_level = logical (got {wal_level})"
    );
    let pg_ver: i32 = client
        .query_one("SHOW server_version_num", &[])
        .expect("read server_version_num")
        .get::<_, String>(0)
        .parse()
        .expect("parse server_version_num");

    const SCHEMA: &str = "sm_cdc_oracle";
    const SLOT: &str = "sm_cdc_oracle_slot";
    const PUBS: &[&str] = &["sm_cdc_pub_main", "sm_cdc_pub_filter", "sm_cdc_pub_gen"];

    let cleanup = CdcCleanupGuard {
        client: &mut client,
        schema: SCHEMA,
        slot: SLOT,
        pubs: PUBS,
        role: None,
    };

    // Clean any leftover state from an aborted run before seeding.
    let _ = cleanup.client.batch_execute(&format!(
        "SELECT pg_drop_replication_slot('{SLOT}')
         FROM pg_replication_slots WHERE slot_name = '{SLOT}';
         DROP PUBLICATION IF EXISTS sm_cdc_pub_main;
         DROP PUBLICATION IF EXISTS sm_cdc_pub_filter;
         DROP PUBLICATION IF EXISTS sm_cdc_pub_gen;
         DROP SCHEMA IF EXISTS {SCHEMA} CASCADE;"
    ));

    cleanup
        .client
        .batch_execute(&format!(
            "CREATE SCHEMA {SCHEMA};
             CREATE TABLE {SCHEMA}.no_pk_events (
                 payload text NOT NULL
             );
             INSERT INTO {SCHEMA}.no_pk_events VALUES ('seed_row');

             CREATE TABLE {SCHEMA}.orders (
                 id integer PRIMARY KEY,
                 tenant_id integer NOT NULL,
                 note text NOT NULL
             );
             INSERT INTO {SCHEMA}.orders (id, tenant_id, note)
             SELECT g, 1, 'n' || g::text FROM generate_series(1, 15000) AS g;
             ANALYZE {SCHEMA}.orders;

             CREATE PUBLICATION sm_cdc_pub_main FOR TABLE {SCHEMA}.orders;"
        ))
        .expect("seed CDC publisher fixture");
    cleanup
        .client
        .query_one(
            &format!("SELECT pg_create_logical_replication_slot('{SLOT}', 'pgoutput')"),
            &[],
        )
        .expect("create logical replication slot");

    if pg_ver >= 150_000 {
        cleanup
            .client
            .batch_execute(&format!(
                "CREATE PUBLICATION sm_cdc_pub_filter
                 FOR TABLE {SCHEMA}.orders (id, tenant_id, note) WHERE (tenant_id > 0);"
            ))
            .expect("seed PG 15+ column-list + row-filter publication");
    }

    if pg_ver >= 180_000 {
        cleanup
            .client
            .batch_execute(&format!(
                "CREATE TABLE {SCHEMA}.gen_items (
                     id integer PRIMARY KEY,
                     val integer NOT NULL,
                     doubled integer GENERATED ALWAYS AS (val * 2) STORED
                 );
                 CREATE PUBLICATION sm_cdc_pub_gen
                 FOR TABLE {SCHEMA}.gen_items
                 WITH (publish_generated_columns = 'stored');"
            ))
            .expect("seed PG 18 publish_generated_columns publication");
    }

    // Verify pgoutput logical decoding slot works via binary peek (never text peek!).
    let _peek_rows = cleanup
        .client
        .query(
            &format!(
                "SELECT count(*) FROM pg_logical_slot_peek_binary_changes(
                     '{SLOT}', NULL, 10, 'proto_version', '1', 'publication_names', 'sm_cdc_pub_main'
                 )"
            ),
            &[],
        )
        .expect("pg_logical_slot_peek_binary_changes must succeed on pgoutput slot");

    let baseline = sync_v13_cache(&database_url, &[SCHEMA.to_string()]);
    assert_ne!(
        baseline.capability_bits & CAPABILITY_LOGICAL_SLOTS,
        0,
        "synced V13 cache must record CAPABILITY_LOGICAL_SLOTS"
    );
    assert_ne!(
        baseline.capability_bits & CAPABILITY_PUB_REL_COLUMNS,
        0,
        "synced V13 cache must record CAPABILITY_PUB_REL_COLUMNS"
    );
    assert_ne!(
        baseline.capability_bits & CAPABILITY_SERVER_TIMEZONE,
        0,
        "synced V13 cache must record CAPABILITY_SERVER_TIMEZONE"
    );
    assert!(
        baseline
            .logical_replication_slots
            .iter()
            .any(|s| s.slot_name == SLOT && s.plugin == "pgoutput"),
        "synced V13 cache must contain the live pgoutput logical replication slot"
    );
    if pg_ver >= 180_000 {
        let gen_pub = baseline
            .publications
            .get("sm_cdc_pub_gen")
            .expect("PG 18 synced cache must contain sm_cdc_pub_gen");
        assert!(
            gen_pub
                .params
                .iter()
                .any(|p| p.name == "publish_generated_columns"),
            "PG 18 sm_cdc_pub_gen must sync publish_generated_columns param: {:?}",
            gen_pub.params
        );
    }

    let engine = SafeMigrateEngine::new(Config::default());
    let analyze_rules = |sql: &str| -> Vec<String> {
        let mut state = AnalysisState::new(baseline.clone());
        engine
            .analyze(sql, &mut state)
            .expect("analyze CDC DDL")
            .into_iter()
            .map(|v| v.rule_id.to_string())
            .collect()
    };

    // 1. publication-missing-replica-identity: adding a no-PK table to a publication causes
    //    live UPDATE on seeded rows to fail with SQLSTATE 55000.
    {
        let mut tx = cleanup.client.transaction().expect("begin no-pk probe");
        tx.batch_execute(&format!(
            "ALTER PUBLICATION sm_cdc_pub_main ADD TABLE {SCHEMA}.no_pk_events;"
        ))
        .expect("add no_pk_events to publication");
        let err = tx
            .batch_execute(&format!(
                "UPDATE {SCHEMA}.no_pk_events SET payload = 'updated';"
            ))
            .expect_err("PG must reject UPDATE on published table without replica identity");
        assert_eq!(
            err.as_db_error().map(|e| e.code().code()),
            Some("55000"),
            "expected SQLSTATE 55000 for UPDATE on published table without replica identity"
        );
        tx.rollback().expect("rollback no-pk UPDATE probe");

        // DELETE also fails with SQLSTATE 55000 on published table without replica identity.
        let mut tx_del = cleanup
            .client
            .transaction()
            .expect("begin no-pk DELETE probe");
        tx_del
            .batch_execute(&format!(
                "ALTER PUBLICATION sm_cdc_pub_main ADD TABLE {SCHEMA}.no_pk_events;"
            ))
            .expect("add no_pk_events to publication for DELETE");
        let del_err = tx_del
            .batch_execute(&format!(
                "DELETE FROM {SCHEMA}.no_pk_events WHERE payload = 'seed_row';"
            ))
            .expect_err("PG must reject DELETE on published table without replica identity");
        assert_eq!(
            del_err.as_db_error().map(|e| e.code().code()),
            Some("55000"),
            "expected SQLSTATE 55000 for DELETE on published table without replica identity"
        );
        tx_del.rollback().expect("rollback no-pk DELETE probe");

        let rules = analyze_rules(&format!(
            "ALTER PUBLICATION sm_cdc_pub_main ADD TABLE {SCHEMA}.no_pk_events;"
        ));
        assert!(
            rules
                .iter()
                .any(|r| r == "publication-missing-replica-identity"),
            "expected publication-missing-replica-identity, got: {rules:?}"
        );
    }

    // 2. ban-replica-identity-downgrade: REPLICA IDENTITY NOTHING on published table causes
    //    live UPDATE on seeded row to fail with SQLSTATE 55000.
    {
        let mut tx = cleanup.client.transaction().expect("begin downgrade probe");
        tx.batch_execute(&format!(
            "ALTER TABLE {SCHEMA}.orders REPLICA IDENTITY NOTHING;"
        ))
        .expect("set replica identity nothing");
        let err = tx
            .batch_execute(&format!(
                "UPDATE {SCHEMA}.orders SET note = 'changed' WHERE id = 1;"
            ))
            .expect_err("PG must reject UPDATE after REPLICA IDENTITY NOTHING");
        // PG 15+ with a row-filtered/column-list publication on `orders` fails with 42P10
        // (row filter / column list replica identity check); PG 14 without filters fails with 55000.
        let expected_downgrade_sqlstate = if pg_ver >= 150_000 { "42P10" } else { "55000" };
        assert_eq!(
            err.as_db_error().map(|e| e.code().code()),
            Some(expected_downgrade_sqlstate),
            "expected SQLSTATE {expected_downgrade_sqlstate} after REPLICA IDENTITY NOTHING"
        );
        tx.rollback().expect("rollback downgrade probe");

        // ON CONFLICT DO UPDATE also fails on a published table with REPLICA IDENTITY NOTHING.
        let mut tx_upsert = cleanup
            .client
            .transaction()
            .expect("begin upsert downgrade probe");
        tx_upsert
            .batch_execute(&format!(
                "ALTER TABLE {SCHEMA}.orders REPLICA IDENTITY NOTHING;"
            ))
            .expect("set replica identity nothing for upsert");
        let upsert_err = tx_upsert
            .batch_execute(&format!(
                "INSERT INTO {SCHEMA}.orders (id, tenant_id, note) VALUES (1, 1, 'upsert')
                 ON CONFLICT (id) DO UPDATE SET note = EXCLUDED.note;"
            ))
            .expect_err("PG must reject ON CONFLICT DO UPDATE after REPLICA IDENTITY NOTHING");
        assert_eq!(
            upsert_err.as_db_error().map(|e| e.code().code()),
            Some(expected_downgrade_sqlstate),
            "expected SQLSTATE {expected_downgrade_sqlstate} for ON CONFLICT DO UPDATE"
        );
        tx_upsert
            .rollback()
            .expect("rollback upsert downgrade probe");

        // PG 15+ MERGE UPDATE also fails on a published table with REPLICA IDENTITY NOTHING.
        if pg_ver >= 150_000 {
            let mut tx_merge = cleanup
                .client
                .transaction()
                .expect("begin MERGE downgrade probe");
            tx_merge
                .batch_execute(&format!(
                    "ALTER TABLE {SCHEMA}.orders REPLICA IDENTITY NOTHING;"
                ))
                .expect("set replica identity nothing for MERGE");
            let merge_err = tx_merge
                .batch_execute(&format!(
                    "MERGE INTO {SCHEMA}.orders AS t
                     USING (VALUES (1, 'merged')) AS s(id, note)
                     ON t.id = s.id
                     WHEN MATCHED THEN UPDATE SET note = s.note;"
                ))
                .expect_err("PG 15+ must reject MERGE UPDATE after REPLICA IDENTITY NOTHING");
            assert_eq!(
                merge_err.as_db_error().map(|e| e.code().code()),
                Some(expected_downgrade_sqlstate),
                "expected SQLSTATE {expected_downgrade_sqlstate} for MERGE UPDATE"
            );
            tx_merge.rollback().expect("rollback MERGE downgrade probe");
        }

        let rules = analyze_rules(&format!(
            "ALTER TABLE {SCHEMA}.orders REPLICA IDENTITY NOTHING;"
        ));
        assert!(
            rules.iter().any(|r| r == "ban-replica-identity-downgrade"),
            "expected ban-replica-identity-downgrade, got: {rules:?}"
        );
    }

    // 3. replicated-table-breaking-ddl: DROP COLUMN on a replicated table.
    {
        let rules = analyze_rules(&format!("ALTER TABLE {SCHEMA}.orders DROP COLUMN note;"));
        assert!(
            rules.iter().any(|r| r == "replicated-table-breaking-ddl"),
            "expected replicated-table-breaking-ddl, got: {rules:?}"
        );
    }

    // 4 & 5 (PG 15+): publication-row-filter-eviction & replica-identity-column-mismatch (SQLSTATE 42P10).
    if pg_ver >= 150_000 {
        // PostgreSQL 15+ allows ALTER PUBLICATION ... SET TABLE (note) at DDL time and
        // rejects subsequent UPDATEs at runtime with SQLSTATE 42P10 because the column list
        // does not cover the replica identity.
        let mut tx = cleanup.client.transaction().expect("begin col-list probe");
        tx.batch_execute(&format!(
            "ALTER PUBLICATION sm_cdc_pub_filter SET TABLE {SCHEMA}.orders (note);"
        ))
        .expect("alter publication column list");
        let err = tx
            .batch_execute(&format!(
                "UPDATE {SCHEMA}.orders SET note = 'updated' WHERE id = 1;"
            ))
            .expect_err(
                "PG 15+ must reject UPDATE when publication column list omits replica identity",
            );
        assert_eq!(
            err.as_db_error().map(|e| e.code().code()),
            Some("42P10"),
            "expected SQLSTATE 42P10 when publication column list omits replica identity"
        );
        tx.rollback().expect("rollback col-list probe");

        let rules_col = analyze_rules(&format!(
            "ALTER PUBLICATION sm_cdc_pub_filter SET TABLE {SCHEMA}.orders (note);"
        ));
        assert!(
            rules_col
                .iter()
                .any(|r| r == "replica-identity-column-mismatch"),
            "expected replica-identity-column-mismatch, got: {rules_col:?}"
        );

        // Live PG 15+ rejects DROP COLUMN referenced by a publication row filter without CASCADE (2BP01).
        {
            let mut tx_rf = cleanup
                .client
                .transaction()
                .expect("begin row-filter DROP COLUMN probe");
            let rf_err = tx_rf
                .batch_execute(&format!(
                    "ALTER TABLE {SCHEMA}.orders DROP COLUMN tenant_id;"
                ))
                .expect_err("PG 15+ must reject DROP COLUMN referenced by publication row filter");
            assert_eq!(
                rf_err.as_db_error().map(|e| e.code().code()),
                Some("2BP01"),
                "expected SQLSTATE 2BP01 for DROP COLUMN referenced by publication row filter"
            );
            tx_rf
                .rollback()
                .expect("rollback row-filter DROP COLUMN probe");

            // With CASCADE, PG drops the column and evicts the publication membership/filter.
            let mut tx_rf_cas = cleanup
                .client
                .transaction()
                .expect("begin row-filter CASCADE probe");
            tx_rf_cas
                .batch_execute(&format!(
                    "ALTER TABLE {SCHEMA}.orders DROP COLUMN tenant_id CASCADE;"
                ))
                .expect("DROP COLUMN CASCADE must succeed");
            let remaining_filter: Option<String> = tx_rf_cas
                .query_opt(
                    &format!(
                        "SELECT rowfilter FROM pg_publication_tables
                         WHERE pubname = 'sm_cdc_pub_filter'
                           AND schemaname = '{SCHEMA}'
                           AND tablename = 'orders'"
                    ),
                    &[],
                )
                .expect("query pg_publication_tables after CASCADE")
                .and_then(|row| row.get::<_, Option<String>>(0));
            assert!(
                remaining_filter.is_none(),
                "DROP COLUMN CASCADE must evict row filter from pg_publication_tables, got: {remaining_filter:?}"
            );
            tx_rf_cas
                .rollback()
                .expect("rollback row-filter CASCADE probe");
        }

        let rules_rf = analyze_rules(&format!(
            "ALTER TABLE {SCHEMA}.orders DROP COLUMN tenant_id;"
        ));
        assert!(
            rules_rf
                .iter()
                .any(|r| r == "publication-row-filter-eviction"),
            "expected publication-row-filter-eviction, got: {rules_rf:?}"
        );
    }

    // 5b. Stale REPLICA IDENTITY USING INDEX after DROP INDEX: PG leaves relreplident='i' with
    //     no valid replica identity index and rejects subsequent UPDATEs with SQLSTATE 55000/42P10.
    {
        let mut tx_stale = cleanup
            .client
            .transaction()
            .expect("begin stale relreplident probe");
        tx_stale
            .batch_execute(&format!(
                "CREATE UNIQUE INDEX orders_note_uidx ON {SCHEMA}.orders (note);
                 ALTER TABLE {SCHEMA}.orders REPLICA IDENTITY USING INDEX orders_note_uidx;
                 DROP INDEX {SCHEMA}.orders_note_uidx;"
            ))
            .expect("create, bind, and drop replica identity index");
        let replident: i8 = tx_stale
            .query_one(
                &format!(
                    "SELECT relreplident FROM pg_class WHERE oid = '{SCHEMA}.orders'::regclass"
                ),
                &[],
            )
            .expect("read relreplident")
            .get(0);
        assert_eq!(
            replident as u8 as char, 'i',
            "PG leaves relreplident = 'i' after dropping the replica identity index"
        );
        let stale_err = tx_stale
            .batch_execute(&format!(
                "UPDATE {SCHEMA}.orders SET note = 'after_drop' WHERE id = 1;"
            ))
            .expect_err("PG must reject UPDATE after dropping replica identity index");
        let expected_stale = if pg_ver >= 150_000 { "42P10" } else { "55000" };
        assert_eq!(
            stale_err.as_db_error().map(|e| e.code().code()),
            Some(expected_stale),
            "expected SQLSTATE {expected_stale} after dropping replica identity index"
        );
        tx_stale
            .rollback()
            .expect("rollback stale relreplident probe");
    }

    // 6. unbounded-replica-identity-full on large published table (15,000 rows).
    {
        let rules = analyze_rules(&format!(
            "ALTER TABLE {SCHEMA}.orders REPLICA IDENTITY FULL;"
        ));
        assert!(
            rules.iter().any(|r| r == "unbounded-replica-identity-full"),
            "expected unbounded-replica-identity-full, got: {rules:?}"
        );
    }

    // 7. concurrent-subscription-in-transaction: live PG rejects CREATE SUBSCRIPTION inside tx with 25001.
    {
        let mut tx = cleanup.client.transaction().expect("begin sub-in-tx probe");
        let err = tx
            .batch_execute(
                "CREATE SUBSCRIPTION sm_cdc_tmp_sub CONNECTION 'host=127.0.0.1' PUBLICATION sm_cdc_pub_main;",
            )
            .expect_err("PG must reject CREATE SUBSCRIPTION inside transaction block");
        assert_eq!(
            err.as_db_error().map(|e| e.code().code()),
            Some("25001"),
            "expected SQLSTATE 25001 for CREATE SUBSCRIPTION inside transaction"
        );
        tx.rollback().expect("rollback sub-in-tx probe");

        let rules = analyze_rules(
            "BEGIN; CREATE SUBSCRIPTION sm_cdc_tmp_sub CONNECTION 'host=127.0.0.1' PUBLICATION sm_cdc_pub_main; COMMIT;",
        );
        assert!(
            rules
                .iter()
                .any(|r| r == "concurrent-subscription-in-transaction"),
            "expected concurrent-subscription-in-transaction, got: {rules:?}"
        );
    }

    // 8. subscription-uncoordinated-teardown
    {
        let rules = analyze_rules("DROP PUBLICATION sm_cdc_pub_main;");
        assert!(
            rules
                .iter()
                .any(|r| r == "subscription-uncoordinated-teardown"),
            "expected subscription-uncoordinated-teardown, got: {rules:?}"
        );
    }

    // 9. unreplicated-sequence-warning
    {
        let rules = analyze_rules(&format!(
            "ALTER TABLE {SCHEMA}.orders ADD COLUMN seq_id SERIAL;"
        ));
        assert!(
            rules.iter().any(|r| r == "unreplicated-sequence-warning"),
            "expected unreplicated-sequence-warning, got: {rules:?}"
        );
    }
}

#[test]
#[ignore = "requires a live local PostgreSQL database via DATABASE_URL"]
fn restricted_role_sync_degrades_gracefully_without_crashing() {
    let (_guard, database_url, mut client) = cdc_live_url_and_client();
    const SCHEMA: &str = "sm_cdc_restricted";
    const ROLE: &str = "sm_cdc_restricted_role";

    let cleanup = CdcCleanupGuard {
        client: &mut client,
        schema: SCHEMA,
        slot: "sm_cdc_unused_slot",
        pubs: &[],
        role: Some(ROLE),
    };

    let _ = cleanup.client.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {SCHEMA} CASCADE;
         DROP ROLE IF EXISTS {ROLE};"
    ));
    cleanup
        .client
        .batch_execute(&format!(
            "CREATE ROLE {ROLE} LOGIN PASSWORD 'sm_restricted_pw';
             CREATE SCHEMA {SCHEMA};
             CREATE TABLE {SCHEMA}.items (id integer PRIMARY KEY, label text);
             GRANT USAGE ON SCHEMA {SCHEMA} TO {ROLE};
             GRANT SELECT ON {SCHEMA}.items TO {ROLE};"
        ))
        .expect("seed restricted role fixture");

    // Build a connection URL using the restricted role on the same local host/port/db.
    let parsed: PostgresConfig = database_url.parse().expect("parse base DATABASE_URL");
    let dbname = parsed.get_dbname().unwrap_or("safe_migrate");
    let port = parsed.get_ports().first().copied().unwrap_or(5432);
    let existing_query = database_url.split_once('?').map(|(_, q)| q).unwrap_or("");
    let restricted_url = match parsed.get_hosts().first() {
        #[cfg(unix)]
        Some(postgres::config::Host::Unix(dir)) => {
            let host_q = format!("host={}", dir.display());
            if existing_query.is_empty() {
                format!("postgres://{ROLE}:sm_restricted_pw@/{dbname}?{host_q}&port={port}")
            } else {
                format!(
                    "postgres://{ROLE}:sm_restricted_pw@/{dbname}?{host_q}&port={port}&{existing_query}"
                )
            }
        }
        Some(postgres::config::Host::Tcp(h)) => {
            if existing_query.is_empty() {
                format!("postgres://{ROLE}:sm_restricted_pw@{h}:{port}/{dbname}")
            } else {
                format!("postgres://{ROLE}:sm_restricted_pw@{h}:{port}/{dbname}?{existing_query}")
            }
        }
        _ => {
            if existing_query.is_empty() {
                format!("postgres://{ROLE}:sm_restricted_pw@127.0.0.1:{port}/{dbname}")
            } else {
                format!(
                    "postgres://{ROLE}:sm_restricted_pw@127.0.0.1:{port}/{dbname}?{existing_query}"
                )
            }
        }
    };

    struct SlotRevokeGuard<'a> {
        client: &'a mut postgres::Client,
    }
    impl Drop for SlotRevokeGuard<'_> {
        fn drop(&mut self) {
            let _ = self.client.batch_execute(
                "GRANT SELECT ON pg_catalog.pg_replication_slots TO PUBLIC;
                 DROP PUBLICATION IF EXISTS sm_cdc_restricted_pub;",
            );
        }
    }
    cleanup
        .client
        .batch_execute(&format!(
            "DROP PUBLICATION IF EXISTS sm_cdc_restricted_pub;
             CREATE PUBLICATION sm_cdc_restricted_pub FOR TABLE {SCHEMA}.items;
             REVOKE SELECT ON pg_catalog.pg_replication_slots FROM PUBLIC;"
        ))
        .expect("revoke pg_replication_slots SELECT from PUBLIC");
    let _revoke_guard = SlotRevokeGuard {
        client: cleanup.client,
    };

    let cache = sync_v13_cache(&restricted_url, &[SCHEMA.to_string()]);
    assert!(
        cache
            .relations
            .contains_key(&crate::_internal::ast::identifiers::ObjectId::new(
                SCHEMA, "items"
            )),
        "restricted role must still sync accessible schema relations cleanly"
    );
    assert_eq!(
        cache.capability_bits & CAPABILITY_LOGICAL_SLOTS,
        0,
        "restricted role without pg_replication_slots access must clear CAPABILITY_LOGICAL_SLOTS"
    );
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    engine
        .analyze("DROP PUBLICATION sm_cdc_restricted_pub;", &mut state)
        .expect("analyze DROP PUBLICATION under restricted cache");
    assert!(
        state
            .not_evaluated()
            .iter()
            .any(|ne| ne.rule_id == "subscription-uncoordinated-teardown"),
        "DROP PUBLICATION under restricted cache must mark subscription-uncoordinated-teardown not_evaluated: {:?}",
        state.not_evaluated()
    );
}
