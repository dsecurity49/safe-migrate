use crate::common::database_hosts_are_local;
use std::fs;
use std::io::Read;

use safe_migrate::_internal::analysis::expr_ir::ExprIr;
use safe_migrate::_internal::analysis::facts::{
    ConnectionTarget, PublicationObjectFact, PublicationRowFilter, PublicationScope,
};
use safe_migrate::_internal::analysis::graph::DependencyKind;
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::db::cache::{CACHE_MAGIC, CatalogFamily, DbCacheVersioned};
use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
use safe_migrate::_internal::model::constraint::ConstraintKind;
use safe_migrate::_internal::model::function::{
    FunctionOverlay, RoutineKind, SecurityMode, Volatility,
};
use safe_migrate::_internal::model::index::{IndexKeyKind, IndexPredicate};
use safe_migrate::_internal::model::replication::{PublicationOverlay, SubscriptionOverlay};
use safe_migrate::_internal::model::types::TypeKind;
use safe_migrate::_internal::sync::sync_cache;
use safe_migrate::api::Config;

const SCHEMA: &str = "sm_v7_catalog";
const SECOND_SCHEMA: &str = "sm_v7_catalog_extra";
const PUBLICATION: &str = "sm_v7_catalog_publication";
const SCHEMA_PUBLICATION: &str = "sm_v7_schema_publication";
const SUBSCRIPTION: &str = "sm_v7_catalog_subscription";
const CONNECTED_SUBSCRIPTION: &str = "sm_v7_connected_subscription";
const CONNECTION_SENTINEL: &str = "sm_v7_connection_secret_must_not_enter_cache";

fn cleanup(client: &mut postgres::Client) {
    // Drop the slot-less catalog subscription first so a remote slot failure on
    // CONNECTED_SUBSCRIPTION can never leave SUBSCRIPTION orphaned.
    for subscription in [SUBSCRIPTION, CONNECTED_SUBSCRIPTION] {
        let exists: bool = client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_subscription WHERE subname = $1)",
                &[&subscription],
            )
            .expect("check live catalog subscription")
            .get(0);
        if exists {
            // DROP SUBSCRIPTION is one of PostgreSQL's commands that must be
            // executed outside a transaction.  Send each statement as its
            // own simple query; combining it with ALTER in batch_execute can
            // make the server treat the command string as a transaction block.
            let _ = client.batch_execute(&format!("ALTER SUBSCRIPTION {subscription} DISABLE;"));
            if subscription != CONNECTED_SUBSCRIPTION {
                client
                    .batch_execute(&format!(
                        "ALTER SUBSCRIPTION {subscription} SET (slot_name = NONE);"
                    ))
                    .expect("detach live catalog replication slot");
                client
                    .batch_execute(&format!("DROP SUBSCRIPTION {subscription};"))
                    .expect("remove live catalog subscription");
            } else if client
                .batch_execute(&format!("DROP SUBSCRIPTION {subscription};"))
                .is_err()
            {
                let _ = client.batch_execute(&format!(
                    "ALTER SUBSCRIPTION {subscription} SET (slot_name = NONE);"
                ));
                client
                    .batch_execute(&format!("DROP SUBSCRIPTION {subscription};"))
                    .expect("remove connected live catalog subscription after detaching slot");
            }
        }
    }
    client
        .batch_execute(&format!(
            "DROP PUBLICATION IF EXISTS {PUBLICATION};
             DROP PUBLICATION IF EXISTS {SCHEMA_PUBLICATION};
             DROP SCHEMA IF EXISTS {SCHEMA} CASCADE;
             DROP SCHEMA IF EXISTS {SECOND_SCHEMA} CASCADE;"
        ))
        .expect("remove live catalog objects");
}

struct CatalogCleanup(postgres::Config);

impl Drop for CatalogCleanup {
    fn drop(&mut self) {
        if let Ok(mut client) = self.0.connect(postgres::NoTls) {
            cleanup(&mut client);
        }
    }
}

struct PublisherCleanup(postgres::Config);

impl Drop for PublisherCleanup {
    fn drop(&mut self) {
        if let Ok(mut client) = self.0.connect(postgres::NoTls) {
            cleanup_publisher(&mut client);
        }
    }
}

fn decode_cache(path: &std::path::Path) -> (crate::_internal::db::cache::DbCache, Vec<u8>) {
    let encoded = fs::read(path).expect("read synchronized cache");
    let mut decoder = zstd::stream::Decoder::new(encoded.as_slice()).expect("decode cache zstd");
    let mut payload = Vec::new();
    decoder
        .read_to_end(&mut payload)
        .expect("read decoded cache payload");
    let v7_payload = payload
        .strip_prefix(CACHE_MAGIC)
        .expect("catalog sync must write a V8 cache");
    let config = bincode::config::standard().with_variable_int_encoding();
    let (versioned, bytes_read): (DbCacheVersioned, usize) =
        bincode::serde::decode_from_slice(v7_payload, config).expect("decode V8 cache");
    assert_eq!(bytes_read, v7_payload.len());
    let Ok(cache) = versioned.into_cache() else {
        panic!("catalog sync must encode the V8 cache variant");
    };
    (cache, payload)
}

fn live_database(database_url: &str) -> (postgres::Config, String, i32) {
    let database_config: postgres::Config = database_url
        .parse()
        .expect("live catalog DATABASE_URL is invalid");
    assert!(
        database_hosts_are_local(&database_config),
        "live catalog sync accepts only localhost or Unix-socket databases"
    );
    let mut client = database_config
        .connect(postgres::NoTls)
        .expect("connect for live catalog sync");
    let identity = client
        .query_one(
            "SELECT current_database(), current_user, current_setting('server_version_num')::int",
            &[],
        )
        .expect("identify live catalog database");
    let database: String = identity.get(0);
    let owner: String = identity.get(1);
    let version: i32 = identity.get(2);
    assert_eq!(
        database, "safe_migrate",
        "live catalog sync refuses to modify a database not named safe_migrate"
    );
    (database_config, owner, version)
}

fn seed_catalog(client: &mut postgres::Client, version: i32) {
    cleanup(client);
    client
        .batch_execute(&format!(
            "CREATE SCHEMA {SCHEMA};
             CREATE SCHEMA {SECOND_SCHEMA};
             CREATE TABLE {SCHEMA}.entries (
               id integer PRIMARY KEY,
               note text,
               score integer,
               period int4range,
               CONSTRAINT entries_note_check CHECK (note IS NOT NULL)
             );
             CREATE TABLE {SCHEMA}.entry_refs (
               entry_id integer NOT NULL REFERENCES {SCHEMA}.entries(id)
             );
             CREATE UNIQUE INDEX entries_note_key ON {SCHEMA}.entries(note);
             CREATE INDEX entries_note_partial_key ON {SCHEMA}.entries(id)
               WHERE note IS NOT NULL;
             CREATE INDEX entries_note_expression_idx ON {SCHEMA}.entries((lower(note)));
             CREATE INDEX entries_id_include_idx ON {SCHEMA}.entries(id) INCLUDE (note);
             CREATE STATISTICS {SCHEMA}.entries_note_score_stats (dependencies, ndistinct)
               ON note, score FROM {SCHEMA}.entries;
             ALTER STATISTICS {SCHEMA}.entries_note_score_stats SET STATISTICS 250;
             CREATE TABLE {SCHEMA}.view_source (id integer, note text, unused text);
             CREATE TABLE {SCHEMA}.generated_source (
               source integer,
               derived integer GENERATED ALWAYS AS (source * 2) STORED
             );
             CREATE SEQUENCE {SCHEMA}.standalone_default_seq;
             SELECT nextval('{SCHEMA}.standalone_default_seq'::regclass);
             CREATE TABLE {SCHEMA}.default_source (
               value integer DEFAULT nextval('{SCHEMA}.standalone_default_seq'::regclass)
             );
             CREATE VIEW {SCHEMA}.entry_projection AS
               SELECT id, note FROM {SCHEMA}.view_source;
             CREATE TABLE {SCHEMA}.inheritance_parent (id integer);
             CREATE TABLE {SCHEMA}.inheritance_child (extra text)
               INHERITS ({SCHEMA}.inheritance_parent);
             CREATE TABLE {SCHEMA}.partition_root (id integer) PARTITION BY RANGE (id);
             CREATE TABLE {SCHEMA}.partition_leaf PARTITION OF {SCHEMA}.partition_root
               FOR VALUES FROM (0) TO (100);
             CREATE TABLE {SECOND_SCHEMA}.audit_entries (id integer PRIMARY KEY);
             CREATE FUNCTION {SCHEMA}.with_out(value integer, OUT doubled integer)
               LANGUAGE sql IMMUTABLE AS 'SELECT value * 2';
             CREATE FUNCTION {SCHEMA}.partition_audit() RETURNS trigger
               LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
             CREATE TRIGGER partition_audit AFTER INSERT ON {SCHEMA}.partition_root
               FOR EACH ROW EXECUTE FUNCTION {SCHEMA}.partition_audit();
             CREATE PROCEDURE {SCHEMA}.record_value(value integer)
               LANGUAGE sql AS 'SELECT value';
             CREATE FUNCTION {SCHEMA}.add_values(state integer, value integer)
               RETURNS integer LANGUAGE sql IMMUTABLE
               AS 'SELECT COALESCE(state, 0) + value';
             CREATE AGGREGATE {SCHEMA}.total(integer) (
                SFUNC = {SCHEMA}.add_values,
                STYPE = integer,
                INITCOND = '0'
             );
             CREATE AGGREGATE {SCHEMA}.pctl(double precision ORDER BY double precision) (
                SFUNC = float8pl,
                STYPE = double precision,
                FINALFUNC = float8pl
             );
             CREATE DOMAIN {SCHEMA}.positive_score AS integer CHECK (VALUE > 0);
             CREATE DOMAIN {SCHEMA}.positive_scores AS integer[] CHECK (VALUE IS NOT NULL);
             CREATE TYPE {SCHEMA}.mood AS ENUM ('calm', 'anxious');
             CREATE TYPE {SCHEMA}.score_span AS RANGE (subtype = float8);
             CREATE TYPE {SCHEMA}.reading AS (value integer, taken_at timestamp);
             CREATE FUNCTION {SCHEMA}.win_rank() RETURNS bigint
               AS 'window_row_number' LANGUAGE internal WINDOW;"
        ))
        .expect("create live routine catalog");

    let publication_sql = if version >= 180_000 {
        format!(
            "CREATE PUBLICATION {PUBLICATION}
               FOR TABLE {SCHEMA}.entries (id) WHERE (id > 0)
               WITH (publish = 'insert, update', publish_generated_columns = stored);
             CREATE PUBLICATION {SCHEMA_PUBLICATION}
               FOR TABLES IN SCHEMA {SECOND_SCHEMA};"
        )
    } else if version >= 150_000 {
        format!(
            "CREATE PUBLICATION {PUBLICATION}
               FOR TABLE {SCHEMA}.entries (id) WHERE (id > 0)
               WITH (publish = 'insert, update');
             CREATE PUBLICATION {SCHEMA_PUBLICATION}
               FOR TABLES IN SCHEMA {SECOND_SCHEMA};"
        )
    } else {
        format!(
            "CREATE PUBLICATION {PUBLICATION}
               FOR TABLE {SCHEMA}.entries
               WITH (publish = 'insert, update');"
        )
    };
    client
        .batch_execute(&publication_sql)
        .expect("create live publication catalog");
    let mut subscription_options = vec![
        "connect = false",
        "slot_name = NONE",
        "binary = true",
        "streaming = off",
        "synchronous_commit = local",
    ];
    if version >= 150_000 {
        subscription_options.extend(["two_phase = false", "disable_on_error = true"]);
    }
    if version >= 160_000 {
        subscription_options.extend([
            "password_required = false",
            "run_as_owner = true",
            "origin = none",
        ]);
    }
    if version >= 170_000 {
        subscription_options.push("failover = false");
    }
    client
        .batch_execute(&format!(
            "CREATE SUBSCRIPTION {SUBSCRIPTION}
               CONNECTION 'host=127.0.0.1 port=1 dbname=publisher user=replicator password={CONNECTION_SENTINEL}'
               PUBLICATION remote_publication
               WITH ({});",
            subscription_options.join(", ")
        ))
        .expect("create disconnected live subscription");
}

fn same_type_kind(left: &TypeKind, right: &TypeKind) -> bool {
    std::mem::discriminant(left) == std::mem::discriminant(right)
}

fn inspect_cache(path: &std::path::Path) -> serde_json::Value {
    let mut command = crate::common::safe_migrate_command();
    let output = command
        .arg("cache")
        .arg("inspect")
        .arg("--cache")
        .arg(path)
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    serde_json::from_slice(&output).expect("cache inspect JSON")
}

fn attributes(
    values: &[safe_migrate::_internal::analysis::facts::AttributeFact],
) -> std::collections::BTreeMap<&str, &str> {
    values
        .iter()
        .map(|attribute| {
            (
                attribute.name.as_str(),
                attribute.value.as_deref().unwrap_or(""),
            )
        })
        .collect()
}

fn assert_routine_matches(
    state: &AnalysisState,
    cache: &crate::_internal::db::cache::DbCache,
    id: &ObjectId,
) {
    let Some(FunctionOverlay::Present(simulated)) = state.local.functions.get(id) else {
        panic!("simulator routine {id} is not present");
    };
    let synchronized = cache
        .functions
        .get(id)
        .unwrap_or_else(|| panic!("PostgreSQL routine {id} is not present"));
    let mut simulated = simulated.clone();
    simulated.arg_type_ids.clear();
    simulated.return_type_id = None;
    assert_eq!(&simulated, synchronized, "routine state differs for {id}");
}

fn assert_publication_matches(
    state: &AnalysisState,
    cache: &crate::_internal::db::cache::DbCache,
    name: &str,
) {
    let Some(PublicationOverlay::Present(simulated)) = state.local.publications.get(name) else {
        panic!("simulator publication {name} is not present");
    };
    let synchronized = cache
        .publications
        .get(name)
        .unwrap_or_else(|| panic!("PostgreSQL publication {name} is not present"));
    let mut simulated = simulated.clone();
    simulated.generation = 0;
    simulated
        .params
        .sort_by(|left, right| left.name.cmp(&right.name));
    let mut synchronized = synchronized.clone();
    synchronized
        .params
        .sort_by(|left, right| left.name.cmp(&right.name));
    assert_eq!(
        simulated, synchronized,
        "publication state differs for {name}"
    );
}

fn assert_subscription_matches(
    state: &AnalysisState,
    cache: &crate::_internal::db::cache::DbCache,
    name: &str,
) {
    let Some(SubscriptionOverlay::Present(simulated)) = state.local.subscriptions.get(name) else {
        panic!("simulator subscription {name} is not present");
    };
    let synchronized = cache
        .subscriptions
        .get(name)
        .unwrap_or_else(|| panic!("PostgreSQL subscription {name} is not present"));
    let mut simulated = simulated.clone();
    simulated.generation = 0;
    if let Some(params) = &mut simulated.params {
        params.sort_by(|left, right| left.name.cmp(&right.name));
    }
    let mut synchronized = synchronized.clone();
    if let Some(params) = &mut synchronized.params {
        params.sort_by(|left, right| left.name.cmp(&right.name));
    }
    assert_eq!(
        simulated, synchronized,
        "subscription state differs for {name}"
    );
}

fn cleanup_publisher(client: &mut postgres::Client) {
    client
        .batch_execute(&format!(
            "DROP PUBLICATION IF EXISTS {PUBLICATION};
             DROP SCHEMA IF EXISTS {SCHEMA} CASCADE;"
        ))
        .expect("remove publisher fixtures");
}

#[test]
fn live_catalog_database_guard_accepts_only_local_hosts() {
    for value in [
        "host=/tmp dbname=safe_migrate",
        "host=localhost dbname=safe_migrate",
        "host=127.0.0.1 dbname=safe_migrate",
        "host=::1 dbname=safe_migrate",
    ] {
        let config: postgres::Config = value.parse().unwrap();
        assert!(database_hosts_are_local(&config), "{value}");
    }
    for value in [
        "host=db.internal.example dbname=safe_migrate",
        "host=127.0.0.1.attacker.example dbname=safe_migrate",
        "host=localhost hostaddr=10.0.0.5 dbname=safe_migrate",
    ] {
        let config: postgres::Config = value.parse().unwrap();
        assert!(!database_hosts_are_local(&config), "{value}");
    }
}

#[test]
#[ignore = "requires a live local PostgreSQL database via DATABASE_URL"]
fn live_sync_preserves_routine_and_replication_catalogs_without_connection_secrets() {
    let guard = crate::internal_tests::live_database_test_lock();
    let (database_config, expected_owner, version) = live_database(
        &guard
            .url()
            .expect("DATABASE_URL is required for live catalog sync"),
    );
    let _cleanup = CatalogCleanup(database_config.clone());
    let mut client = database_config
        .connect(postgres::NoTls)
        .expect("connect for live catalog sync");

    seed_catalog(&mut client, version);

    let temp_dir = tempfile::tempdir().expect("create live catalog temp directory");
    let cache_path = temp_dir.path().join("catalog.cache");
    sync_cache(&cache_path, None, false).expect("sync seeded live catalog");
    let (cache, decoded_payload) = decode_cache(&cache_path);

    let entry_id = safe_migrate::_internal::ast::identifiers::ObjectId::new(SCHEMA, "entries");
    let entry_ref_id =
        safe_migrate::_internal::ast::identifiers::ObjectId::new(SCHEMA, "entry_refs");
    let view_source_id = ObjectId::new(SCHEMA, "view_source");
    let foreign_key = cache
        .foreign_keys
        .iter()
        .find(|key| key.from_table == entry_ref_id && key.to_table == entry_id)
        .expect("synchronized entry_refs foreign key");
    assert_eq!(foreign_key.from_columns, ["entry_id"]);
    assert_eq!(foreign_key.to_columns, ["id"]);
    assert!(cache.constraint_dependencies.iter().any(|dependency| {
        dependency.table_id == entry_id
            && dependency.constraint_name == "entries_note_check"
            && dependency.columns == ["note"]
    }));
    let generated_table = ObjectId::new(SCHEMA, "generated_source");
    assert!(
        cache
            .generated_column_dependencies
            .iter()
            .any(|dependency| {
                dependency.table_id == generated_table
                    && dependency.column_name == "derived"
                    && dependency.depends_on_column == "source"
            })
    );
    let default_table = ObjectId::new(SCHEMA, "default_source");
    let default_sequence = ObjectId::new(SCHEMA, "standalone_default_seq");
    let sequence = cache
        .sequences
        .get(&default_sequence)
        .expect("synchronized standalone sequence");
    assert_eq!(sequence.runtime.last_value, Some(1));
    assert_eq!(sequence.runtime.is_called, Some(true));
    assert!(!sequence.runtime_exact);
    assert!(
        cache
            .default_sequence_dependencies
            .iter()
            .any(|dependency| {
                dependency.table_id == default_table
                    && dependency.column_name == "value"
                    && dependency.sequence_id == default_sequence
            })
    );
    assert!(cache.constraint_keys.iter().any(|key| {
        key.table_id == entry_id
            && key.is_primary
            && key.columns == ["id"]
            && key.constraint_name == "entries_pkey"
    }));
    let simple_unique = cache
        .indexes
        .iter()
        .find(|index| index.index_id == ObjectId::new(SCHEMA, "entries_note_key"))
        .expect("synchronized simple unique index");
    let definition = &simple_unique.definition;
    assert_eq!(definition.method.as_deref(), Some("btree"));
    assert_eq!(definition.key_column_names(), ["note"]);
    assert!(definition.included_column_names().is_empty());
    assert!(!definition.has_expression_keys());
    assert!(!definition.has_predicate());
    assert!(definition.unique);
    assert!(definition.is_usable());
    // A plain single-column index names no explicit opclass, collation or
    // order, so every key must come back completely default.
    assert!(definition.keys.iter().all(|key| key.is_plain()));
    let partial = cache
        .indexes
        .iter()
        .find(|index| index.index_id == ObjectId::new(SCHEMA, "entries_note_partial_key"))
        .expect("synchronized partial index");
    assert_eq!(
        partial.definition.predicate,
        IndexPredicate::Catalog(ExprIr::BinaryOp {
            left: Box::new(ExprIr::ColumnRef("note".into())),
            op: "IS NOT".into(),
            right: Box::new(ExprIr::Literal("NULL".into())),
        })
    );
    assert_eq!(partial.definition.key_column_names(), ["id"]);
    assert_eq!(partial.dependency_columns, ["id", "note"]);
    assert!(partial.dependency_columns_known);
    let expression = cache
        .indexes
        .iter()
        .find(|index| index.index_id == ObjectId::new(SCHEMA, "entries_note_expression_idx"))
        .expect("synchronized expression index");
    // An expression key names no column, yet the key is still present and
    // counted. The old model recorded no key column here, which is what let two
    // different expression indexes compare equal.
    assert!(expression.definition.has_expression_keys());
    assert!(
        expression.definition.keys.len() > expression.definition.key_column_names().len(),
        "expression keys must still occupy key positions"
    );
    assert_eq!(
        expression.definition.keys[0].kind,
        IndexKeyKind::CatalogExpression(ExprIr::FunctionCall {
            name: "lower".into(),
            args: vec![ExprIr::ColumnRef("note".into())],
        })
    );
    assert_eq!(expression.dependency_columns, ["note"]);
    assert!(expression.dependency_columns_known);
    assert!(cache.indexes.iter().any(|index| {
        index.index_id == ObjectId::new(SCHEMA, "entries_id_include_idx")
            && index.definition.included_column_names() == ["note"]
    }));
    let extended_statistics = cache
        .relations
        .get(&entry_id)
        .and_then(|relation| {
            relation
                .extended_statistics
                .get(&ObjectId::new(SCHEMA, "entries_note_score_stats"))
        })
        .expect("synchronized extended statistics");
    assert_eq!(extended_statistics.kinds, ["d", "f"]);
    assert_eq!(extended_statistics.columns, ["note", "score"]);
    assert_eq!(extended_statistics.target, Some(250));
    let parent_trigger_id = ObjectId::new(SCHEMA, "partition_root\0partition_audit");
    assert!(cache.triggers.iter().any(|trigger| {
        trigger.table_id == ObjectId::new(SCHEMA, "partition_root")
            && trigger.trigger_id.name == "partition_audit"
            && trigger.row_level
            && trigger.parent_trigger_id.is_none()
    }));
    assert!(cache.triggers.iter().any(|trigger| {
        trigger.table_id == ObjectId::new(SCHEMA, "partition_leaf")
            && trigger.trigger_id.name == "partition_audit"
            && trigger.row_level
            && trigger.parent_trigger_id.as_ref() == Some(&parent_trigger_id)
    }));
    for column in ["id", "note"] {
        assert!(cache.dependencies.iter().any(|dependency| {
            dependency.dependent == ObjectId::new(SCHEMA, "entry_projection")
                && dependency.referenced == view_source_id
                && dependency.referenced_column.as_deref() == Some(column)
        }));
    }
    assert!(cache.inheritances.iter().any(|inheritance| {
        inheritance.child == ObjectId::new(SCHEMA, "inheritance_child")
            && inheritance.parent == ObjectId::new(SCHEMA, "inheritance_parent")
            && inheritance.sequence == 1
            && !inheritance.is_partition
            && !inheritance.detach_pending
    }));
    assert!(cache.inheritances.iter().any(|inheritance| {
        inheritance.child == ObjectId::new(SCHEMA, "partition_leaf")
            && inheritance.parent == ObjectId::new(SCHEMA, "partition_root")
            && inheritance.sequence == 1
            && inheritance.is_partition
            && !inheritance.detach_pending
    }));
    let mut hydrated_state = AnalysisState::new(cache.clone());
    assert!(hydrated_state.local.graph.edges().iter().any(|edge| {
        matches!(
            edge.kind,
            safe_migrate::_internal::analysis::graph::DependencyKind::InheritanceOf
        ) && edge.dependent == ObjectId::new(SCHEMA, "inheritance_child")
            && edge.referenced == ObjectId::new(SCHEMA, "inheritance_parent")
    }));
    assert!(hydrated_state.local.graph.edges().iter().any(|edge| {
        matches!(
            edge.kind,
            safe_migrate::_internal::analysis::graph::DependencyKind::PartitionOf
        ) && edge.dependent == ObjectId::new(SCHEMA, "partition_leaf")
            && edge.referenced == ObjectId::new(SCHEMA, "partition_root")
    }));
    let findings = SafeMigrateEngine::new(Config::default())
        .analyze(
            &format!("ALTER TABLE {SCHEMA}.view_source DROP COLUMN unused;"),
            &mut hydrated_state,
        )
        .expect("analyze catalog-proven unrelated view column drop");
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "unrelated synchronized view column drop must not conflict: {findings:?}"
    );
    assert_eq!(
        hydrated_state.local.confidence,
        safe_migrate::_internal::analysis::state::Confidence::Exact,
        "unrelated synchronized view column drop tainted state: {:?}",
        hydrated_state.evidence()
    );
    assert!(
        hydrated_state
            .get_relation(&view_source_id)
            .is_some_and(|relation| match relation {
                safe_migrate::_internal::model::relation::RelationOverlay::Present(table) => {
                    !table.has_column("unused")
                }
                safe_migrate::_internal::model::relation::RelationOverlay::Dropped => false,
            })
    );

    let mut cascade_state = AnalysisState::new(cache.clone());
    let findings = SafeMigrateEngine::new(Config::default())
        .analyze(
            &format!("ALTER TABLE {SCHEMA}.view_source DROP COLUMN note CASCADE;"),
            &mut cascade_state,
        )
        .expect("analyze catalog-proven view-column cascade");
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "synchronized view column cascade must not conflict: {findings:?}"
    );
    assert!(matches!(
        cascade_state.get_relation(&ObjectId::new(SCHEMA, "entry_projection")),
        Some(safe_migrate::_internal::model::relation::RelationOverlay::Dropped)
    ));

    let routine_kinds = cache
        .functions
        .values()
        .filter(|routine| routine.id.schema == SCHEMA)
        .map(|routine| routine.routine_kind)
        .collect::<Vec<_>>();
    for expected in [
        RoutineKind::Function,
        RoutineKind::Procedure,
        RoutineKind::Aggregate,
        RoutineKind::Window,
    ] {
        assert!(
            routine_kinds.contains(&expected),
            "synchronized routines omitted {expected:?} on PostgreSQL {version}"
        );
    }
    assert!(cache.functions.contains_key(
        &safe_migrate::_internal::ast::identifiers::ObjectId::new(SCHEMA, "with_out(integer)")
    ));
    let ordered_aggregate = cache
        .functions
        .get(&ObjectId::new(
            SCHEMA,
            "pctl(double precision,double precision)",
        ))
        .expect("synchronized ordered-set aggregate");
    assert_eq!(ordered_aggregate.routine_kind, RoutineKind::Aggregate);
    let ordered_metadata = ordered_aggregate
        .aggregate
        .expect("ordered-set aggregate metadata");
    assert_eq!(
        ordered_metadata.kind,
        safe_migrate::_internal::model::aggregate::AggregateKind::OrderedSet
    );
    assert_eq!(ordered_metadata.direct_count, 1);
    for (name, kind, args, result, volatility, language) in [
        (
            "with_out(integer)",
            RoutineKind::Function,
            vec!["integer"],
            "integer",
            Volatility::Immutable,
            "sql",
        ),
        (
            "record_value(integer)",
            RoutineKind::Procedure,
            vec!["integer"],
            "",
            Volatility::Volatile,
            "sql",
        ),
        (
            "add_values(integer,integer)",
            RoutineKind::Function,
            vec!["integer", "integer"],
            "integer",
            Volatility::Immutable,
            "sql",
        ),
        (
            "total(integer)",
            RoutineKind::Aggregate,
            vec!["integer"],
            "integer",
            Volatility::Immutable,
            "internal",
        ),
        (
            "win_rank()",
            RoutineKind::Window,
            Vec::new(),
            "bigint",
            Volatility::Volatile,
            "internal",
        ),
    ] {
        let routine = cache
            .functions
            .get(&ObjectId::new(SCHEMA, name))
            .unwrap_or_else(|| panic!("synchronized routine {name}"));
        assert_eq!(routine.routine_kind, kind, "routine kind for {name}");
        assert_eq!(
            routine.arg_types,
            args.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "argument types for {name}"
        );
        assert_eq!(routine.return_type, result, "return type for {name}");
        assert_eq!(routine.volatility, volatility, "volatility for {name}");
        assert_eq!(routine.language, language, "language for {name}");
        assert_eq!(
            routine.security,
            SecurityMode::Invoker,
            "security for {name}"
        );
        assert_eq!(
            routine.internal_type_owner, None,
            "only a range type owns its constructors, so {name} must not be owned"
        );
    }

    let plpgsql = cache
        .extensions
        .get("plpgsql")
        .expect("synchronized plpgsql extension");
    assert_eq!(plpgsql.schema.as_deref(), Some("pg_catalog"));
    assert!(!plpgsql.members.is_empty());
    assert!(
        !plpgsql.members_complete,
        "plpgsql owns unmodeled catalog classes such as pg_language"
    );

    // `Types` coverage is what lets the analyzer assert a type is absent, so
    // every independently-nameable typtype must reach the cache. PostgreSQL
    // auto-creates a multirange alongside each range.
    for (name, expected_kind) in [
        ("mood", TypeKind::Enum { variants: vec![] }),
        (
            "positive_score",
            TypeKind::Domain {
                base_type: "integer".into(),
                base_type_id: None,
                collation: None,
                collation_id: None,
                default: None,
                default_text: None,
                not_null: false,
                not_null_constraint: None,
                constraints: Default::default(),
            },
        ),
        ("reading", TypeKind::Composite { fields: vec![] }),
        (
            "score_span",
            TypeKind::Range {
                subtype: Some("int4".to_string()),
                subtype_id: None,
                multirange: Some(ObjectId::new(SCHEMA, "score_span_multirange")),
                collation: None,
                collation_id: None,
                opclass: None,
                opclass_id: None,
                canonical: None,
                canonical_id: None,
                subtype_diff: None,
                subtype_diff_id: None,
            },
        ),
        (
            "score_span_multirange",
            TypeKind::Multirange {
                range: Some(ObjectId::new(SCHEMA, "score_span")),
            },
        ),
    ] {
        let type_state = cache
            .types
            .get(&ObjectId::new(SCHEMA, name))
            .unwrap_or_else(|| panic!("synchronized type {SCHEMA}.{name}"));
        // Only the variant is compared; the modeled payload is asserted
        // separately so this check cannot drift with layout changes.
        assert!(
            same_type_kind(&type_state.kind, &expected_kind),
            "type kind for {SCHEMA}.{name}: got {:?}",
            type_state.kind
        );
    }

    let domain = cache
        .types
        .get(&ObjectId::new(SCHEMA, "positive_score"))
        .expect("synchronized domain");
    let TypeKind::Domain {
        base_type,
        constraints,
        not_null,
        ..
    } = &domain.kind
    else {
        panic!("positive_score must be a domain");
    };
    assert_eq!(base_type, "integer");
    assert!(!not_null);
    let check = constraints
        .get("positive_score_check")
        .expect("synchronized domain check");
    assert!(check.validated);
    assert_eq!(check.expression_text.as_deref(), Some("(VALUE > 0)"));

    let array_domain = cache
        .types
        .get(&ObjectId::new(SCHEMA, "positive_scores"))
        .expect("synchronized array domain");
    let TypeKind::Domain { base_type, .. } = &array_domain.kind else {
        panic!("positive_scores must be a domain");
    };
    assert_eq!(base_type, "integer[]");

    let builtins = cache
        .builtin_types
        .as_ref()
        .expect("synchronized built-in types");
    assert!(builtins.resolve("text").expect("text").collatable);
    assert!(builtins.resolve("varchar").expect("varchar").collatable);
    assert!(!builtins.resolve("int4").expect("int4").collatable);

    // PostgreSQL records the range constructor as an internal part of the
    // range type, so the type owns it rather than the reverse.
    let constructor = cache
        .functions
        .get(&ObjectId::new(
            SCHEMA,
            "score_span(double precision,double precision)",
        ))
        .expect("synchronized range constructor");
    assert_eq!(
        constructor.internal_type_owner,
        Some(ObjectId::new(SCHEMA, "score_span")),
        "range constructor ownership"
    );

    let publication = cache
        .publications
        .get(PUBLICATION)
        .expect("synchronized publication");
    assert_eq!(publication.owner.as_deref(), Some(expected_owner.as_str()));
    assert_eq!(publication.name, PUBLICATION);
    assert_eq!(publication.generation, 0);
    let publication_params = attributes(&publication.params);
    let mut expected_publication_params = std::collections::BTreeMap::from([
        ("publish", "insert, update"),
        ("publish_via_partition_root", "false"),
    ]);
    if version >= 180_000 {
        expected_publication_params.insert("publish_generated_columns", "stored");
    }
    assert_eq!(publication_params, expected_publication_params);
    let PublicationScope::Explicit(objects) = &publication.scope else {
        panic!("seeded publication must have explicit scope");
    };
    let table = objects
        .iter()
        .find_map(|object| match object {
            PublicationObjectFact::Table {
                name,
                columns,
                row_filter,
                ..
            } if name.name.resolve() == "entries" => Some((columns, row_filter)),
            _ => None,
        })
        .expect("synchronized publication table");
    if version >= 150_000 {
        assert_eq!(table.0.as_deref(), Some(["id".to_string()].as_slice()));
        assert!(matches!(
            table.1,
            Some(PublicationRowFilter::CatalogSql(filter)) if filter.contains("id")
        ));
        let schema_publication = cache
            .publications
            .get(SCHEMA_PUBLICATION)
            .expect("synchronized schema publication");
        assert!(matches!(
            &schema_publication.scope,
            PublicationScope::Explicit(schema_objects)
                if schema_objects.iter().any(|object| matches!(
                    object,
                    PublicationObjectFact::SchemaTables { schema, .. }
                        if schema == SECOND_SCHEMA
                ))
        ));
    } else {
        assert!(table.0.is_none());
        assert!(table.1.is_none());
    }

    let subscription = cache
        .subscriptions
        .get(SUBSCRIPTION)
        .expect("synchronized subscription");
    assert_eq!(subscription.name, SUBSCRIPTION);
    assert_eq!(subscription.owner.as_deref(), Some(expected_owner.as_str()));
    assert_eq!(subscription.connection, ConnectionTarget::Redacted);
    assert!(!subscription.enabled);
    assert!(subscription.slot_name.is_none());
    assert_eq!(subscription.publications, ["remote_publication"]);
    assert_eq!(subscription.generation, 0);
    let subscription_params = attributes(
        subscription
            .params
            .as_deref()
            .expect("synchronized subscription parameters"),
    );
    let mut expected_subscription_params = std::collections::BTreeMap::from([
        ("binary", "true"),
        ("streaming", "false"),
        ("synchronous_commit", "local"),
    ]);
    if version >= 150_000 {
        expected_subscription_params.insert("two_phase", "false");
        expected_subscription_params.insert("disable_on_error", "true");
    }
    if version >= 160_000 {
        expected_subscription_params.insert("password_required", "false");
        expected_subscription_params.insert("run_as_owner", "true");
        expected_subscription_params.insert("origin", "none");
    }
    if version >= 170_000 {
        expected_subscription_params.insert("failover", "false");
    }
    if version >= 190_000 {
        expected_subscription_params.insert("retain_dead_tuples", "false");
        expected_subscription_params.insert("skip_lsn", "0/00000000");
        expected_subscription_params.insert("wal_receiver_timeout", "-1");
    }
    assert_eq!(subscription_params, expected_subscription_params);
    assert!(
        !decoded_payload
            .windows(CONNECTION_SENTINEL.len())
            .any(|bytes| bytes == CONNECTION_SENTINEL.as_bytes()),
        "subscription connection information entered the decoded cache"
    );

    let inspection = inspect_cache(&cache_path);
    let contents = &inspection["contents"];
    for (field, expected) in [
        (
            "functions",
            cache
                .functions
                .values()
                .filter(|routine| routine.routine_kind == RoutineKind::Function)
                .count(),
        ),
        (
            "procedures",
            cache
                .functions
                .values()
                .filter(|routine| routine.routine_kind == RoutineKind::Procedure)
                .count(),
        ),
        (
            "aggregates",
            cache
                .functions
                .values()
                .filter(|routine| routine.routine_kind == RoutineKind::Aggregate)
                .count(),
        ),
        (
            "window_functions",
            cache
                .functions
                .values()
                .filter(|routine| routine.routine_kind == RoutineKind::Window)
                .count(),
        ),
        ("publications", cache.publications.len()),
        ("subscriptions", cache.subscriptions.len()),
        ("inheritances", cache.inheritances.len()),
    ] {
        assert!(expected > 0, "seeded cache count {field} must be nonzero");
        assert_eq!(contents[field], expected, "cache inspect count {field}");
    }

    cleanup(&mut client);
}

#[test]
#[ignore = "requires a live local PostgreSQL database via DATABASE_URL"]
fn live_routine_and_replication_mutations_match_postgresql() {
    let guard = crate::internal_tests::live_database_test_lock();
    let (database_config, _expected_owner, version) = live_database(
        &guard
            .url()
            .expect("DATABASE_URL is required for live catalog sync"),
    );
    let _cleanup = CatalogCleanup(database_config.clone());
    let mut client = database_config
        .connect(postgres::NoTls)
        .expect("connect for live catalog differential");
    seed_catalog(&mut client, version);

    let temp_dir = tempfile::tempdir().expect("create live catalog differential directory");
    let cache_path = temp_dir.path().join("catalog.cache");
    sync_cache(&cache_path, None, false).expect("sync live catalog baseline");
    let (baseline, _) = decode_cache(&cache_path);
    let mut state = AnalysisState::new(baseline);
    let engine = SafeMigrateEngine::new(Config::default());

    let alter_sql = format!(
        "ALTER FUNCTION {SCHEMA}.with_out(integer) STABLE;
         ALTER ROUTINE {SCHEMA}.with_out(integer) COST 50 PARALLEL SAFE SET search_path = public RESET search_path;
         ALTER PROCEDURE {SCHEMA}.record_value(integer) RENAME TO record_value_renamed;
         ALTER PROCEDURE {SCHEMA}.record_value_renamed(integer) SET work_mem = '4MB' RESET ALL;
         ALTER AGGREGATE {SCHEMA}.total(integer) RENAME TO total_renamed;
         ALTER FUNCTION {SCHEMA}.win_rank() STABLE;
         CREATE STATISTICS {SCHEMA}.view_source_stats (dependencies, ndistinct) ON id, note FROM {SCHEMA}.view_source;
         ALTER STATISTICS {SCHEMA}.view_source_stats SET STATISTICS 150;
         ANALYZE {SCHEMA}.view_source (id, note);
         DROP STATISTICS {SCHEMA}.view_source_stats;
         ALTER TABLE {SCHEMA}.entries
           ADD CONSTRAINT entries_score_check CHECK (score >= 0),
           ADD CONSTRAINT entries_period_excl EXCLUDE USING gist (period WITH &&);
         ALTER PUBLICATION {PUBLICATION} ADD TABLE ONLY {SECOND_SCHEMA}.audit_entries;
         ALTER PUBLICATION {PUBLICATION} SET (publish = 'insert');
         ALTER SUBSCRIPTION {SUBSCRIPTION}
           SET PUBLICATION remote_publication, archive_publication
           WITH (refresh = false);"
    );
    let violations = engine
        .analyze(&alter_sql, &mut state)
        .expect("analyze live catalog alterations");
    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict"),
        "simulator rejected PostgreSQL-valid catalog alterations: {violations:#?}"
    );
    client
        .batch_execute(&alter_sql)
        .expect("apply live catalog alterations to PostgreSQL");
    sync_cache(&cache_path, None, false).expect("resync altered live catalog");
    let (altered, _) = decode_cache(&cache_path);

    for name in [
        "with_out(integer)",
        "record_value_renamed(integer)",
        "add_values(integer,integer)",
        "total_renamed(integer)",
        "pctl(double precision,double precision)",
        "win_rank()",
    ] {
        assert_routine_matches(&state, &altered, &ObjectId::new(SCHEMA, name));
    }
    assert_publication_matches(&state, &altered, PUBLICATION);
    assert_subscription_matches(&state, &altered, SUBSCRIPTION);

    let entries = ObjectId::new(SCHEMA, "entries");
    for (name, kind, columns) in [
        ("entries_score_check", ConstraintKind::Check, &["score"][..]),
        (
            "entries_period_excl",
            ConstraintKind::Exclusion,
            &["period"][..],
        ),
    ] {
        let simulated = state
            .local
            .constraints
            .get(&(entries.clone(), name.to_string()))
            .unwrap_or_else(|| panic!("simulator omitted altered constraint {name}"));
        let synchronized = altered
            .constraints
            .iter()
            .find(|constraint| constraint.table_id == entries && constraint.name == name)
            .unwrap_or_else(|| panic!("PostgreSQL omitted altered constraint {name}"));
        assert_eq!(simulated.kind, kind, "simulator constraint kind for {name}");
        assert_eq!(
            synchronized.kind, kind,
            "catalog constraint kind for {name}"
        );
        assert_eq!(simulated.validated, synchronized.validated);
        assert!(state.local.graph.edges().iter().any(|edge| {
            edge.dependent == entries
                && matches!(
                    &edge.kind,
                    DependencyKind::ConstraintDependency {
                        constraint_name,
                        columns: dependency_columns,
                    } if constraint_name == name && dependency_columns == columns
                )
        }));
        assert!(altered.constraint_dependencies.iter().any(|dependency| {
            dependency.table_id == entries
                && dependency.constraint_name == name
                && dependency.columns == columns
        }));
    }

    let constraint_drop_sql = format!(
        "ALTER TABLE {SCHEMA}.entries
           DROP COLUMN score CASCADE,
           DROP COLUMN period CASCADE;"
    );
    let violations = engine
        .analyze(&constraint_drop_sql, &mut state)
        .expect("analyze altered constraint cascades");
    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict"),
        "simulator rejected PostgreSQL-valid constraint cascades: {violations:#?}"
    );
    client
        .batch_execute(&constraint_drop_sql)
        .expect("apply altered constraint cascades to PostgreSQL");
    sync_cache(&cache_path, None, false).expect("resync cascaded constraints");
    let (after_constraint_drop, _) = decode_cache(&cache_path);
    for name in ["entries_score_check", "entries_period_excl"] {
        assert!(
            !state
                .local
                .constraints
                .contains_key(&(entries.clone(), name.to_string()))
        );
        assert!(
            !after_constraint_drop
                .constraints
                .iter()
                .any(|constraint| constraint.table_id == entries && constraint.name == name)
        );
    }

    let drop_sql = format!(
        "DROP SUBSCRIPTION {SUBSCRIPTION};
         DROP PUBLICATION {PUBLICATION};
         DROP PROCEDURE {SCHEMA}.record_value_renamed(integer);
         DROP AGGREGATE {SCHEMA}.total_renamed(integer);
         DROP FUNCTION {SCHEMA}.win_rank();
         DROP FUNCTION {SCHEMA}.with_out(integer);
         DROP FUNCTION {SCHEMA}.add_values(integer, integer);"
    );
    let violations = engine
        .analyze(&drop_sql, &mut state)
        .expect("analyze live catalog drops");
    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict"),
        "simulator rejected PostgreSQL-valid catalog drops: {violations:#?}"
    );
    client
        .batch_execute(&drop_sql)
        .expect("apply live catalog drops to PostgreSQL");
    sync_cache(&cache_path, None, false).expect("resync dropped live catalog");
    let (dropped, _) = decode_cache(&cache_path);

    for name in [
        "with_out(integer)",
        "record_value_renamed(integer)",
        "add_values(integer,integer)",
        "total_renamed(integer)",
        "win_rank()",
    ] {
        let id = ObjectId::new(SCHEMA, name);
        assert!(
            matches!(
                state.local.functions.get(&id),
                Some(FunctionOverlay::Dropped)
            ),
            "simulator routine {id} was not dropped"
        );
        assert!(
            !dropped.functions.contains_key(&id),
            "PostgreSQL routine {id} was not dropped"
        );
    }
    assert!(matches!(
        state.local.publications.get(PUBLICATION),
        Some(PublicationOverlay::Dropped)
    ));
    assert!(!dropped.publications.contains_key(PUBLICATION));
    assert!(matches!(
        state.local.subscriptions.get(SUBSCRIPTION),
        Some(SubscriptionOverlay::Dropped)
    ));
    assert!(!dropped.subscriptions.contains_key(SUBSCRIPTION));

    cleanup(&mut client);
}

#[test]
#[ignore = "requires local subscriber and publisher databases"]
fn live_connected_subscription_round_trip_is_redacted_and_exact() {
    let guard = crate::internal_tests::live_database_test_lock();
    let publisher_url = std::env::var("PUBLISHER_DATABASE_URL")
        .expect("PUBLISHER_DATABASE_URL is required for connected subscription validation");
    let subscription_url = std::env::var("SUBSCRIPTION_DATABASE_URL")
        .expect("SUBSCRIPTION_DATABASE_URL is required for connected subscription validation");
    assert!(
        !publisher_url.trim().is_empty() && !subscription_url.trim().is_empty(),
        "connected subscription database URLs must not be empty"
    );
    let publisher_config: postgres::Config = publisher_url
        .parse()
        .expect("PUBLISHER_DATABASE_URL is invalid");
    assert!(
        database_hosts_are_local(&publisher_config),
        "connected subscription validation accepts only a local publisher"
    );
    let _publisher_cleanup = PublisherCleanup(publisher_config.clone());
    let mut publisher = publisher_config
        .connect(postgres::NoTls)
        .expect("connect to logical replication publisher");
    cleanup_publisher(&mut publisher);
    publisher
        .batch_execute(&format!(
            "CREATE SCHEMA {SCHEMA};
             CREATE TABLE {SCHEMA}.entries (id integer PRIMARY KEY, note text);
             CREATE PUBLICATION {PUBLICATION} FOR TABLE {SCHEMA}.entries;"
        ))
        .expect("seed logical replication publisher");

    let (subscriber_config, _, subscriber_version) = live_database(
        &guard
            .url()
            .expect("DATABASE_URL is required for live catalog sync"),
    );
    let _cleanup = CatalogCleanup(subscriber_config.clone());
    let mut subscriber = subscriber_config
        .connect(postgres::NoTls)
        .expect("connect to logical replication subscriber");
    seed_catalog(&mut subscriber, subscriber_version);
    let escaped_url = subscription_url.replace('\'', "''");
    subscriber
        .batch_execute(&format!(
            "CREATE SUBSCRIPTION {CONNECTED_SUBSCRIPTION}
               CONNECTION '{escaped_url}'
               PUBLICATION {PUBLICATION}
               WITH (copy_data = false, enabled = false);"
        ))
        .expect("create connected subscription and remote replication slot");

    let temp_dir = tempfile::tempdir().expect("create connected subscription directory");
    let cache_path = temp_dir.path().join("connected.cache");
    sync_cache(&cache_path, None, false).expect("sync connected subscription");
    let (cache, decoded_payload) = decode_cache(&cache_path);
    let connected = cache
        .subscriptions
        .get(CONNECTED_SUBSCRIPTION)
        .expect("synchronized connected subscription");
    assert_eq!(connected.connection, ConnectionTarget::Redacted);
    assert_eq!(connected.publications, [PUBLICATION]);
    assert!(!connected.enabled);
    assert_eq!(connected.slot_name.as_deref(), Some(CONNECTED_SUBSCRIPTION));
    assert!(
        !decoded_payload
            .windows(subscription_url.len())
            .any(|bytes| bytes == subscription_url.as_bytes()),
        "publisher credentials entered the decoded cache"
    );

    let mut state = AnalysisState::new(cache);
    let engine = SafeMigrateEngine::new(Config::default());
    let alter_sql = format!("ALTER SUBSCRIPTION {CONNECTED_SUBSCRIPTION} ENABLE;");
    engine
        .analyze(&alter_sql, &mut state)
        .expect("analyze connected subscription enablement");
    subscriber
        .batch_execute(&alter_sql)
        .expect("enable connected subscription");
    sync_cache(&cache_path, None, false).expect("resync enabled subscription");
    let (enabled, _) = decode_cache(&cache_path);
    assert_subscription_matches(&state, &enabled, CONNECTED_SUBSCRIPTION);

    cleanup(&mut subscriber);
    cleanup_publisher(&mut publisher);
}

#[test]
#[ignore = "requires a live local PostgreSQL database via DATABASE_URL"]
fn scoped_dependency_identity_includes_routine_signature() {
    let guard = crate::internal_tests::live_database_test_lock();
    let (database_config, _, _) = live_database(
        &guard
            .url()
            .expect("DATABASE_URL is required for scoped dependency sync"),
    );
    let _cleanup = CatalogCleanup(database_config.clone());
    let mut client = database_config
        .connect(postgres::NoTls)
        .expect("connect for scoped dependency sync");

    let scope = "sm_v7_scope";
    let outside = "sm_v7_outside";
    client
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {scope} CASCADE;
             DROP SCHEMA IF EXISTS {outside} CASCADE;
             CREATE SCHEMA {scope};
             CREATE SCHEMA {outside};
             CREATE FUNCTION {scope}.f(value integer) RETURNS integer
               LANGUAGE sql IMMUTABLE AS 'SELECT value';
             CREATE VIEW {outside}.v AS SELECT {scope}.f(1) AS value;"
        ))
        .expect("seed scoped routine dependency");

    let temp_dir = tempfile::tempdir().expect("create scoped dependency directory");
    let cache_path = temp_dir.path().join("scoped.cache");
    sync_cache(&cache_path, Some(&[scope.to_string()]), false)
        .expect("sync scoped routine dependency");
    let (cache, _) = decode_cache(&cache_path);

    let scoped = ObjectId::new(scope, "f(integer)");
    let external = ObjectId::new(outside, "v");
    assert!(
        cache.scoped_external_dependencies.iter().any(|edge| {
            edge.family == CatalogFamily::Routines
                && edge.scoped == scoped
                && edge.external.as_ref() == Some(&external)
        }),
        "missing signed scoped routine edge: {:?}",
        cache.scoped_external_dependencies
    );

    client
        .batch_execute(&format!(
            "DROP SCHEMA {outside} CASCADE;
             DROP SCHEMA {scope} CASCADE;"
        ))
        .expect("remove scoped dependency fixtures");
}

#[test]
#[ignore = "requires a live local PostgreSQL database via DATABASE_URL"]
fn scoped_table_without_external_dependents_stays_evaluated() {
    let guard = crate::internal_tests::live_database_test_lock();
    let (database_config, _, _) = live_database(
        &guard
            .url()
            .expect("DATABASE_URL is required for scoped table sync"),
    );
    let _cleanup = CatalogCleanup(database_config.clone());
    let mut client = database_config
        .connect(postgres::NoTls)
        .expect("connect for scoped table sync");

    let scope = "sm_v7_table_scope";
    client
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {scope} CASCADE;
             CREATE SCHEMA {scope};
             CREATE TABLE {scope}.t (id integer PRIMARY KEY);"
        ))
        .expect("seed scoped table");

    let temp_dir = tempfile::tempdir().expect("create scoped table directory");
    let cache_path = temp_dir.path().join("scoped-table.cache");
    sync_cache(&cache_path, Some(&[scope.to_string()]), false).expect("sync scoped table");
    let (cache, _) = decode_cache(&cache_path);

    let table = ObjectId::new(scope, "t");
    assert!(
        !cache
            .scoped_external_dependencies
            .iter()
            .any(|edge| edge.family == CatalogFamily::Relations && edge.scoped == table),
        "a table's own row type must not look like an external dependent: {:?}",
        cache.scoped_external_dependencies
    );
    let state = AnalysisState::new(cache);
    assert!(
        !state.baseline_scoped_family_object(&table, CatalogFamily::Relations),
        "a table without external dependents must stay evaluatable"
    );

    client
        .batch_execute(&format!("DROP SCHEMA {scope} CASCADE;"))
        .expect("remove scoped table fixture");
}

#[test]
#[ignore = "requires a live local PostgreSQL database via DATABASE_URL"]
fn trigger_parent_edges_require_tgparentid() {
    let guard = crate::internal_tests::live_database_test_lock();
    let (database_config, _, _) = live_database(
        &guard
            .url()
            .expect("DATABASE_URL is required for trigger parent sync"),
    );
    let _cleanup = CatalogCleanup(database_config.clone());
    let mut client = database_config
        .connect(postgres::NoTls)
        .expect("connect for trigger parent sync");

    let scope = "sm_v7_trigger_scope";
    client
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {scope} CASCADE;
             CREATE SCHEMA {scope};
             CREATE FUNCTION {scope}.trg() RETURNS trigger
               LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
             CREATE TABLE {scope}.parent (id integer);
             CREATE TABLE {scope}.child () INHERITS ({scope}.parent);
             CREATE TRIGGER same_name BEFORE INSERT ON {scope}.parent
               FOR EACH ROW EXECUTE FUNCTION {scope}.trg();
             CREATE TRIGGER same_name BEFORE INSERT ON {scope}.child
               FOR EACH ROW EXECUTE FUNCTION {scope}.trg();
             CREATE TABLE {scope}.part_parent (id integer) PARTITION BY RANGE (id);
             CREATE TABLE {scope}.part_child PARTITION OF {scope}.part_parent
               FOR VALUES FROM (0) TO (10);
             CREATE TRIGGER part_trg BEFORE INSERT ON {scope}.part_parent
               FOR EACH ROW EXECUTE FUNCTION {scope}.trg();"
        ))
        .expect("seed trigger parent fixtures");

    let temp_dir = tempfile::tempdir().expect("create trigger parent directory");
    let cache_path = temp_dir.path().join("triggers.cache");
    sync_cache(&cache_path, Some(&[scope.to_string()]), false).expect("sync trigger parents");
    let (cache, _) = decode_cache(&cache_path);

    let child_trigger = cache
        .triggers
        .iter()
        .find(|trigger| {
            trigger.table_id == ObjectId::new(scope, "child")
                && trigger.trigger_id == ObjectId::new(scope, "same_name")
        })
        .expect("synchronized child trigger");
    assert_eq!(
        child_trigger.parent_trigger_id, None,
        "an independently-created child trigger must not inherit a same-named parent trigger"
    );

    let partition_trigger = cache
        .triggers
        .iter()
        .find(|trigger| {
            trigger.table_id == ObjectId::new(scope, "part_child")
                && trigger.trigger_id == ObjectId::new(scope, "part_trg")
        })
        .expect("synchronized partition trigger");
    assert_eq!(
        partition_trigger.parent_trigger_id,
        Some(ObjectId::new(scope, "part_parent\0part_trg")),
        "a cloned partition trigger must retain its catalog parent"
    );

    client
        .batch_execute(&format!("DROP SCHEMA {scope} CASCADE;"))
        .expect("remove trigger parent fixtures");
}

#[test]
#[ignore = "requires a live local PostgreSQL database via DATABASE_URL"]
fn foreign_table_view_dependencies_are_synchronized() {
    let guard = crate::internal_tests::live_database_test_lock();
    let (database_config, _, _) = live_database(
        &guard
            .url()
            .expect("DATABASE_URL is required for foreign table dependency sync"),
    );
    let _cleanup = CatalogCleanup(database_config.clone());
    let mut client = database_config
        .connect(postgres::NoTls)
        .expect("connect for foreign table dependency sync");

    let scope = "sm_v7_foreign_scope";
    let wrapper = "sm_v7_foreign_wrapper";
    let server = "sm_v7_foreign_server";
    client
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {scope} CASCADE;
             DROP SERVER IF EXISTS {server} CASCADE;
             DROP FOREIGN DATA WRAPPER IF EXISTS {wrapper} CASCADE;
             CREATE SCHEMA {scope};
             CREATE FOREIGN DATA WRAPPER {wrapper} NO HANDLER NO VALIDATOR;
             CREATE SERVER {server} FOREIGN DATA WRAPPER {wrapper};
             CREATE FOREIGN TABLE {scope}.ft_orders (id integer) SERVER {server};
             CREATE VIEW {scope}.ft_view AS SELECT id FROM {scope}.ft_orders;"
        ))
        .expect("seed foreign table dependency fixtures");

    let temp_dir = tempfile::tempdir().expect("create foreign table dependency directory");
    let cache_path = temp_dir.path().join("foreign-dependencies.cache");
    sync_cache(&cache_path, Some(&[scope.to_string()]), false)
        .expect("sync foreign table dependencies");
    let (cache, _) = decode_cache(&cache_path);

    assert!(
        cache.dependencies.iter().any(|dependency| {
            dependency.dependent == ObjectId::new(scope, "ft_view")
                && dependency.referenced == ObjectId::new(scope, "ft_orders")
                && dependency.referenced_column.as_deref() == Some("id")
        }),
        "foreign table column dependency is missing: {:?}",
        cache.dependencies
    );

    client
        .batch_execute(&format!(
            "DROP SCHEMA {scope} CASCADE;
             DROP SERVER {server} CASCADE;
             DROP FOREIGN DATA WRAPPER {wrapper} CASCADE;"
        ))
        .expect("remove foreign table dependency fixtures");
}
