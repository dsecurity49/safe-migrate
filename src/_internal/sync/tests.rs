use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::DbCache;
use crate::_internal::model::builtin_type::BuiltinTypeCatalogue;
use crate::_internal::model::data_type::ParsedDataType;
use crate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::model::index::{IndexDefinition, IndexPredicate, index_keys};

use crate::_internal::sync::{
    cache_search_path, catalog_options, database_config_is_local,
    ensure_supported_postgres_version, is_local_host, is_system_schema, parse_search_path_setting,
    relation_owner_id, sync_cache, visible_column_options,
};
use crate::_internal::test_support::EnvironmentValueGuard;
use serde::Serialize;
use std::io::Write;
use tempfile::NamedTempFile;

#[test]
fn test_sync_cache_failure_no_db_url() {
    let tmp = NamedTempFile::new().unwrap();
    let path = tmp.path();

    let _database_url = EnvironmentValueGuard::remove("DATABASE_URL");

    let result = sync_cache(path, None, false);
    let error = result.expect_err("sync without DATABASE_URL must fail");
    assert!(
        error
            .to_string()
            .contains("sync PostgreSQL schema metadata and statistics")
    );
}

#[test]
fn test_sync_failure_preserves_existing_cache() {
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(b"known-good-cache").unwrap();
    tmp.flush().unwrap();

    let _database_url = EnvironmentValueGuard::remove("DATABASE_URL");

    assert!(sync_cache(tmp.path(), None, false).is_err());
    assert_eq!(std::fs::read(tmp.path()).unwrap(), b"known-good-cache");
}

fn assert_invalid_database_url_preserves_existing_cache(database_url: &str) {
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(b"known-good-cache").unwrap();
    tmp.flush().unwrap();

    let _database_url = EnvironmentValueGuard::set("DATABASE_URL", database_url);
    let error = sync_cache(tmp.path(), None, false).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("DATABASE_URL must not be empty or whitespace")
    );
    assert_eq!(std::fs::read(tmp.path()).unwrap(), b"known-good-cache");
}

#[test]
fn test_blank_database_url_failure_preserves_existing_cache() {
    assert_invalid_database_url_preserves_existing_cache("");
}

#[test]
fn test_whitespace_database_url_failure_preserves_existing_cache() {
    assert_invalid_database_url_preserves_existing_cache(" \t\r\n");
}

#[test]
fn test_remote_host_detection_keeps_local_connections_supported() {
    assert!(is_local_host("localhost"));
    assert!(is_local_host("127.0.0.1"));
    assert!(is_local_host("::1"));
    assert!(is_local_host("[::1]"));
    assert!(is_local_host("/var/run/postgresql"));
    assert!(!is_local_host("db.internal.example"));
    assert!(!is_local_host("127.0.0.1.attacker.example"));
}

#[test]
fn catalog_options_preserve_complete_column_and_relation_metadata() {
    let options = catalog_options(
        Some(vec!["fillfactor=80".into(), "n_distinct=-0.25".into()]),
        "column",
    )
    .expect("valid PostgreSQL options");
    assert_eq!(options.get("fillfactor"), Some(&"80".to_string()));
    assert_eq!(options.get("n_distinct"), Some(&"-0.25".to_string()));
    assert!(catalog_options(Some(vec!["broken".into()]), "column").is_err());
    assert!(catalog_options(Some(vec!["x=1".into(), "x=2".into()]), "column").is_err());
}

#[test]
fn catalog_options_ignore_internal_postgres_attribute_versioning() {
    let options = catalog_options(
        Some(vec!["fillfactor=80".into(), "pg_attver=103135856".into()]),
        "column",
    )
    .expect("valid PostgreSQL options");

    assert_eq!(options.get("fillfactor"), Some(&"80".to_string()));
    assert!(
        !options.contains_key("pg_attver"),
        "PostgreSQL's internal attribute version is not schema state"
    );
}

#[test]
fn visible_column_options_ignore_internal_postgres_attribute_versioning() {
    let options = std::collections::BTreeMap::from([
        ("fillfactor".to_string(), "80".to_string()),
        ("pg_attver".to_string(), "103135856".to_string()),
    ]);
    let visible = visible_column_options(&options);

    assert_eq!(visible.get("fillfactor"), Some(&"80".to_string()));
    assert!(
        !visible.contains_key("pg_attver"),
        "cached PostgreSQL internals must not participate in schema comparison"
    );
}

#[test]
fn test_database_config_rejects_remote_hostaddr() {
    let local: postgres::Config = "host=localhost hostaddr=127.0.0.1 dbname=safe_migrate"
        .parse()
        .unwrap();
    let remote: postgres::Config = "host=localhost hostaddr=10.0.0.5 dbname=safe_migrate"
        .parse()
        .unwrap();

    assert!(database_config_is_local(&local));
    assert!(!database_config_is_local(&remote));
}

#[test]
fn remote_database_rejection_does_not_echo_credentials() {
    let tmp = NamedTempFile::new().unwrap();
    let secret = "phase5-password-must-not-leak";
    let database_url =
        format!("postgres://migration_user:{secret}@db.internal.example/safe_migrate");
    let _database_url = EnvironmentValueGuard::set("DATABASE_URL", &database_url);

    let error = sync_cache(tmp.path(), None, false).unwrap_err();
    let diagnostic = format!("{error:#}");
    assert!(diagnostic.contains("Remote DATABASE_URL requires sslmode=require"));
    assert!(!diagnostic.contains(secret));
    assert!(!diagnostic.contains(&database_url));
}

#[test]
fn remote_database_tls_policy_matrix() {
    use crate::_internal::sync::validate_database_url;

    // Localhost and Unix sockets remain allowed without sslmode.
    assert!(validate_database_url("postgres://u:p@localhost:5432/db").is_ok());
    assert!(validate_database_url("postgres://u:p@127.0.0.1/db?sslmode=disable").is_ok());
    assert!(validate_database_url("host=/var/run/postgresql dbname=db").is_ok());

    // Remote hosts without strict TLS are rejected.
    for url in [
        "postgres://u:p@db.internal.example/db",
        "postgres://u:p@db.internal.example/db?sslmode=disable",
        "postgres://u:p@db.internal.example/db?sslmode=prefer",
        "host=db.internal.example dbname=db sslmode=prefer",
    ] {
        let err = validate_database_url(url).expect_err(url);
        assert!(
            err.to_string()
                .contains("Remote DATABASE_URL requires sslmode=require"),
            "unexpected error for {url}: {err}"
        );
    }

    // Remote hosts with require, verify-ca, or verify-full (with optional sslrootcert) are accepted.
    for url in [
        "postgres://u:p@db.internal.example/db?sslmode=require",
        "postgres://u:p@db.internal.example/db?sslmode=verify-ca",
        "postgres://u:p@db.internal.example/db?sslmode=verify-full&sslrootcert=/etc/ssl/rds-ca.pem",
        "host=db.internal.example dbname=db sslmode=verify-full sslrootcert='/etc/ssl/rds ca.pem'",
    ] {
        validate_database_url(url).unwrap_or_else(|e| panic!("expected {url} to validate: {e}"));
    }

    use crate::_internal::sync::tls::{
        RequestedSslMode, build_rustls_connector, extract_tls_options,
    };

    // Every TLS mode (require, verify-ca, verify-full) + sslrootcert=system builds cleanly.
    for mode in [
        RequestedSslMode::Require,
        RequestedSslMode::VerifyCa,
        RequestedSslMode::VerifyFull,
    ] {
        build_rustls_connector(mode, None).expect("default rustls connector should build");
        build_rustls_connector(mode, Some(std::path::Path::new("system")))
            .expect("sslrootcert=system connector should build");
    }
    // Non-existent sslrootcert fails cleanly.
    assert!(
        build_rustls_connector(
            RequestedSslMode::VerifyFull,
            Some(std::path::Path::new("/nonexistent/ca.pem")),
        )
        .is_err()
    );
    let (_norm, frag_opts) =
        extract_tls_options("postgres://u:p@db.internal.example/db?sslmode=require#frag")
            .expect("URI with fragment should parse");
    assert_eq!(frag_opts.sslmode, Some(RequestedSslMode::Require));
}

#[test]
fn test_sync_requires_postgresql_14_through_19() {
    let low_error = ensure_supported_postgres_version(130_012).unwrap_err();
    assert!(
        low_error
            .to_string()
            .contains("requires PostgreSQL 14 through 19")
    );
    let high_error = ensure_supported_postgres_version(200_000).unwrap_err();
    assert!(
        high_error
            .to_string()
            .contains("requires PostgreSQL 14 through 19")
    );
    assert!(ensure_supported_postgres_version(140_000).is_ok());
    assert!(ensure_supported_postgres_version(180_006).is_ok());
    assert!(ensure_supported_postgres_version(199_999).is_ok());
}

#[test]
fn test_scoped_sync_uses_the_explicit_scope_as_search_path() {
    let database_search_path = vec!["tenant".into(), "public".into()];
    let schemas = vec!["public".into(), "auth".into()];

    assert_eq!(
        cache_search_path(database_search_path, Some(&schemas)),
        ["public", "auth"]
    );
}

#[test]
fn test_scoped_sync_preserves_live_priority_within_the_scope() {
    let database_search_path = vec!["tenant".into(), "public".into()];
    let schemas = vec!["public".into(), "tenant".into(), "auth".into()];

    assert_eq!(
        cache_search_path(database_search_path, Some(&schemas)),
        ["tenant", "public", "auth"]
    );
}

#[test]
fn test_unscoped_sync_preserves_the_database_search_path() {
    let database_search_path = vec!["tenant".into(), "public".into()];

    assert_eq!(
        cache_search_path(database_search_path.clone(), None),
        database_search_path
    );
}

#[test]
fn test_search_path_setting_parser_preserves_user_and_quoted_identifiers() {
    assert_eq!(
        parse_search_path_setting("\"$user\", public, \"Mixed,Schema\", \"a\"\"b\""),
        ["$user", "public", "Mixed,Schema", "a\"b"]
    );
    assert_eq!(
        parse_search_path_setting("\" leading\", \"trailing \", \" both \",  normal  , public"),
        [" leading", "trailing ", " both ", "normal", "public"]
    );
}

#[test]
fn test_search_path_setting_parser_discards_whitespace_outside_quotes() {
    assert_eq!(
        parse_search_path_setting("\"billing schema\" , public"),
        ["billing schema", "public"]
    );
    assert_eq!(
        parse_search_path_setting("  public  ,  \"tenant schema\"  "),
        ["public", "tenant schema"]
    );
    assert_eq!(
        parse_search_path_setting("\" both \"   , normal"),
        [" both ", "normal"]
    );
    assert_eq!(
        parse_search_path_setting("\" leading\"  ,  \"trailing \"  ,  public"),
        [" leading", "trailing ", "public"]
    );
    // Canonical PostgreSQL 18 output for the same settings.
    assert_eq!(
        parse_search_path_setting("\"billing schema\", public"),
        ["billing schema", "public"]
    );
    assert_eq!(
        parse_search_path_setting("\" leading\", \"trailing \", \" both \""),
        [" leading", "trailing ", " both "]
    );
}

#[test]
fn test_synced_relation_owner_uses_role_identity() {
    assert_eq!(
        relation_owner_id("app_owner"),
        ObjectId::new("", "app_owner")
    );
}

#[test]
fn test_system_schema_detection_covers_catalog_and_toast() {
    assert!(is_system_schema("pg_catalog"));
    assert!(is_system_schema("pg_toast"));
    assert!(is_system_schema("information_schema"));
    assert!(!is_system_schema("public"));
    assert!(!is_system_schema("app"));
}

#[test]
fn test_db_cache_serialization_roundtrip() {
    let mut cache = DbCache::new();
    cache.pg_version_num = Some(160000);
    cache.metadata.created_at_unix_secs = Some(1_700_000_000);
    cache.metadata.source_database = Some("app".into());
    cache.metadata.source_role = Some("app_user".into());
    cache.metadata.source_session_role = Some("login_user".into());
    cache.metadata.source_search_path = Some(vec!["$user".into(), "public".into()]);
    cache.metadata.source_existing_schemas = Some(vec!["accounting".into(), "public".into()]);
    cache.metadata.source_lock_timeout_ms = 750;
    cache.metadata.source_statement_timeout_ms = 30_000;
    cache.metadata.schemas = Some(vec!["app".into(), "public".into()]);
    cache.search_path = vec!["app".into(), "public".into()];

    // Add a relation
    let id = ObjectId::new("public", "test_table");
    let mut rel = RelationState::new(
        id.clone(),
        ObjectId::new("public", "postgres"),
        0,
        Some(1000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns.push(crate::_internal::model::column::Column {
        name: "id".into(),
        data_type: Some("integer".into()),
        type_id: None,
        is_nullable: false,
        default: None,
        avg_width: Some(4),
        default_expr_text: None,
        type_modifier: None,
        storage: None,
        compression: None,
        statistics_target: None,
        options: Default::default(),
        generated: None,
    });
    cache.insert_baseline(id.clone(), rel);

    // Add foreign key
    cache
        .foreign_keys
        .push(crate::_internal::db::cache::ForeignKeyCache {
            constraint_name: "fk_test".into(),
            from_table: ObjectId::new("public", "child"),
            to_table: ObjectId::new("public", "parent"),
            from_columns: vec!["parent_id".into()],
            to_columns: vec!["id".into()],
            pk_fk_equality_operators: vec!["=".into()],
            pk_pk_equality_operators: vec!["=".into()],
            fk_fk_equality_operators: vec!["=".into()],
        });

    // Add index
    cache.indexes.push(crate::_internal::db::cache::IndexCache {
        index_id: ObjectId::new("public", "idx_test"),
        table_id: ObjectId::new("public", "test_table"),
        definition: IndexDefinition {
            method: Some("btree".into()),
            keys: index_keys(vec!["id".into()]),
            included: index_keys(Vec::new()),
            expression_keys: 0,
            unique: false,
            nulls_not_distinct: Some(false),
            predicate: IndexPredicate::None,
            unestablished: false,
            valid: true,
            ready: true,
            live: true,
        },
        dependency_columns: vec!["id".into()],
        dependency_columns_known: true,
        is_immediate: true,
    });
    let type_id = ObjectId::new("app", "status");
    cache.types.insert(
        type_id.clone(),
        crate::_internal::model::types::TypeState {
            id: type_id.clone(),
            generation: 0,
            owner: ObjectId::new("", "postgres"),
            kind: crate::_internal::model::types::TypeKind::Enum {
                variants: vec!["new".into(), "active".into()],
            },
        },
    );
    cache.publications.insert(
        "app_changes".into(),
        crate::_internal::model::replication::PublicationState {
            name: "app_changes".into(),
            owner: Some("app_user".into()),
            scope: crate::_internal::analysis::facts::PublicationScope::Explicit(vec![
                crate::_internal::analysis::facts::PublicationObjectFact::Table {
                    name: crate::_internal::ast::identifiers::QualifiedName::new(
                        Some(crate::_internal::ast::identifiers::Ident::new(
                            "public", true,
                        )),
                        crate::_internal::ast::identifiers::Ident::new("test_table", true),
                    ),
                    only: true,
                    include_partitions: false,
                    columns: Some(vec!["id".into()]),
                    row_filter: Some(
                        crate::_internal::analysis::facts::PublicationRowFilter::CatalogSql(
                            "id > 0".into(),
                        ),
                    ),
                },
            ]),
            params: vec![crate::_internal::analysis::facts::AttributeFact {
                name: "publish".into(),
                value: Some("insert, update".into()),
                namespace: None,
            }],
            generation: 0,
            all_sequences: false,
        },
    );
    cache.subscriptions.insert(
        "app_subscriber".into(),
        crate::_internal::model::replication::SubscriptionState {
            name: "app_subscriber".into(),
            owner: Some("app_user".into()),
            connection: crate::_internal::analysis::facts::ConnectionTarget::Redacted,
            publications: vec!["app_changes".into()],
            params: Some(vec![crate::_internal::analysis::facts::AttributeFact {
                name: "streaming".into(),
                value: Some("parallel".into()),
                namespace: None,
            }]),
            enabled: false,
            slot_name: None,
            generation: 0,
        },
    );

    // The current cache format uses bincode.
    let versioned = crate::_internal::db::cache::DbCacheVersioned::current(cache);
    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded = bincode::serde::encode_to_vec(&versioned, config).unwrap();

    let decoded: crate::_internal::db::cache::DbCacheVersioned =
        bincode::serde::decode_from_slice(&encoded, config)
            .unwrap()
            .0;
    assert_eq!(decoded.format_version(), 15);
    assert_eq!(decoded.minor_version(), 0);
    let deserialized = match decoded {
        crate::_internal::db::cache::DbCacheVersioned::V15(c) => c,
        _ => panic!("Expected the current cache format"),
    };
    assert_eq!(deserialized.pg_version_num, Some(160000));
    assert_eq!(
        deserialized.metadata.created_at_unix_secs,
        Some(1_700_000_000)
    );
    assert_eq!(
        deserialized.metadata.source_database.as_deref(),
        Some("app")
    );
    assert_eq!(
        deserialized.metadata.source_role.as_deref(),
        Some("app_user")
    );
    assert_eq!(
        deserialized.metadata.source_session_role.as_deref(),
        Some("login_user")
    );
    assert_eq!(
        deserialized.metadata.source_search_path.as_deref(),
        Some(["$user".to_string(), "public".to_string()].as_slice())
    );
    assert_eq!(
        deserialized.metadata.source_existing_schemas.as_deref(),
        Some(["accounting".to_string(), "public".to_string()].as_slice())
    );
    assert_eq!(deserialized.metadata.source_lock_timeout_ms, 750);
    assert_eq!(deserialized.metadata.source_statement_timeout_ms, 30_000);
    assert_eq!(
        deserialized.metadata.schemas.as_deref(),
        Some(["app".to_string(), "public".to_string()].as_slice())
    );
    assert_eq!(deserialized.search_path, ["app", "public"]);
    assert!(matches!(
        deserialized
            .subscriptions
            .get("app_subscriber")
            .map(|subscription| &subscription.connection),
        Some(crate::_internal::analysis::facts::ConnectionTarget::Redacted)
    ));
    assert_eq!(deserialized.publications.len(), 1);
    assert_eq!(deserialized.subscriptions.len(), 1);
    assert!(
        deserialized
            .relations
            .contains_key(&ObjectId::new("public", "test_table"))
    );
    assert_eq!(deserialized.foreign_keys.len(), 1);
    assert_eq!(deserialized.indexes.len(), 1);
    assert_eq!(
        deserialized.types.get(&type_id).map(|state| &state.kind),
        Some(&crate::_internal::model::types::TypeKind::Enum {
            variants: vec!["new".into(), "active".into()]
        })
    );

    // Verify relation stats survived
    let rel = deserialized
        .relations
        .get(&ObjectId::new("public", "test_table"))
        .unwrap();
    assert_eq!(rel.estimated_rows, Some(1000));
    assert_eq!(rel.columns.len(), 1);
    assert_eq!(rel.columns[0].name, "id");
}

#[test]
fn test_db_cache_column_sync_fields() {
    let mut cache = DbCache::new();
    let id = ObjectId::new("public", "test_table");
    let mut rel = RelationState::new(
        id.clone(),
        ObjectId::new("public", "postgres"),
        0,
        None,
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns.push(crate::_internal::model::column::Column {
        name: "val".into(),
        data_type: Some("varchar".into()),
        type_id: None,
        is_nullable: true,
        default: None,
        avg_width: Some(10),
        default_expr_text: Some("now()".into()),
        type_modifier: ParsedDataType::parse("varchar(255)", &BuiltinTypeCatalogue::fallback())
            .atttypmod(),
        storage: None,
        compression: None,
        statistics_target: None,
        options: Default::default(),
        generated: None,
    });
    cache.insert_baseline(id.clone(), rel);

    let versioned = crate::_internal::db::cache::DbCacheVersioned::current(cache);
    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded = bincode::serde::encode_to_vec(&versioned, config).unwrap();
    let decoded: crate::_internal::db::cache::DbCacheVersioned =
        bincode::serde::decode_from_slice(&encoded, config)
            .unwrap()
            .0;
    assert_eq!(decoded.format_version(), 15);
    assert_eq!(decoded.minor_version(), 0);
    let deserialized = match decoded {
        crate::_internal::db::cache::DbCacheVersioned::V15(c) => c,
        _ => panic!("Expected the current cache format"),
    };
    let rel = deserialized.relations.get(&id).unwrap();
    assert_eq!(rel.columns[0].default_expr_text, Some("now()".into()));
    assert_eq!(rel.columns[0].type_modifier, Some(259));
}

#[test]
fn test_db_cache_empty_serialization() {
    let cache = DbCache::new();
    let json = serde_json::to_string_pretty(&cache).unwrap();
    assert!(json.contains("pg_version_num"));

    let deserialized: DbCache = serde_json::from_str(&json).unwrap();
    assert!(deserialized.pg_version_num.is_none());
    assert!(deserialized.relations.is_empty());
    assert!(deserialized.foreign_keys.is_empty());
    assert!(deserialized.indexes.is_empty());
}

#[test]
fn routine_kind_is_part_of_the_final_v6_layout() {
    #[derive(Serialize)]
    struct LegacyFunctionState {
        id: ObjectId,
        arg_types: Vec<String>,
        return_type: String,
        volatility: crate::_internal::model::function::Volatility,
        language: String,
        security: crate::_internal::model::function::SecurityMode,
    }

    let id = ObjectId::new("public", "accepts_mood(mood)");
    let legacy = LegacyFunctionState {
        id: id.clone(),
        arg_types: vec!["mood".into()],
        return_type: "mood".into(),
        volatility: crate::_internal::model::function::Volatility::Volatile,
        language: "sql".into(),
        security: crate::_internal::model::function::SecurityMode::Invoker,
    };
    let config = bincode::config::standard().with_variable_int_encoding();
    let legacy_bytes = bincode::serde::encode_to_vec(&legacy, config).unwrap();

    for routine_kind in [
        crate::_internal::model::function::RoutineKind::Function,
        crate::_internal::model::function::RoutineKind::Procedure,
        crate::_internal::model::function::RoutineKind::Aggregate,
        crate::_internal::model::function::RoutineKind::Window,
    ] {
        let current = crate::_internal::model::function::FunctionState {
            return_type: "mood".into(),
            return_type_id: Some(ObjectId::new("public", "mood")),
            arg_type_ids: vec![Some(ObjectId::new("public", "mood"))],
            ..crate::_internal::model::function::FunctionState::with_inputs(
                id.clone(),
                routine_kind,
                vec!["mood".into()],
            )
        };
        let current_bytes = bincode::serde::encode_to_vec(&current, config).unwrap();
        assert_ne!(current_bytes, legacy_bytes);
        let restored: crate::_internal::model::function::FunctionState =
            bincode::serde::decode_from_slice(&current_bytes, config)
                .unwrap()
                .0;
        assert_eq!(restored.routine_kind, routine_kind);
        assert!(restored.arg_type_ids.is_empty());
        assert!(restored.return_type_id.is_none());
    }

    assert!(
        bincode::serde::decode_from_slice::<crate::_internal::model::function::FunctionState, _>(
            &legacy_bytes,
            config,
        )
        .is_err(),
        "the pre-release routine layout must require a fresh V8 sync"
    );
}

#[test]
fn cache_column_payloads_missing_semantic_fields_require_resync() {
    #[derive(Serialize)]
    struct LegacyColumn {
        name: String,
        data_type: Option<String>,
        is_nullable: bool,
        default: Option<crate::_internal::analysis::expr_ir::ExprIr>,
        avg_width: Option<i32>,
    }

    let legacy = LegacyColumn {
        name: "created_at".into(),
        data_type: Some("timestamp".into()),
        is_nullable: false,
        default: None,
        avg_width: Some(8),
    };
    let config = bincode::config::standard().with_variable_int_encoding();
    let bytes = bincode::serde::encode_to_vec(legacy, config).unwrap();
    assert!(
        bincode::serde::decode_from_slice::<crate::_internal::model::column::Column, _>(
            &bytes, config
        )
        .is_err(),
        "cache payloads without default/type evidence must require a fresh V8 sync"
    );
}

#[test]
fn domain_type_identity_link_is_skipped_in_the_cache_layout() {
    let with_id = crate::_internal::model::types::TypeKind::Domain {
        base_type: "mood".into(),
        base_type_id: Some(ObjectId::new("public", "mood")),
        collation: None,
        collation_id: None,
        default: None,
        default_text: None,
        not_null: false,
        not_null_constraint: None,
        constraints: Default::default(),
    };
    let without_id = crate::_internal::model::types::TypeKind::Domain {
        base_type: "mood".into(),
        base_type_id: None,
        collation: None,
        collation_id: None,
        default: None,
        default_text: None,
        not_null: false,
        not_null_constraint: None,
        constraints: Default::default(),
    };
    let config = bincode::config::standard().with_variable_int_encoding();
    let with_id_bytes = bincode::serde::encode_to_vec(&with_id, config).unwrap();
    let without_id_bytes = bincode::serde::encode_to_vec(&without_id, config).unwrap();

    assert_eq!(with_id_bytes, without_id_bytes);
    let restored: crate::_internal::model::types::TypeKind =
        bincode::serde::decode_from_slice(&without_id_bytes, config)
            .unwrap()
            .0;
    assert!(matches!(
        restored,
        crate::_internal::model::types::TypeKind::Domain {
            base_type,
            base_type_id: None,
            ..
        } if base_type == "mood"
    ));
}

#[test]
fn test_v3_cache_requires_resync() {
    let error = crate::_internal::db::cache::DbCacheVersioned::V3
        .into_cache()
        .unwrap_err();
    assert!(error.contains("unsupported"));
}

#[test]
fn load_relations_pg_stats_cte_handles_classic_inheritance() {
    let source = include_str!("load_relations.rs");
    assert!(
        source.contains("WITH parent_rels AS")
            && source.contains("ranked_stats AS")
            && source.contains("SELECT DISTINCT ON (s.schemaname, s.tablename, s.attname)"),
        "load_relations must pre-rank pg_stats via a set-based DISTINCT ON CTE"
    );
    assert!(
        source.contains("(s.inherited = (c.relkind = 'p' OR pr.oid IS NOT NULL)) DESC"),
        "load_relations must prefer s.inherited = true for both partitioned and classic-inherited parent tables"
    );
    assert!(
        !source.contains("LEFT JOIN pg_trigger t ON t.tgrelid = c.oid"),
        "load_relation_decorations must avoid Cartesian trigger/policy joins"
    );
}

#[test]
fn extensibility_canonical_routine_id_normalizes_types_without_spaces() {
    let builtins = crate::_internal::model::builtin_type::BuiltinTypeCatalogue::fallback();
    let from_aliases = super::load_extensibility::canonical_routine_id(
        Some("app".to_string()),
        Some("my_op_fn".to_string()),
        Some(vec!["int4".to_string(), "varchar".to_string()]),
        &builtins,
    )
    .expect("canonical routine id");
    let from_canonical = super::load_extensibility::canonical_routine_id(
        Some("app".to_string()),
        Some("my_op_fn".to_string()),
        Some(vec!["integer".to_string(), "character varying".to_string()]),
        &builtins,
    )
    .expect("canonical routine id");
    assert_eq!(
        from_aliases,
        ObjectId::new("app", "my_op_fn(integer,character varying)")
    );
    assert_eq!(from_aliases, from_canonical);

    assert_eq!(
        super::load_extensibility::canonical_routine_id(
            None,
            Some("f".to_string()),
            None,
            &builtins
        ),
        None
    );
}

#[test]
fn publication_rel_columns_sql_guards_pg19_prexcept() {
    let pg18 = super::load_replication::build_publication_rel_columns_sql(180_000);
    assert!(!pg18.contains("prexcept"));

    let pg19 = super::load_replication::build_publication_rel_columns_sql(190_000);
    assert!(pg19.contains("AND NOT pr.prexcept"));
}

#[test]
fn remote_sslmode_require_without_rootcert_emits_warning() {
    use super::remote_sslmode_require_warning;
    use super::tls::{ParsedTlsOptions, RequestedSslMode};
    use std::path::PathBuf;

    let require_no_ca = ParsedTlsOptions {
        sslmode: Some(RequestedSslMode::Require),
        sslrootcert: None,
    };
    assert!(remote_sslmode_require_warning(false, &require_no_ca).is_some());
    assert!(remote_sslmode_require_warning(true, &require_no_ca).is_none());

    let require_with_ca = ParsedTlsOptions {
        sslmode: Some(RequestedSslMode::Require),
        sslrootcert: Some(PathBuf::from("/etc/ssl/ca.pem")),
    };
    assert!(remote_sslmode_require_warning(false, &require_with_ca).is_none());

    let verify_full = ParsedTlsOptions {
        sslmode: Some(RequestedSslMode::VerifyFull),
        sslrootcert: None,
    };
    assert!(remote_sslmode_require_warning(false, &verify_full).is_none());
}

#[test]
fn sync_catalog_queries_unify_system_schema_filters_and_avoid_subquery_fanout() {
    for src in [
        include_str!("load_cluster_objects.rs"),
        include_str!("load_constraints.rs"),
        include_str!("load_extensibility.rs"),
        include_str!("load_relations.rs"),
        include_str!("load_routines.rs"),
        include_str!("load_types.rs"),
    ] {
        assert!(
            !src.contains("NOT IN ('pg_catalog', 'information_schema')"),
            "sync loaders must exclude pg_% (pg_temp_*/pg_toast*) rather than only pg_catalog"
        );
    }

    let indexes_src = include_str!("load_indexes.rs");
    assert_eq!(
        indexes_src
            .matches("generate_series(1, x.indnkeyatts)")
            .count(),
        1,
        "load_indexes must expand generate_series(1, x.indnkeyatts) once per index"
    );

    let constraints_src = include_str!("load_constraints.rs");
    assert!(constraints_src.contains("AND d.deptype IN ('n', 'a')"));

    let deps_src = include_str!("load_dependencies.rs");
    for catalog in [
        "'pg_statistic_ext'::regclass",
        "'pg_operator'::regclass",
        "'pg_opclass'::regclass",
        "'pg_cast'::regclass",
        "'pg_ts_config'::regclass",
        "'pg_ts_dict'::regclass",
        "'pg_ts_parser'::regclass",
        "'pg_ts_template'::regclass",
    ] {
        assert!(
            deps_src.contains(catalog),
            "scoped external dependency loader must resolve {catalog}"
        );
    }
}

#[test]
fn parse_pg_array_text_respects_custom_type_delimiter() {
    let raw = "{(2,2),(1,1);(4,4),(3,3)}";
    let elems = super::load_relations::parse_pg_array_text_with_delim(raw, ';');
    assert_eq!(elems, vec!["(2,2),(1,1)", "(4,4),(3,3)"]);
}

#[test]
fn pg19_except_relation_preserves_schema_qualification() {
    let qualified = super::load_replication::format_qualified_relation("app", "audit_log");
    assert_eq!(qualified, r#""app"."audit_log""#);
    assert_eq!(
        crate::_internal::analysis::expr_ir::ExprIr::split_qualified_ident(&qualified),
        (
            Some(("app".to_string(), true)),
            ("audit_log".to_string(), true)
        )
    );

    let mixed = super::load_replication::format_qualified_relation("MySchema", r#"My"Table"#);
    assert_eq!(mixed, r#""MySchema"."My""Table""#);
    assert_eq!(
        crate::_internal::analysis::expr_ir::ExprIr::split_qualified_ident(&mixed),
        (
            Some(("MySchema".to_string(), true)),
            (r#"My"Table"#.to_string(), true)
        )
    );
}

#[test]
fn constraint_definition_sql_captures_temporal_and_delete_set_columns() {
    let pg14 = super::load_constraints::build_constraint_definition_sql(140_000);
    assert!(!pg14.contains("conperiod"));
    assert!(!pg14.contains("confdelsetcols"));

    let pg15 = super::load_constraints::build_constraint_definition_sql(150_000);
    assert!(!pg15.contains("conperiod"));
    assert!(pg15.contains("confdelsetcols"));

    let pg18 = super::load_constraints::build_constraint_definition_sql(180_000);
    assert!(pg18.contains("conperiod"));
    assert!(pg18.contains("confdelsetcols"));
}

#[test]
fn sequence_runtime_queries_support_pg19_and_chunk_legacy_versions() {
    // PG 19 adds a 3rd output column (`page_lsn`) to `pg_get_sequence_data`, so
    // the query must not hardcode a 2-column alias list.
    assert!(super::load_namespaces::PG18_SEQUENCE_RUNTIME_QUERY.contains("AS d"));
    assert!(!super::load_namespaces::PG18_SEQUENCE_RUNTIME_QUERY.contains("AS d("));

    let ids: Vec<ObjectId> = (0..250)
        .map(|i| ObjectId::new("public", format!("seq_{i}")))
        .collect();
    let chunks = super::load_namespaces::build_legacy_sequence_runtime_queries(&ids);
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].0, 0);
    assert_eq!(chunks[1].0, 100);
    assert_eq!(chunks[2].0, 200);
    assert!(chunks[0].1.contains("SELECT 1::bigint AS ord"));
    assert!(chunks[0].1.contains("SELECT 100::bigint AS ord"));
    assert!(chunks[1].1.contains("SELECT 101::bigint AS ord"));
    assert!(chunks[2].1.contains("SELECT 250::bigint AS ord"));
}

#[test]
fn sslmode_allow_and_prefer_follow_local_and_remote_tls_policy() {
    use super::parse_database_config;
    use super::tls::{RequestedSslMode, build_rustls_connector, extract_tls_options};

    let (_norm, uri_allow) =
        extract_tls_options("postgres://localhost/app?sslmode=allow").expect("URI allow");
    assert_eq!(uri_allow.sslmode, Some(RequestedSslMode::Allow));

    let (_norm, kv_allow) =
        extract_tls_options("host=127.0.0.1 dbname=app sslmode=allow").expect("KV allow");
    assert_eq!(kv_allow.sslmode, Some(RequestedSslMode::Allow));

    // Loopback accepts both `allow` and `prefer`.
    assert!(parse_database_config("postgres://localhost/app?sslmode=allow").is_ok());
    assert!(parse_database_config("postgres://127.0.0.1/app?sslmode=prefer").is_ok());

    // Remote hosts still require strict TLS modes (`require`, `verify-ca`, `verify-full`).
    assert!(parse_database_config("postgres://db.example.com/app?sslmode=allow").is_err());
    assert!(parse_database_config("postgres://db.example.com/app?sslmode=prefer").is_err());

    // Rustls connector builds cleanly for local `prefer` and `allow` fallback.
    assert!(build_rustls_connector(RequestedSslMode::Prefer, None).is_ok());
    assert!(build_rustls_connector(RequestedSslMode::Allow, None).is_ok());
}
