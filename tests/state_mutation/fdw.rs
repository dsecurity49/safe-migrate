use super::*;
use safe_migrate::_internal::db::cache::{
    CAPABILITY_FDW, ForeignDataWrapperCache, ForeignServerCache,
};
use std::collections::{BTreeMap, BTreeSet};

fn has_rule(violations: &[Violation], rule_id: &str) -> bool {
    violations.iter().any(|v| v.rule_id == rule_id)
}

fn fdw_synced_cache() -> safe_migrate::_internal::db::cache::DbCache {
    let mut cache = synced_cache();
    cache.capability_bits |= CAPABILITY_FDW;
    cache.foreign_data_wrappers = Some(BTreeMap::new());
    cache.foreign_servers = Some(BTreeMap::new());
    cache.user_mappings = Some(BTreeSet::new());
    cache
}

fn fdw_seeded_state() -> AnalysisState {
    let mut cache = fdw_synced_cache();
    let pg_role = object_id("", "postgres");
    cache.roles.insert(
        pg_role.clone(),
        RoleState {
            id: pg_role,
            can_login: true,
            is_superuser: true,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    let app_role = object_id("", "app_user");
    cache.roles.insert(
        app_role.clone(),
        RoleState {
            id: app_role,
            can_login: true,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    let handler_id = object_id("public", "fdw_handler()");
    let mut handler_fn =
        FunctionState::with_inputs(handler_id.clone(), RoutineKind::Function, Vec::new());
    handler_fn.return_type = "fdw_handler".to_string();
    cache.functions.insert(handler_id, handler_fn);

    let validator_id = object_id("public", "fdw_validator(text[],oid)");
    let mut validator_fn = FunctionState::with_inputs(
        validator_id.clone(),
        RoutineKind::Function,
        vec!["text[]".to_string(), "oid".to_string()],
    );
    validator_fn.return_type = "void".to_string();
    cache.functions.insert(validator_id, validator_fn);

    AnalysisState::new(cache)
}

#[test]
fn fdw_server_mapping_foreign_table_full_lifecycle() {
    let engine = setup_engine();
    let mut state = fdw_seeded_state();

    let sql = r#"
        CREATE FOREIGN DATA WRAPPER postgres_fdw
            HANDLER public.fdw_handler
            VALIDATOR public.fdw_validator;
        CREATE SERVER analytics_srv
            TYPE 'postgres'
            VERSION '16'
            FOREIGN DATA WRAPPER postgres_fdw
            OPTIONS (host 'analytics.internal', dbname 'warehouse');
        CREATE USER MAPPING FOR app_user
            SERVER analytics_srv
            OPTIONS (user 'reader', password 'secret');
        CREATE USER MAPPING FOR PUBLIC
            SERVER analytics_srv;
        CREATE FOREIGN TABLE public.remote_events (
            id bigint NOT NULL,
            payload text
        ) SERVER analytics_srv OPTIONS (schema_name 'public', table_name 'events');
        ALTER FOREIGN TABLE public.remote_events ADD COLUMN created_at timestamptz;
        ALTER FOREIGN TABLE public.remote_events OPTIONS (SET table_name 'events_v2');
        GRANT USAGE ON FOREIGN DATA WRAPPER postgres_fdw TO app_user;
        GRANT USAGE ON FOREIGN SERVER analytics_srv TO app_user;
    "#;

    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !has_rule(&violations, "chain-conflict"),
        "expected clean FDW lifecycle without SM0001, got: {violations:?}"
    );
    assert!(
        state
            .local
            .foreign_data_wrappers
            .contains_key("postgres_fdw")
    );
    assert_eq!(
        state
            .local
            .foreign_servers
            .get("analytics_srv")
            .map(|s| s.fdw_name.as_str()),
        Some("postgres_fdw")
    );
    assert!(
        state
            .local
            .user_mappings
            .contains(&("app_user".to_string(), "analytics_srv".to_string()))
    );
    assert!(
        state
            .local
            .user_mappings
            .contains(&("PUBLIC".to_string(), "analytics_srv".to_string()))
    );

    let ft_id = object_id("public", "remote_events");
    match state.local.relations.get(&ft_id) {
        Some(RelationOverlay::Present(rel)) => {
            assert_eq!(rel.kind, RelationKind::ForeignTable);
            assert_eq!(rel.foreign_server.as_deref(), Some("analytics_srv"));
            assert!(rel.columns.iter().any(|c| c.name == "created_at"));
        }
        other => panic!("expected present foreign table, got {other:?}"),
    }
}

#[test]
fn fdw_and_server_rename_propagates_to_dependents() {
    let engine = setup_engine();
    let mut state = fdw_seeded_state();

    let sql = r#"
        CREATE FOREIGN DATA WRAPPER fdw_old HANDLER public.fdw_handler;
        CREATE SERVER srv_old FOREIGN DATA WRAPPER fdw_old;
        CREATE USER MAPPING FOR app_user SERVER srv_old;
        CREATE FOREIGN TABLE public.ft_old (id int) SERVER srv_old;

        ALTER FOREIGN DATA WRAPPER fdw_old RENAME TO fdw_new;
        ALTER SERVER srv_old RENAME TO srv_new;
    "#;

    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !has_rule(&violations, "chain-conflict"),
        "expected clean rename propagation, got: {violations:?}"
    );
    assert!(!state.local.foreign_data_wrappers.contains_key("fdw_old"));
    assert!(state.local.foreign_data_wrappers.contains_key("fdw_new"));
    assert!(!state.local.foreign_servers.contains_key("srv_old"));
    assert_eq!(
        state
            .local
            .foreign_servers
            .get("srv_new")
            .map(|s| s.fdw_name.as_str()),
        Some("fdw_new")
    );
    assert!(
        !state
            .local
            .user_mappings
            .contains(&("app_user".to_string(), "srv_old".to_string()))
    );
    assert!(
        state
            .local
            .user_mappings
            .contains(&("app_user".to_string(), "srv_new".to_string()))
    );
    match state.local.relations.get(&object_id("public", "ft_old")) {
        Some(RelationOverlay::Present(rel)) => {
            assert_eq!(rel.foreign_server.as_deref(), Some("srv_new"));
        }
        other => panic!("expected foreign table with updated server, got {other:?}"),
    }
}

#[test]
fn fdw_drop_restrict_and_cascade_enforces_dependency_chain() {
    let engine = setup_engine();

    // 1. DROP SERVER without CASCADE fails when foreign table or user mapping depends on it.
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            r#"
            CREATE FOREIGN DATA WRAPPER my_fdw;
            CREATE SERVER my_srv FOREIGN DATA WRAPPER my_fdw;
            CREATE USER MAPPING FOR app_user SERVER my_srv;
            CREATE FOREIGN TABLE public.remote_t (id int) SERVER my_srv;
            DROP SERVER my_srv;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "DROP SERVER without CASCADE should conflict when dependents exist: {v:?}"
    );

    // 2. DROP FOREIGN DATA WRAPPER without CASCADE fails when server depends on it.
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            r#"
            CREATE FOREIGN DATA WRAPPER my_fdw;
            CREATE SERVER my_srv FOREIGN DATA WRAPPER my_fdw;
            DROP FOREIGN DATA WRAPPER my_fdw;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "DROP FOREIGN DATA WRAPPER without CASCADE should conflict when server exists: {v:?}"
    );

    // 3. DROP FOREIGN DATA WRAPPER ... CASCADE cleans up server, user mapping, and foreign table.
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            r#"
            CREATE FOREIGN DATA WRAPPER my_fdw;
            CREATE SERVER my_srv FOREIGN DATA WRAPPER my_fdw;
            CREATE USER MAPPING FOR app_user SERVER my_srv;
            CREATE FOREIGN TABLE public.remote_t (id int) SERVER my_srv;
            DROP FOREIGN DATA WRAPPER my_fdw CASCADE;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        !has_rule(&v, "chain-conflict"),
        "DROP FOREIGN DATA WRAPPER CASCADE should succeed: {v:?}"
    );
    assert!(!state.local.foreign_data_wrappers.contains_key("my_fdw"));
    assert!(!state.local.foreign_servers.contains_key("my_srv"));
    assert!(state.local.user_mappings.is_empty());
    assert!(matches!(
        state.local.relations.get(&object_id("public", "remote_t")),
        Some(RelationOverlay::Dropped)
    ));
}

#[test]
fn fdw_handler_function_drop_restrict_and_cascade() {
    let engine = setup_engine();

    // Restrict: dropping a function referenced as FDW handler fails without CASCADE.
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            r#"
            CREATE FOREIGN DATA WRAPPER my_fdw HANDLER public.fdw_handler;
            DROP FUNCTION public.fdw_handler();
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "DROP FUNCTION on FDW handler should conflict without CASCADE: {v:?}"
    );

    // Cascade: dropping handler with CASCADE drops FDW, server, mapping, and foreign table.
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            r#"
            CREATE FOREIGN DATA WRAPPER my_fdw HANDLER public.fdw_handler;
            CREATE SERVER my_srv FOREIGN DATA WRAPPER my_fdw;
            CREATE FOREIGN TABLE public.remote_t (id int) SERVER my_srv;
            DROP FUNCTION public.fdw_handler() CASCADE;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        !has_rule(&v, "chain-conflict"),
        "DROP FUNCTION CASCADE should cleanly drop dependent FDW chain: {v:?}"
    );
    assert!(!state.local.foreign_data_wrappers.contains_key("my_fdw"));
    assert!(!state.local.foreign_servers.contains_key("my_srv"));
    assert!(matches!(
        state.local.relations.get(&object_id("public", "remote_t")),
        Some(RelationOverlay::Dropped)
    ));
}

#[test]
fn foreign_table_ddl_rejects_regular_table_kind() {
    let engine = setup_engine();
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            r#"
            CREATE TABLE public.local_tbl (id int);
            ALTER FOREIGN TABLE public.local_tbl ADD COLUMN x int;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "ALTER FOREIGN TABLE on a regular table must fail: {v:?}"
    );

    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            r#"
            CREATE TABLE public.local_tbl (id int);
            DROP FOREIGN TABLE public.local_tbl;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "DROP FOREIGN TABLE on a regular table must fail: {v:?}"
    );
}

#[test]
fn import_foreign_schema_validates_server_and_local_schema() {
    let engine = setup_engine();

    // Missing server conflicts when authoritative.
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            "IMPORT FOREIGN SCHEMA remote_s FROM SERVER missing_srv INTO public;",
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "IMPORT FOREIGN SCHEMA with missing server should conflict: {v:?}"
    );

    // Missing local schema conflicts when authoritative.
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            r#"
            CREATE FOREIGN DATA WRAPPER my_fdw;
            CREATE SERVER my_srv FOREIGN DATA WRAPPER my_fdw;
            IMPORT FOREIGN SCHEMA remote_s FROM SERVER my_srv INTO missing_schema;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "IMPORT FOREIGN SCHEMA with missing local schema should conflict: {v:?}"
    );

    // Valid server and local schema succeeds without SM0001 (degrades confidence to UnmodeledState).
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            r#"
            CREATE FOREIGN DATA WRAPPER my_fdw;
            CREATE SERVER my_srv FOREIGN DATA WRAPPER my_fdw;
            IMPORT FOREIGN SCHEMA remote_s LIMIT TO (orders, items) FROM SERVER my_srv INTO public;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        !has_rule(&v, "chain-conflict"),
        "valid IMPORT FOREIGN SCHEMA should not emit SM0001: {v:?}"
    );
    assert_eq!(state.confidence(), &Confidence::Tainted);
}

#[test]
fn fdw_grant_missing_target_conflicts_when_authoritative() {
    let engine = setup_engine();
    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            "GRANT USAGE ON FOREIGN DATA WRAPPER nonexistent_fdw TO app_user;",
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "GRANT on nonexistent FDW should conflict: {v:?}"
    );

    let mut state = fdw_seeded_state();
    let v = engine
        .analyze(
            "GRANT USAGE ON FOREIGN SERVER nonexistent_srv TO app_user;",
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "GRANT on nonexistent server should conflict: {v:?}"
    );
}

#[test]
fn fdw_transaction_and_savepoint_rollback_restores_state() {
    let engine = setup_engine();
    let mut cache = fdw_synced_cache();
    cache.foreign_data_wrappers.as_mut().unwrap().insert(
        "base_fdw".to_string(),
        ForeignDataWrapperCache {
            name: "base_fdw".to_string(),
            owner: Some("postgres".to_string()),
            handler: None,
            validator: None,
            connection_handler: None,
        },
    );
    cache.foreign_servers.as_mut().unwrap().insert(
        "base_srv".to_string(),
        ForeignServerCache {
            name: "base_srv".to_string(),
            fdw_name: "base_fdw".to_string(),
            server_type: None,
            server_version: None,
            owner: Some("postgres".to_string()),
        },
    );
    let mut state = AnalysisState::new(cache);

    let sql = r#"
        BEGIN;
        CREATE FOREIGN DATA WRAPPER tx_fdw;
        CREATE SERVER tx_srv FOREIGN DATA WRAPPER tx_fdw;
        SAVEPOINT sp1;
        CREATE USER MAPPING FOR PUBLIC SERVER tx_srv;
        CREATE FOREIGN TABLE public.tx_ft (id int) SERVER tx_srv;
        ROLLBACK TO SAVEPOINT sp1;
        ROLLBACK;
    "#;

    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !has_rule(&v, "chain-conflict"),
        "transactional FDW rollback should succeed cleanly: {v:?}"
    );
    assert!(state.local.foreign_data_wrappers.contains_key("base_fdw"));
    assert!(!state.local.foreign_data_wrappers.contains_key("tx_fdw"));
    assert!(state.local.foreign_servers.contains_key("base_srv"));
    assert!(!state.local.foreign_servers.contains_key("tx_srv"));
    assert!(state.local.user_mappings.is_empty());
    assert!(
        !state
            .local
            .relations
            .contains_key(&object_id("public", "tx_ft"))
    );
}

#[test]
fn synced_fdw_handler_and_validator_drop_enforces_dependency() {
    let engine = setup_engine();
    let mut cache = fdw_synced_cache();
    let handler_id = object_id("public", "my_handler()");
    let mut handler_fn =
        FunctionState::with_inputs(handler_id.clone(), RoutineKind::Function, Vec::new());
    handler_fn.return_type = "fdw_handler".to_string();
    cache.functions.insert(handler_id.clone(), handler_fn);

    let validator_id = object_id("public", "my_validator(text[],oid)");
    let mut validator_fn = FunctionState::with_inputs(
        validator_id.clone(),
        RoutineKind::Function,
        vec!["text[]".to_string(), "oid".to_string()],
    );
    validator_fn.return_type = "void".to_string();
    cache.functions.insert(validator_id.clone(), validator_fn);

    cache.foreign_data_wrappers.as_mut().unwrap().insert(
        "synced_fdw".to_string(),
        ForeignDataWrapperCache {
            name: "synced_fdw".to_string(),
            owner: Some("postgres".to_string()),
            handler: Some(handler_id),
            validator: Some(validator_id),
            connection_handler: None,
        },
    );

    // Restrict: dropping synced validator without CASCADE conflicts.
    let mut state = AnalysisState::new(cache.clone());
    let v = engine
        .analyze(
            "DROP FUNCTION public.my_validator(text[], oid);",
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "DROP FUNCTION on synced FDW validator should conflict without CASCADE: {v:?}"
    );

    // Clearing handler/validator via NO HANDLER NO VALIDATOR allows clean DROP FUNCTION.
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            r#"
            ALTER FOREIGN DATA WRAPPER synced_fdw NO HANDLER NO VALIDATOR;
            DROP FUNCTION public.my_handler();
            DROP FUNCTION public.my_validator(text[], oid);
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        !has_rule(&v, "chain-conflict"),
        "dropping detached FDW handler/validator should succeed: {v:?}"
    );
}

#[test]
fn fdw_alter_owner_server_version_and_user_mapping_lifecycle() {
    let engine = setup_engine();
    let mut state = fdw_seeded_state();

    let v = engine
        .analyze(
            r#"
            CREATE FOREIGN DATA WRAPPER fdw1 HANDLER public.fdw_handler;
            ALTER FOREIGN DATA WRAPPER fdw1 OWNER TO postgres;
            CREATE SERVER srv1 FOREIGN DATA WRAPPER fdw1 OPTIONS (host 'old.internal');
            ALTER SERVER srv1 VERSION '17' OPTIONS (SET host 'new.internal');
            ALTER SERVER srv1 OWNER TO app_user;
            CREATE USER MAPPING FOR app_user SERVER srv1 OPTIONS (user 'reader');
            ALTER USER MAPPING FOR app_user SERVER srv1 OPTIONS (SET user 'writer');
            DROP USER MAPPING FOR app_user SERVER srv1;
            DROP USER MAPPING IF EXISTS FOR app_user SERVER srv1;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        !has_rule(&v, "chain-conflict"),
        "expected clean alter/drop lifecycle: {v:?}"
    );
    assert_eq!(
        state
            .local
            .foreign_data_wrappers
            .get("fdw1")
            .and_then(|f| f.owner.as_deref()),
        Some("postgres")
    );
    let srv = state
        .local
        .foreign_servers
        .get("srv1")
        .expect("srv1 present");
    assert_eq!(srv.server_version.as_deref(), Some("17"));
    assert_eq!(srv.owner.as_deref(), Some("app_user"));
    assert!(state.local.user_mappings.is_empty());

    // Dropping a missing user mapping without IF EXISTS conflicts.
    let v = engine
        .analyze("DROP USER MAPPING FOR app_user SERVER srv1;", &mut state)
        .unwrap();
    assert!(
        has_rule(&v, "chain-conflict"),
        "DROP USER MAPPING without IF EXISTS should conflict when absent: {v:?}"
    );
}

#[test]
fn drop_server_cascade_drops_transitive_views_on_foreign_tables() {
    let engine = setup_engine();
    let mut state = fdw_seeded_state();

    let v = engine
        .analyze(
            r#"
            CREATE FOREIGN DATA WRAPPER my_fdw;
            CREATE SERVER my_srv FOREIGN DATA WRAPPER my_fdw;
            CREATE FOREIGN TABLE public.remote_t (id int) SERVER my_srv;
            CREATE VIEW public.v_remote AS SELECT id FROM public.remote_t;
            DROP SERVER my_srv CASCADE;
            "#,
            &mut state,
        )
        .unwrap();
    assert!(
        !has_rule(&v, "chain-conflict"),
        "DROP SERVER CASCADE should drop foreign table and dependent view: {v:?}"
    );
    assert!(matches!(
        state.local.relations.get(&object_id("public", "remote_t")),
        Some(RelationOverlay::Dropped)
    ));
    assert!(matches!(
        state.local.relations.get(&object_id("public", "v_remote")),
        Some(RelationOverlay::Dropped)
    ));
}
