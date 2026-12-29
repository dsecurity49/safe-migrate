//! PostgreSQL 19.0 syntax, catalog sync, Cache V15, and version-gate tests.

use crate::common::*;
use safe_migrate::_internal::analysis::facts::PublicationScope;
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::db::cache::{
    CACHE_FORMAT_VERSION, DbCache, DbCacheVersioned, ForeignDataWrapperCache,
};
use safe_migrate::_internal::model::column::Column;
use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::model::replication::PublicationState;
use std::collections::BTreeMap;

fn synced_pg_cache(pg_version_num: u32) -> DbCache {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(pg_version_num);
    cache
}

fn make_table(name: &str, cols: &[(&str, &str, bool)], rows: u64) -> RelationState {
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
        .map(|(n, ty, nullable)| {
            Column::migration_created(n.to_string(), Some(ty.to_string()), *nullable, None)
        })
        .collect();
    rel.columns_complete = true;
    rel
}

#[test]
fn repack_and_wait_for_lsn_gate_on_pg19_and_emit_lock_and_tx_rules() {
    let engine = setup_engine();

    // PG 18 rejects REPACK and WAIT FOR LSN
    let mut cache18 = synced_pg_cache(180_000);
    cache18.relations.insert(
        ObjectId::new("public", "orders"),
        make_table("orders", &[("id", "bigint", false)], 50_000),
    );
    let mut state18 = AnalysisState::new(cache18);
    let v18_repack = engine
        .analyze("REPACK public.orders;", &mut state18)
        .unwrap();
    assert!(
        v18_repack.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 18 must reject REPACK: {v18_repack:?}"
    );
    let v18_wait = engine
        .analyze("WAIT FOR LSN '0/1234';", &mut state18)
        .unwrap();
    assert!(
        v18_wait.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 18 must reject WAIT FOR LSN: {v18_wait:?}"
    );

    // PG 19: blocking REPACK emits vacuum-full; REPACK (CONCURRENTLY) does not,
    // unless inside an explicit transaction block.
    let mut cache19 = synced_pg_cache(190_000);
    cache19.relations.insert(
        ObjectId::new("public", "orders"),
        make_table("orders", &[("id", "bigint", false)], 50_000),
    );
    let mut state19 = AnalysisState::new(cache19);
    let v19_repack = engine
        .analyze("REPACK public.orders;", &mut state19)
        .unwrap();
    assert!(
        !v19_repack.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 19 must accept REPACK: {v19_repack:?}"
    );
    assert!(
        v19_repack.iter().any(|v| v.rule_id == "vacuum-full"),
        "blocking REPACK must trigger vacuum-full: {v19_repack:?}"
    );

    let v19_conc = engine
        .analyze("REPACK (CONCURRENTLY) public.orders;", &mut state19)
        .unwrap();
    assert!(
        !v19_conc
            .iter()
            .any(|v| v.rule_id == "vacuum-full" || v.rule_id == "chain-conflict"),
        "standalone REPACK (CONCURRENTLY) must not trigger vacuum-full or conflict: {v19_conc:?}"
    );

    let v19_conc_tx = engine
        .analyze(
            "BEGIN; REPACK (CONCURRENTLY) public.orders; COMMIT;",
            &mut state19,
        )
        .unwrap();
    assert!(
        v19_conc_tx
            .iter()
            .any(|v| v.rule_id == "concurrent-in-transaction"),
        "REPACK (CONCURRENTLY) inside BEGIN must trigger concurrent-inside-transaction: {v19_conc_tx:?}"
    );

    let v19_missing = engine
        .analyze("REPACK public.does_not_exist;", &mut state19)
        .unwrap();
    assert!(
        v19_missing.iter().any(|v| v.rule_id == "chain-conflict"),
        "REPACK on nonexistent table must conflict: {v19_missing:?}"
    );

    let v19_wait = engine
        .analyze("WAIT FOR LSN '0/1234';", &mut state19)
        .unwrap();
    assert!(
        !v19_wait.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 19 must accept WAIT FOR LSN: {v19_wait:?}"
    );
}

#[test]
fn alter_check_constraint_enforced_and_virtual_set_expression_with_check_gate_pg19() {
    let engine = setup_engine();

    let setup_sql = "
        CREATE TABLE public.items (
            id int,
            doubled int GENERATED ALWAYS AS (id * 2) VIRTUAL,
            CONSTRAINT ck_pos CHECK (doubled > 0)
        );
    ";

    let mut state18 = AnalysisState::new(synced_pg_cache(180_000));
    engine.analyze(setup_sql, &mut state18).unwrap();
    let v18_enf = engine
        .analyze(
            "ALTER TABLE public.items ALTER CONSTRAINT ck_pos NOT ENFORCED;",
            &mut state18,
        )
        .unwrap();
    assert!(
        v18_enf.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 18 must reject ALTER CONSTRAINT NOT ENFORCED on CHECK: {v18_enf:?}"
    );
    let v18_expr = engine
        .analyze(
            "ALTER TABLE public.items ALTER COLUMN doubled SET EXPRESSION AS (id * 3);",
            &mut state18,
        )
        .unwrap();
    assert!(
        v18_expr.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 18 must reject SET EXPRESSION on VIRTUAL column with CHECK: {v18_expr:?}"
    );

    let mut state19 = AnalysisState::new(synced_pg_cache(190_000));
    engine.analyze(setup_sql, &mut state19).unwrap();
    let v19_enf = engine
        .analyze(
            "ALTER TABLE public.items ALTER CONSTRAINT ck_pos NOT ENFORCED;
             ALTER TABLE public.items ALTER CONSTRAINT ck_pos ENFORCED;",
            &mut state19,
        )
        .unwrap();
    assert!(
        !v19_enf.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 19 must accept ALTER CONSTRAINT [NOT] ENFORCED on CHECK: {v19_enf:?}"
    );
    let v19_expr = engine
        .analyze(
            "ALTER TABLE public.items ALTER COLUMN doubled SET EXPRESSION AS (id * 3);",
            &mut state19,
        )
        .unwrap();
    assert!(
        !v19_expr.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 19 must accept SET EXPRESSION on VIRTUAL column with CHECK: {v19_expr:?}"
    );
}

#[test]
fn copy_pg19_options_partitioned_copy_to_and_system_column_where() {
    let engine = setup_engine();

    let ddl = "
        CREATE TABLE public.ev (id int, val text) PARTITION BY RANGE (id);
        CREATE TABLE public.ev_p1 PARTITION OF public.ev FOR VALUES FROM (1) TO (100);
        CREATE TABLE public.plain (id int, val text);
    ";

    let mut state18 = AnalysisState::new(synced_pg_cache(180_000));
    engine.analyze(ddl, &mut state18).unwrap();
    for sql in [
        "COPY public.plain FROM STDIN (ON_ERROR set_null);",
        "COPY public.plain TO STDOUT (FORMAT json, FORCE_ARRAY true);",
        "COPY public.plain FROM STDIN (FORMAT csv, HEADER 2);",
        "COPY public.ev TO STDOUT;",
    ] {
        let v = engine.analyze(sql, &mut state18).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "PG 18 must reject `{sql}`: {v:?}"
        );
    }

    let mut state19 = AnalysisState::new(synced_pg_cache(190_000));
    engine.analyze(ddl, &mut state19).unwrap();
    for sql in [
        "COPY public.plain FROM STDIN (ON_ERROR set_null);",
        "COPY public.plain TO STDOUT (FORMAT json, FORCE_ARRAY true);",
        "COPY public.plain FROM STDIN (FORMAT csv, HEADER 2);",
        "COPY public.ev TO STDOUT;",
    ] {
        let v = engine.analyze(sql, &mut state19).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "PG 19 must accept `{sql}`: {v:?}"
        );
    }

    let v_sys = engine
        .analyze(
            "COPY public.plain FROM STDIN WHERE ctid = '(0,1)';",
            &mut state19,
        )
        .unwrap();
    assert!(
        v_sys.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 19 must reject system columns in COPY FROM WHERE: {v_sys:?}"
    );
}

#[test]
fn pg19_replication_sequences_except_server_and_params() {
    let engine = setup_engine();

    let mut state18 = AnalysisState::new(synced_pg_cache(180_000));
    engine
        .analyze("CREATE TABLE public.t1 (id int PRIMARY KEY);", &mut state18)
        .unwrap();
    for sql in [
        "CREATE PUBLICATION p_seq FOR ALL SEQUENCES;",
        "CREATE PUBLICATION p_exc FOR ALL TABLES EXCEPT (TABLE public.t1);",
        "CREATE SUBSCRIPTION s_srv CONNECTION 'host=db' PUBLICATION p WITH (retain_dead_tuples = true);",
    ] {
        let v = engine.analyze(sql, &mut state18).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "PG 18 must reject `{sql}`: {v:?}"
        );
    }

    let mut cache19 = synced_pg_cache(190_000);
    cache19.capability_bits |= safe_migrate::_internal::db::cache::CAPABILITY_FDW;
    cache19.foreign_data_wrappers = Some(BTreeMap::new());
    cache19.foreign_servers = Some(BTreeMap::new());
    let mut state19 = AnalysisState::new(cache19);
    engine
        .analyze(
            "CREATE TABLE public.t1 (id int PRIMARY KEY);
             CREATE FOREIGN DATA WRAPPER pg_fdw;
             CREATE SERVER pub_srv FOREIGN DATA WRAPPER pg_fdw;",
            &mut state19,
        )
        .unwrap();
    let v19 = engine
        .analyze(
            "CREATE PUBLICATION p_seq FOR ALL SEQUENCES;
             CREATE PUBLICATION p_exc FOR ALL TABLES EXCEPT (TABLE public.t1);
             CREATE SUBSCRIPTION s_srv SERVER pub_srv PUBLICATION p_seq
               WITH (retain_dead_tuples = true, max_retention_duration = 1000, wal_receiver_timeout = '30s');
             ALTER SUBSCRIPTION s_srv REFRESH SEQUENCES;",
            &mut state19,
        )
        .unwrap();
    assert!(
        !v19.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 19 must accept PG 19 replication features: {v19:?}"
    );

    let v19_bad_srv = engine
        .analyze(
            "CREATE SUBSCRIPTION s_bad SERVER missing_srv PUBLICATION p_seq;",
            &mut state19,
        )
        .unwrap();
    assert!(
        v19_bad_srv.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 19 must reject CREATE SUBSCRIPTION referencing nonexistent SERVER: {v19_bad_srv:?}"
    );
}

#[test]
fn pg19_gucs_types_casts_and_create_schema_forward_fk() {
    let engine = setup_engine();

    // GUCs: standard_conforming_strings = off, escape_string_warning, io_workers
    let mut state18 = AnalysisState::new(synced_pg_cache(180_000));
    let v18_guc = engine
        .analyze(
            "SET standard_conforming_strings = off; SET escape_string_warning = off;",
            &mut state18,
        )
        .unwrap();
    assert!(
        !v18_guc.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 18 still allows standard_conforming_strings=off and escape_string_warning: {v18_guc:?}"
    );

    let mut state19 = AnalysisState::new(synced_pg_cache(190_000));
    for sql in [
        "SET standard_conforming_strings = off;",
        "SET escape_string_warning = off;",
        "SET io_workers = 4;",
    ] {
        let v = engine.analyze(sql, &mut state19).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "PG 19 must reject `{sql}`: {v:?}"
        );
    }

    // Built-in types oid8, regdatabase and bytea <-> uuid cast
    let v19_types = engine
        .analyze(
            "CREATE TABLE public.pg19_types (a oid8, b regdatabase, c bytea);
             ALTER TABLE public.pg19_types ALTER COLUMN c TYPE uuid USING c::uuid;",
            &mut state19,
        )
        .unwrap();
    assert!(
        !v19_types.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 19 must accept oid8, regdatabase, and bytea->uuid cast: {v19_types:?}"
    );

    // CREATE SCHEMA forward & mutual FK references
    let v19_schema = engine
        .analyze(
            "CREATE SCHEMA app
               CREATE TABLE child (id int PRIMARY KEY, parent_id int REFERENCES parent(id))
               CREATE TABLE parent (id int PRIMARY KEY, child_id int REFERENCES child(id));",
            &mut state19,
        )
        .unwrap();
    assert!(
        !v19_schema.iter().any(|x| x.rule_id == "chain-conflict"),
        "CREATE SCHEMA must resolve forward/mutual FK references cleanly: {v19_schema:?}"
    );
}

#[test]
fn smcache15_roundtrips_pg19_fdw_and_publication_fields() {
    let mut cache = synced_pg_cache(190_000);
    let mut fdws = BTreeMap::new();
    fdws.insert(
        "my_fdw".to_string(),
        ForeignDataWrapperCache {
            name: "my_fdw".to_string(),
            owner: Some("postgres".to_string()),
            handler: None,
            validator: None,
            connection_handler: Some(ObjectId::new("public", "my_conn_fn")),
        },
    );
    cache.capability_bits |= safe_migrate::_internal::db::cache::CAPABILITY_FDW;
    cache.foreign_data_wrappers = Some(fdws);
    cache.publications.insert(
        "pub_seq".to_string(),
        PublicationState {
            name: "pub_seq".to_string(),
            owner: Some("postgres".to_string()),
            scope: PublicationScope::AllTables {
                except: vec!["public.excluded_tbl".to_string()],
            },
            all_sequences: true,
            params: Vec::new(),
            generation: 0,
        },
    );

    assert_eq!(CACHE_FORMAT_VERSION, 15);
    let versioned = DbCacheVersioned::current(cache);
    let cfg = bincode::config::standard().with_variable_int_encoding();
    let bytes = bincode::serde::encode_to_vec(&versioned, cfg).expect("serialize SMCACHE15");
    let decoded: DbCacheVersioned = bincode::serde::decode_from_slice(&bytes, cfg)
        .expect("deserialize SMCACHE15")
        .0;
    assert_eq!(decoded.format_version(), 15);
    let inner = decoded.into_cache().expect("current V15");
    assert_eq!(
        inner
            .foreign_data_wrappers
            .as_ref()
            .and_then(|m| m.get("my_fdw"))
            .and_then(|f| f.connection_handler.as_ref()),
        Some(&ObjectId::new("public", "my_conn_fn"))
    );
    let pub_state = inner.publications.get("pub_seq").expect("pub_seq present");
    assert!(pub_state.all_sequences);
}

#[test]
fn pg19_concurrent_detach_does_not_add_retained_check() {
    let engine = setup_engine();
    let sql = "CREATE TABLE public.ev (id int) PARTITION BY RANGE (id);
               CREATE TABLE public.ev_1 PARTITION OF public.ev FOR VALUES FROM (1) TO (100);
               ALTER TABLE public.ev DETACH PARTITION public.ev_1 CONCURRENTLY;";

    let mut state18 = AnalysisState::new(synced_pg_cache(180_000));
    let v18 = engine.analyze(sql, &mut state18).unwrap();
    assert!(
        !v18.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 18 concurrent detach should succeed: {v18:?}"
    );
    assert!(
        state18
            .local
            .constraints
            .keys()
            .any(|(rel, _)| *rel == ObjectId::new("public", "ev_1")),
        "PG 18 concurrent detach should retain a CHECK constraint"
    );

    let mut state19 = AnalysisState::new(synced_pg_cache(190_000));
    let v19 = engine.analyze(sql, &mut state19).unwrap();
    assert!(
        !v19.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 19 concurrent detach should succeed: {v19:?}"
    );
    assert!(
        !state19
            .local
            .constraints
            .keys()
            .any(|(rel, _)| *rel == ObjectId::new("public", "ev_1")),
        "PG 19 concurrent detach must not add a retained CHECK constraint"
    );
}

#[test]
fn repack_handles_comment_in_option_value_and_quoted_index_name() {
    use crate::_internal::analysis::facts::StatementFact;
    use crate::_internal::ast::visitor::AstVisitor;
    use squawk_syntax::ast::SourceFile;

    let parse = SourceFile::parse(
        r#"REPACK (CONCURRENTLY /* explicit false */ false) public.items USING INDEX "ItemsIdx";"#,
    );
    let stmt = parse.tree().stmts().next().unwrap();
    let Some(StatementFact::Repack {
        concurrently,
        using_index,
        invalid_option,
        ..
    }) = AstVisitor::extract(&stmt)
    else {
        panic!("expected StatementFact::Repack");
    };
    assert!(
        !concurrently,
        "commented false must parse as concurrently=false"
    );
    assert!(invalid_option.is_none());
    let idx = using_index.expect("using_index must be extracted");
    assert_eq!(idx.name.resolve(), "ItemsIdx");
    assert!(
        idx.name.quoted,
        "quoted index identifier must preserve quoted=true"
    );

    let bad_parse = SourceFile::parse("REPACK (CONCURRENTLY 'maybe') public.items;");
    let bad_stmt = bad_parse.tree().stmts().next().unwrap();
    let Some(StatementFact::Repack { invalid_option, .. }) = AstVisitor::extract(&bad_stmt) else {
        panic!("expected StatementFact::Repack");
    };
    assert!(
        invalid_option.is_some(),
        "invalid boolean value for CONCURRENTLY must set invalid_option"
    );

    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(190_000));
    let sql = r#"
        CREATE TABLE public.items (id int PRIMARY KEY);
        CREATE INDEX "ItemsIdx" ON public.items (id);
        REPACK (CONCURRENTLY /* explicit false */ false) public.items USING INDEX "ItemsIdx";
    "#;
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "REPACK with quoted index and commented boolean option should succeed: {violations:?}"
    );
}

#[test]
fn publication_all_tables_except_preserves_explicit_schema() {
    use crate::_internal::analysis::facts::PublicationScope;
    use crate::_internal::model::replication::PublicationOverlay;

    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(190_000));
    let sql = "CREATE SCHEMA audit;
               CREATE TABLE audit.events (id int PRIMARY KEY);
               CREATE TABLE public.events (id int PRIMARY KEY);
               CREATE PUBLICATION pub_all FOR ALL TABLES EXCEPT (TABLE audit.events);";
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "CREATE PUBLICATION FOR ALL TABLES EXCEPT with explicit schema should succeed: {violations:?}"
    );
    let Some(PublicationOverlay::Present(pub_state)) = state.local.publications.get("pub_all")
    else {
        panic!("pub_all should exist");
    };
    let PublicationScope::AllTables { except, .. } = &pub_state.scope else {
        panic!("expected AllTables scope, got {:?}", pub_state.scope);
    };
    assert!(
        except.iter().any(|t| t == "audit.events"),
        "except should preserve audit schema: {except:?}"
    );
    assert!(
        !except.iter().any(|t| t == "public.events"),
        "except must not conflate audit.events with public.events"
    );
    assert!(
        crate::_internal::rules::replication::except_entry_matches_table(
            "\"my.audit\".\"ev.1\"",
            &ObjectId::new("my.audit", "ev.1"),
            "public",
        ),
        "dotted quoted schema.table must match via quote-aware splitting"
    );
}

#[test]
fn publication_column_list_allows_stored_generated_on_pg18_and_set_all_clears_edges() {
    let engine = setup_engine();

    // PG 18 allows STORED generated columns in publication column lists, rejects VIRTUAL
    let mut pg18_cache = synced_cache();
    pg18_cache.pg_version_num = Some(180_000);
    let mut pg18_state = AnalysisState::new(pg18_cache);
    let stored_ok = engine
        .analyze(
            "CREATE TABLE pub_gen18 (
                 id int PRIMARY KEY,
                 s int GENERATED ALWAYS AS (id + 1) STORED,
                 v int GENERATED ALWAYS AS (id + 2) VIRTUAL
             );
             CREATE PUBLICATION p_stored FOR TABLE pub_gen18 (id, s);",
            &mut pg18_state,
        )
        .unwrap();
    assert!(
        !stored_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 18+ must allow STORED generated column in publication column list: {stored_ok:?}"
    );

    let virtual_err = engine
        .analyze(
            "CREATE PUBLICATION p_virtual FOR TABLE pub_gen18 (id, v);",
            &mut pg18_state,
        )
        .unwrap();
    assert!(
        virtual_err
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("generated column")),
        "PG 18+ must still reject VIRTUAL generated column in publication column list: {virtual_err:?}"
    );

    // PG 19 ALTER PUBLICATION ... SET ALL TABLES clears PublicationIncludes & rel columns & bumps generation
    let mut pg19_cache = synced_cache();
    pg19_cache.pg_version_num = Some(190_000);
    let mut pg19_state = AnalysisState::new(pg19_cache);
    engine
        .analyze(
            "CREATE TABLE pub_t1 (id int PRIMARY KEY, name text);
             CREATE PUBLICATION p_all FOR TABLE pub_t1 (id, name);",
            &mut pg19_state,
        )
        .unwrap();
    let gen_before = match pg19_state.local.publications.get("p_all") {
        Some(safe_migrate::_internal::model::replication::PublicationOverlay::Present(p)) => {
            p.generation
        }
        other => panic!("expected present publication, got {other:?}"),
    };
    assert!(
        pg19_state
            .local
            .publication_rel_columns
            .contains_key(&("p_all".to_string(), object_id("public", "pub_t1"))),
        "expected explicit publication column list before SET ALL TABLES"
    );

    let set_all_res = engine
        .analyze("ALTER PUBLICATION p_all SET ALL TABLES;", &mut pg19_state)
        .unwrap();
    assert!(
        !set_all_res.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER PUBLICATION SET ALL TABLES should succeed on PG 19: {set_all_res:?}"
    );
    assert!(
        !pg19_state
            .local
            .publication_rel_columns
            .keys()
            .any(|(name, _)| name == "p_all"),
        "SET ALL TABLES must clear stale publication_rel_columns"
    );
    assert!(
        !pg19_state.local.graph.edges().iter().any(|edge| matches!(
            &edge.kind,
            safe_migrate::_internal::analysis::graph::DependencyKind::PublicationIncludes { publication_name }
                if publication_name == "p_all"
        )),
        "SET ALL TABLES must clear stale PublicationIncludes edges"
    );
    let gen_after = match pg19_state.local.publications.get("p_all") {
        Some(safe_migrate::_internal::model::replication::PublicationOverlay::Present(p)) => {
            p.generation
        }
        other => panic!("expected present publication, got {other:?}"),
    };
    assert!(
        gen_after > gen_before,
        "SET ALL TABLES must bump publication generation ({gen_before} -> {gen_after})"
    );
}

#[test]
fn copy_reject_limit_rejects_on_error_set_null_even_on_pg19() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(190_000);
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "CREATE TABLE copy_t (a int);
             COPY copy_t FROM STDIN WITH (ON_ERROR set_null, REJECT_LIMIT 5);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("REJECT_LIMIT")),
        "PG 19 COPY REJECT_LIMIT must conflict with ON_ERROR set_null: {v:#?}"
    );
}

#[test]
fn repack_validates_target_kinds_transaction_blocks_and_concurrently_rules() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(190_000);
    let mut state = AnalysisState::new(cache);
    let setup_v = engine
        .analyze(
            "CREATE TABLE rp_base (id int PRIMARY KEY);
             CREATE VIEW rp_view AS SELECT id FROM rp_base;
             CREATE MATERIALIZED VIEW rp_mv AS SELECT id FROM rp_base;
             CREATE UNLOGGED TABLE rp_unlogged (id int PRIMARY KEY);
             CREATE TABLE rp_part (id int) PARTITION BY RANGE (id);",
            &mut state,
        )
        .unwrap();
    assert!(
        !setup_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "setup should succeed: {setup_v:#?}"
    );

    for (label, sql) in [
        ("REPACK on view", "REPACK public.rp_view;"),
        (
            "REPACK (CONCURRENTLY) without table",
            "REPACK (CONCURRENTLY);",
        ),
        ("REPACK without table in txn", "BEGIN; REPACK; COMMIT;"),
        (
            "REPACK partitioned table in txn",
            "BEGIN; REPACK public.rp_part; COMMIT;",
        ),
        (
            "REPACK (CONCURRENTLY) on matview",
            "REPACK (CONCURRENTLY) public.rp_mv;",
        ),
        (
            "REPACK (CONCURRENTLY) on partitioned",
            "REPACK (CONCURRENTLY) public.rp_part;",
        ),
        (
            "REPACK (CONCURRENTLY) on unlogged",
            "REPACK (CONCURRENTLY) public.rp_unlogged;",
        ),
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "{label} must conflict, got: {v:#?}"
        );
    }
}

#[test]
fn publication_scope_and_row_filter_udf_checks_and_conflict_atomicity() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(190_000);
    let mut state = AnalysisState::new(cache);
    let setup_v = engine
        .analyze(
            "CREATE TABLE pub_t (id int PRIMARY KEY, x int);
             CREATE FUNCTION my_filter(v int) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT v > 0 $$;",
            &mut state,
        )
        .unwrap();
    assert!(!setup_v.iter().any(|v| v.rule_id == "chain-conflict"));

    // Parameterized UDF in publication WHERE row filter must be rejected
    let mut udf_state = state.clone();
    let v_udf = engine
        .analyze(
            "CREATE PUBLICATION p_udf FOR TABLE pub_t WHERE (my_filter(x));",
            &mut udf_state,
        )
        .unwrap();
    assert!(
        v_udf
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("user-defined function")),
        "parameterized UDF in publication row filter must conflict: {v_udf:#?}"
    );

    // Failed CREATE SUBSCRIPTION with duplicate publication must not advance generation_counter
    let gen_before = state.local.generation_counter;
    let v_sub = engine
        .analyze(
            "CREATE SUBSCRIPTION sub_dup CONNECTION 'dbname=x' PUBLICATION p1, p1 WITH (connect = false);",
            &mut state,
        )
        .unwrap();
    assert!(
        v_sub.iter().any(|v| v.rule_id == "chain-conflict"),
        "duplicate publication in CREATE SUBSCRIPTION must conflict: {v_sub:#?}"
    );
    assert_eq!(
        state.local.generation_counter, gen_before,
        "conflicting CREATE SUBSCRIPTION must not bump generation_counter"
    );

    // ALTER PUBLICATION SET (...) and OWNER TO must restore pre-mutation state on ROLLBACK.
    let mut rb_state = state.clone();
    let v_rb = engine
        .analyze(
            "CREATE ROLE r_pub_new;
             CREATE PUBLICATION p_rb FOR ALL TABLES;
             BEGIN;
             ALTER PUBLICATION p_rb SET (publish = 'insert');
             ALTER PUBLICATION p_rb OWNER TO r_pub_new;
             ROLLBACK;",
            &mut rb_state,
        )
        .unwrap();
    assert!(
        !v_rb.iter().any(|v| v.rule_id == "chain-conflict"),
        "unexpected conflict during publication rollback test: {v_rb:#?}"
    );
    let Some(safe_migrate::_internal::model::replication::PublicationOverlay::Present(restored)) =
        rb_state.local.publications.get("p_rb")
    else {
        panic!("p_rb should still exist after rollback");
    };
    assert_ne!(
        restored.owner.as_deref(),
        Some("r_pub_new"),
        "ROLLBACK must restore publication owner"
    );
    assert!(
        !restored
            .params
            .iter()
            .any(|opt| opt.name == "publish" && opt.value.as_deref() == Some("insert")),
        "ROLLBACK must restore publication params"
    );
}
