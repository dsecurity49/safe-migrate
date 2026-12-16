use crate::api::Certainty;
use crate::api::Config;
use crate::common::*;
use safe_migrate::_internal::analysis::evidence::EvidenceCode;
use safe_migrate::_internal::analysis::expr_ir::ExprIr;
use safe_migrate::_internal::analysis::expr_visitor::ExprVisitor;
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::db::cache::DbCache;
use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
use safe_migrate::_internal::model::column::{Column, ColumnStatsCache};
use safe_migrate::_internal::model::extension::{
    ExtensionConfigTable, ExtensionMember, ExtensionMemberKind, ExtensionOverlay, ExtensionState,
};
use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::model::schema::SchemaState;
use safe_migrate::_internal::report::violations::ViolationTier;
use safe_migrate::_internal::rules::temporal::{
    parse_pg_interval_micros, parse_pg_temporal_utc_micros,
};
use std::collections::{BTreeMap, BTreeSet};

fn insert_schema(cache: &mut DbCache, name: &str) {
    cache.schemas.insert(
        name.to_string(),
        SchemaState {
            name: name.to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );
}

fn make_table(name: &str, cols: &[(&str, &str, bool)], estimated_rows: u64) -> RelationState {
    let mut rel = RelationState::new(
        ObjectId::new("public", name),
        ObjectId::new("", "postgres"),
        0,
        Some(estimated_rows),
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
fn alter_extension_set_schema_rolls_back_extension_metadata() {
    let mut cache = synced_cache();
    insert_schema(&mut cache, "ext_ns");
    cache.extensions.insert(
        "myext".to_string(),
        ExtensionState {
            name: "myext".to_string(),
            version: Some("1.0".to_string()),
            schema: Some("public".to_string()),
            relocatable: Some(true),
            owner: ObjectId::new("", "postgres"),
            members_complete: true,
            generation: 0,
            config_tables: vec![ExtensionConfigTable {
                table: ObjectId::new("public", "ext_cfg"),
                condition: None,
            }],
            members: BTreeSet::from([ExtensionMember {
                kind: ExtensionMemberKind::Relation,
                id: ObjectId::new("public", "ext_cfg"),
            }]),
        },
    );
    cache.relations.insert(
        ObjectId::new("public", "ext_cfg"),
        make_table("ext_cfg", &[("id", "integer", false)], 10),
    );
    let mut state = AnalysisState::new(cache);
    let engine = setup_engine();
    engine
        .analyze(
            "BEGIN; ALTER EXTENSION myext SET SCHEMA ext_ns; ROLLBACK;",
            &mut state,
        )
        .unwrap();

    let ext = match state.local.extensions.get("myext") {
        Some(ExtensionOverlay::Present(ext)) => ext,
        other => panic!("expected present extension, got {other:?}"),
    };
    assert_eq!(ext.schema.as_deref(), Some("public"));
    assert_eq!(
        ext.config_tables[0].table,
        ObjectId::new("public", "ext_cfg")
    );
}

#[test]
fn alter_schema_rename_remaps_constraint_backing_index_schema() {
    let mut cache = synced_cache();
    insert_schema(&mut cache, "app");
    let mut state = AnalysisState::new(cache);
    let engine = setup_engine();
    engine
        .analyze(
            "CREATE TABLE app.items (id int PRIMARY KEY); ALTER SCHEMA app RENAME TO app_v2;",
            &mut state,
        )
        .unwrap();

    let pk = state
        .local
        .constraints
        .get(&(ObjectId::new("app_v2", "items"), "items_pkey".to_string()))
        .expect("remapped PK constraint");
    assert_eq!(
        pk.backing_index.as_ref(),
        Some(&ObjectId::new("app_v2", "items_pkey"))
    );
}

#[test]
fn compound_add_and_drop_column_in_tx_is_tier3_and_drop_db_in_tx_conflicts() {
    let mut cache = synced_cache();
    cache.relations.insert(
        ObjectId::new("public", "orders"),
        make_table("orders", &[("id", "integer", false)], 100_000),
    );
    let mut state = AnalysisState::new(cache.clone());
    let engine = setup_engine();
    let violations = engine
        .analyze(
            "BEGIN; ALTER TABLE public.orders ADD COLUMN tmp int, DROP COLUMN tmp; COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "drop-column" && v.tier == ViolationTier::Tier1),
        "compound ADD+DROP of same column in tx must not be Tier1: {violations:?}"
    );

    let mut db_state = AnalysisState::new(cache);
    let db_violations = engine
        .analyze("BEGIN; DROP DATABASE other_db; COMMIT;", &mut db_state)
        .unwrap();
    assert!(
        db_violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP DATABASE inside transaction must emit chain-conflict: {db_violations:?}"
    );
}

#[test]
fn expr_ir_handles_searched_case_and_composite_field_without_corrupting_columns() {
    let parsed_case = squawk_syntax::SourceFile::parse(
        "SELECT CASE WHEN a > 0 THEN b ELSE 1 END, CASE WHEN x = 1 THEN y END FROM t;",
    );
    let stmts: Vec<_> = parsed_case.tree().stmts().collect();
    let squawk_syntax::ast::Stmt::Select(sel) = &stmts[0] else {
        panic!("expected select");
    };
    let targets: Vec<_> = sel
        .select_clause()
        .unwrap()
        .target_list()
        .unwrap()
        .targets()
        .collect();
    let mut case1 = ExprVisitor::convert(targets[0].expr().unwrap());
    let case2 = ExprVisitor::convert(targets[1].expr().unwrap());
    assert_eq!(
        case1.referenced_columns(),
        Some(BTreeSet::from(["a".to_string(), "b".to_string()]))
    );
    assert_eq!(
        case2.referenced_columns(),
        Some(BTreeSet::from(["x".to_string(), "y".to_string()]))
    );
    assert!(case1.rename_column("a", "a_new"));
    assert_eq!(
        case1.referenced_columns(),
        Some(BTreeSet::from(["a_new".to_string(), "b".to_string()]))
    );

    let mut composite = ExprIr::FunctionCall {
        name: "<composite_field>".into(),
        args: vec![
            ExprIr::ColumnRef("payload".into()),
            ExprIr::Literal("id".into()),
        ],
    };
    assert_eq!(
        composite.referenced_columns(),
        Some(BTreeSet::from(["payload".to_string()]))
    );
    assert!(!composite.rename_column("id", "other_id"));
    assert!(composite.rename_column("payload", "doc"));
    assert_eq!(
        composite.referenced_columns(),
        Some(BTreeSet::from(["doc".to_string()]))
    );
}

#[test]
fn temp_sequence_and_search_path_from_current_and_if_exists_rename() {
    let cache = synced_cache();
    let mut state = AnalysisState::new(cache);
    let engine = setup_engine();
    let violations = engine
        .analyze(
            "SET search_path FROM CURRENT; \
             CREATE TEMP SEQUENCE tmp_seq; \
             ALTER TABLE IF EXISTS public.missing_tbl RENAME TO still_missing;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "unexpected chain-conflict: {violations:?}"
    );
    assert!(
        state
            .local
            .sequences
            .contains_key(&ObjectId::new("pg_temp", "tmp_seq"))
    );
}

#[test]
fn do_block_and_assume_in_transaction_preserve_aborted_evidence() {
    let mut cache = synced_cache();
    cache.relations.insert(
        ObjectId::new("public", "t"),
        make_table("t", &[("id", "integer", false)], 100_000),
    );
    let cfg = Config {
        assume_in_transaction: true,
        ..Default::default()
    };
    let engine = SafeMigrateEngine::new(cfg);

    let mut state = AnalysisState::new(cache.clone());
    let findings = engine
        .analyze_chain_with_locations(
            &[
                (
                    "01.sql".to_string(),
                    "ALTER TABLE public.t DROP COLUMN missing_col; SELECT 1;".to_string(),
                ),
                (
                    "02.sql".to_string(),
                    "ALTER TABLE public.t DROP COLUMN id;".to_string(),
                ),
            ],
            &mut state,
        )
        .unwrap();
    assert!(
        state
            .evidence()
            .iter()
            .any(|e| e.code == EvidenceCode::TransactionAborted),
        "TransactionAborted evidence must survive --assume-in-transaction EOF rollback"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.location.as_ref().is_some_and(|l| l.file == "02.sql")
                && f.certainty == Certainty::Tainted),
        "findings in subsequent file after aborted --assume-in-transaction must stay Tainted: {findings:?}"
    );

    let mut do_state = AnalysisState::new(cache);
    let do_violations = engine
        .analyze("DO $$ BEGIN COMMIT AND CHAIN; END $$;", &mut do_state)
        .unwrap();
    assert!(
        do_violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "COMMIT AND CHAIN inside DO within an active transaction must conflict: {do_violations:?}"
    );
}

#[test]
fn temporal_validation_and_rls_restrictive_escalation() {
    assert!(parse_pg_temporal_utc_micros("'2025-02-31'", false).is_none());
    assert!(parse_pg_temporal_utc_micros("'2025-01-01 24:59:60Z'", true).is_none());
    assert!(parse_pg_temporal_utc_micros("'2025-01-01 12:00:00+0530'", true).is_some());
    assert_eq!(
        parse_pg_interval_micros("'01:30:00'"),
        Some(5_400 * 1_000_000)
    );

    let mut cache = synced_cache();
    let mut rel = make_table("accounts", &[("id", "integer", false)], 1_000);
    rel.row_security = Some(true);
    cache.relations.insert(rel.id.clone(), rel);

    let mut state = AnalysisState::new(cache);
    let engine = setup_engine();
    let violations = engine
        .analyze(
            "CREATE POLICY deny_old ON public.accounts AS RESTRICTIVE USING (id > 0);",
            &mut state,
        )
        .unwrap();
    let restrictive = violations
        .iter()
        .find(|v| v.rule_id == "restrictive-policy")
        .expect("restrictive-policy violation");
    assert_eq!(restrictive.tier, ViolationTier::Tier1);

    let mut stats_table = make_table("events", &[("kind", "integer", true)], 200_000);
    let col_stats = ColumnStatsCache {
        most_common_vals: vec!["5".to_string()],
        most_common_freqs: vec![0.1],
        n_distinct: Some(10.0),
        ..Default::default()
    };
    stats_table.column_stats = BTreeMap::from([("kind".to_string(), col_stats)]);
    let mut dml_cache = synced_cache();
    dml_cache
        .relations
        .insert(stats_table.id.clone(), stats_table);
    let mut dml_state = AnalysisState::new(dml_cache);
    let dml_violations = engine
        .analyze(
            "UPDATE public.events SET kind = 6 WHERE kind BETWEEN 5 AND 5;",
            &mut dml_state,
        )
        .unwrap();
    assert!(
        !dml_violations
            .iter()
            .any(|v| v.rule_id == "high-impact-dml" && v.tier == ViolationTier::Tier1),
        "BETWEEN 5 AND 5 must estimate ~20k rows (10%), not 0 or full table: {dml_violations:?}"
    );
}
