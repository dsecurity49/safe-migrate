use crate::_internal::analysis::facts::{
    AlterDatabaseAction, AlterTableActionFact, AlterTablespaceActionFact, RetTypeFact, RoleFact,
    StatementFact,
};
use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::ast::visitor::AstVisitor;
use crate::_internal::db::cache::TriggerCache;
use crate::_internal::engine::engine::SafeMigrateEngine;
use crate::_internal::model::column::Column;
use crate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use crate::_internal::model::trigger::{TriggerEnableMode, TriggerOverlay};
use crate::api::Config;
use crate::common::*;

fn extract_facts(sql: &str) -> Vec<StatementFact> {
    let parse = squawk_syntax::SourceFile::parse(sql);
    let tree = parse.tree();
    let mut facts = Vec::new();
    for stmt in tree.stmts() {
        facts.extend(AstVisitor::extract(&stmt));
    }
    facts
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
fn three_part_qualified_name_extracts_schema_and_object() {
    let facts = extract_facts("CREATE TABLE prod_db.analytics.events (id int);");
    let name = facts
        .iter()
        .find_map(|f| match f {
            StatementFact::CreateTable { name, .. } => Some(name),
            _ => None,
        })
        .expect("expected CreateTable");
    assert_eq!(
        name.schema.as_ref().map(|i| i.text.as_str()),
        Some("analytics")
    );
    assert_eq!(name.name.text.as_str(), "events");
}

#[test]
fn setof_return_type_handles_leading_whitespace_without_slicing_panic() {
    let facts = extract_facts(
        "CREATE FUNCTION list_tags() RETURNS SETOF text LANGUAGE sql AS 'SELECT ''a''::text';",
    );
    let func = facts
        .iter()
        .find_map(|f| match f {
            StatementFact::CreateFunction(cf) => Some(cf),
            _ => None,
        })
        .expect("expected CreateFunctionFact");
    assert!(matches!(
        &func.return_type,
        Some(RetTypeFact::Scalar { ty, setof: true }) if ty == "text"
    ));
}

#[test]
fn typed_clause_accessors_avoid_keyword_false_positives() {
    let mv_facts = extract_facts("CREATE MATERIALIZED VIEW mv AS SELECT 'no' AS no WITH DATA;");
    let with_no_data = mv_facts
        .iter()
        .find_map(|f| match f {
            StatementFact::CreateMaterializedView { with_no_data, .. } => Some(*with_no_data),
            _ => None,
        })
        .expect("expected CreateMaterializedView");
    assert!(!with_no_data);

    let table_facts = extract_facts("CREATE TABLE t (tablespace int, inherit int);");
    let tablespace = table_facts
        .iter()
        .find_map(|f| match f {
            StatementFact::CreateTable { tablespace, .. } => Some(tablespace),
            _ => None,
        })
        .expect("expected CreateTable");
    assert_eq!(*tablespace, None);

    let rule_facts = extract_facts(
        "CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO audit_log VALUES ('nothing');",
    );
    let rule = rule_facts
        .iter()
        .find_map(|f| match f {
            StatementFact::CreateRule(cr) => Some(cr),
            _ => None,
        })
        .expect("expected CreateRule");
    assert!(!rule.is_do_nothing);
}

#[test]
fn dml_statements_populate_has_returning() {
    let with_ret = extract_facts("UPDATE items SET qty = 1 WHERE id = 1 RETURNING id;");
    let without_ret = extract_facts("DELETE FROM items WHERE id = 1;");

    let dml1 = with_ret
        .iter()
        .find_map(|f| match f {
            StatementFact::Dml(d) => Some(d),
            _ => None,
        })
        .expect("expected DmlFact");
    assert!(dml1.has_returning);

    let dml2 = without_ret
        .iter()
        .find_map(|f| match f {
            StatementFact::Dml(d) => Some(d),
            _ => None,
        })
        .expect("expected DmlFact");
    assert!(!dml2.has_returning);
}

#[test]
fn alter_column_restart_without_set_generated_is_extracted() {
    let facts = extract_facts("ALTER TABLE items ALTER COLUMN id RESTART WITH 100;");
    let actions = facts
        .iter()
        .find_map(|f| match f {
            StatementFact::AlterTable { actions, .. } => Some(actions),
            _ => None,
        })
        .expect("expected AlterTable");
    assert!(actions.iter().any(|a| matches!(
        a,
        AlterTableActionFact::SetIdentityGeneration {
            column,
            generation: None,
            ..
        } if column == "id"
    )));
}

#[test]
fn foreign_key_extracts_keyword_named_constraint_and_columns() {
    let facts = extract_facts(
        "CREATE TABLE child (\"order\" int, CONSTRAINT \"user\" FOREIGN KEY (\"order\") REFERENCES parent (\"select\"));",
    );
    let foreign_keys = facts
        .iter()
        .find_map(|f| match f {
            StatementFact::CreateTable { foreign_keys, .. } => Some(foreign_keys),
            _ => None,
        })
        .expect("expected CreateTable");
    assert_eq!(foreign_keys.len(), 1);
    let fk = &foreign_keys[0];
    assert_eq!(fk.constraint_name.as_deref(), Some("user"));
    assert_eq!(fk.from_columns, vec!["order".to_string()]);
    assert_eq!(fk.to_columns, vec!["select".to_string()]);
}

#[test]
fn role_group_keyword_and_database_custom_guc_and_tablespace_reset_are_extracted() {
    let role_facts = extract_facts("CREATE ROLE app_rw IN GROUP \"user\";");
    let role = role_facts
        .iter()
        .find_map(|f| match f {
            StatementFact::CreateRole(cr) => Some(cr),
            _ => None,
        })
        .expect("expected CreateRole");
    assert!(role.in_roles.iter().any(|r| matches!(
        r,
        RoleFact::Named { name, .. } if name == "user"
    )));

    let db_facts = extract_facts("ALTER DATABASE appdb SET app.tenant_id = '42';");
    let db = db_facts
        .iter()
        .find_map(|f| match f {
            StatementFact::AlterDatabase(ad) => Some(ad),
            _ => None,
        })
        .expect("expected AlterDatabase");
    assert!(matches!(
        &db.action,
        AlterDatabaseAction::SetConfigParam { param } if param == "app.tenant_id"
    ));

    let ts_facts = extract_facts("ALTER TABLESPACE fast_ts RESET (seq_page_cost);");
    let ts = ts_facts
        .iter()
        .find_map(|f| match f {
            StatementFact::AlterTablespace(at) => Some(at),
            _ => None,
        })
        .expect("expected AlterTablespace");
    assert!(matches!(
        &ts.action,
        AlterTablespaceActionFact::ResetOptions(opts) if opts.iter().any(|o| o.name == "seq_page_cost")
    ));

    let ctas_facts =
        extract_facts("CREATE TABLE snap WITH (fillfactor = 80) TABLESPACE fast_ts AS SELECT 1;");
    let (tablespace, options) = ctas_facts
        .iter()
        .find_map(|f| match f {
            StatementFact::CreateTable {
                tablespace,
                options,
                ..
            } => Some((tablespace, options)),
            _ => None,
        })
        .expect("expected CreateTable for CTAS");
    assert_eq!(tablespace.as_deref(), Some("fast_ts"));
    assert!(options.iter().any(|o| o.name == "fillfactor"));
}

#[test]
fn trigger_cache_hydration_preserves_update_of_and_when_columns() {
    let mut cache = synced_cache();
    cache.relations.insert(
        ObjectId::new("public", "orders"),
        make_table(
            "orders",
            &[("id", "integer", false), ("status", "text", true)],
            100,
        ),
    );
    cache.triggers.push(TriggerCache {
        trigger_id: ObjectId::new("public", "trg_orders_audit"),
        table_id: ObjectId::new("public", "orders"),
        function_id: ObjectId::new("public", "audit_fn"),
        row_level: true,
        parent_trigger_id: None,
        enabled_mode: TriggerEnableMode::Origin,
        update_of_columns: vec!["status".to_string()],
        when_columns: vec!["id".to_string()],
    });

    let state = AnalysisState::new(cache);
    let trig = state
        .local
        .triggers
        .values()
        .find_map(|overlay| match overlay {
            TriggerOverlay::Present(t)
                if t.name == "trg_orders_audit"
                    && t.table_id == ObjectId::new("public", "orders") =>
            {
                Some(t)
            }
            _ => None,
        })
        .expect("expected hydrated present trigger");
    assert_eq!(trig.update_of_columns, vec!["status".to_string()]);
    assert_eq!(trig.when_columns, vec!["id".to_string()]);
}

#[test]
fn refresh_materialized_view_with_no_data_skips_blocking_refresh_and_rewrite_claim() {
    let mut cache = synced_cache();
    let mut mv = RelationState::new(
        ObjectId::new("public", "big_mv"),
        ObjectId::new("", "postgres"),
        0,
        Some(500_000),
        RelationKind::MaterializedView,
        Persistence::Permanent,
        0,
    );
    mv.columns = vec![Column::migration_created(
        "id".to_string(),
        Some("integer".to_string()),
        false,
        None,
    )];
    mv.columns_complete = true;
    cache
        .relations
        .insert(ObjectId::new("public", "big_mv"), mv);

    let mut state_no_data = AnalysisState::new(cache.clone());
    let engine = setup_engine();
    let violations_no_data = engine
        .analyze(
            "REFRESH MATERIALIZED VIEW big_mv WITH NO DATA;",
            &mut state_no_data,
        )
        .unwrap();
    assert!(
        !violations_no_data
            .iter()
            .any(|v| v.rule_id == "blocking-mat-view-refresh"),
        "WITH NO DATA should not trigger blocking-mat-view-refresh: {violations_no_data:?}"
    );
    assert!(
        !violations_no_data
            .iter()
            .any(|v| v.rule_id == "lock-risk" && v.reason.contains("rewriting")),
        "WITH NO DATA should not claim a table rewrite: {violations_no_data:?}"
    );

    let mut state_with_data = AnalysisState::new(cache);
    let violations_with_data = engine
        .analyze("REFRESH MATERIALIZED VIEW big_mv;", &mut state_with_data)
        .unwrap();
    assert!(
        violations_with_data
            .iter()
            .any(|v| v.rule_id == "lock-risk" && v.reason.contains("rewriting")),
        "REFRESH without WITH NO DATA should predict rewriting the table: {violations_with_data:?}"
    );
}

#[test]
fn attach_partition_predicts_table_scan_work() {
    let mut cache = synced_cache();
    let mut parent = make_table("events", &[("id", "integer", false)], 500_000);
    parent.partition_type = Some("RANGE".to_string());
    parent.partition_by = Some("RANGE (id)".to_string());
    cache
        .relations
        .insert(ObjectId::new("public", "events"), parent);
    cache.relations.insert(
        ObjectId::new("public", "events_p1"),
        make_table("events_p1", &[("id", "integer", false)], 500_000),
    );
    let mut state = AnalysisState::new(cache);
    let engine = setup_engine();
    let violations = engine
        .analyze(
            "ALTER TABLE events ATTACH PARTITION events_p1 FOR VALUES FROM (0) TO (100);",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "lock-risk" && v.reason.contains("scanning")),
        "ATTACH PARTITION should predict scanning work: {violations:?}"
    );
}

#[test]
fn trailing_inline_suppression_does_not_leak_across_statements_and_supports_comma_lists() {
    let mut cache = synced_cache();
    cache.relations.insert(
        ObjectId::new("public", "big_t"),
        make_table(
            "big_t",
            &[
                ("id", "integer", false),
                ("a", "text", true),
                ("b", "text", true),
            ],
            500_000,
        ),
    );

    cache.relations.insert(
        ObjectId::new("public", "big_t2"),
        make_table("big_t2", &[("id", "integer", false)], 500_000),
    );

    // Trailing comment on stmt 1 must suppress stmt 1 only, never leak to stmt 2.
    let sql =
        "DROP TABLE big_t; -- safe-migrate: ignore(irreversible-migration)\nDROP TABLE big_t2;";
    let mut state = AnalysisState::new(cache.clone());
    let engine = SafeMigrateEngine::new(Config::default().with_allow_inline_suppressions(true));
    let violations = engine.analyze(sql, &mut state).unwrap();
    let drop_violations: Vec<_> = violations
        .iter()
        .filter(|v| v.rule_id == "irreversible-migration")
        .collect();
    assert!(
        drop_violations
            .iter()
            .all(|v| !v.object_name.contains("public.big_t ") && v.object_name != "public.big_t"),
        "stmt 1 should be suppressed by trailing same-line directive: {drop_violations:?}"
    );
    assert!(
        drop_violations
            .iter()
            .any(|v| v.object_name.contains("public.big_t2")),
        "stmt 2 must NOT inherit stmt 1's trailing suppression: {drop_violations:?}"
    );

    // Comma-separated rule list suppresses both listed rules.
    let sql_multi = "-- safe-migrate: ignore(irreversible-migration, lock-risk)\nDROP TABLE big_t;";
    let mut state2 = AnalysisState::new(cache.clone());
    let violations2 = engine.analyze(sql_multi, &mut state2).unwrap();
    assert!(
        !violations2
            .iter()
            .any(|v| v.rule_id == "irreversible-migration" || v.rule_id == "lock-risk"),
        "comma-separated directives should suppress all listed rules: {violations2:?}"
    );

    // Comment-only or unmatched directive when suppressions are disabled emits inline-suppression-disabled.
    let mut state3 = AnalysisState::new(cache);
    let strict_engine =
        SafeMigrateEngine::new(Config::default().with_allow_inline_suppressions(false));
    let violations3 = strict_engine
        .analyze(
            "-- safe-migrate: ignore(nonexistent-rule)\nSELECT 1;",
            &mut state3,
        )
        .unwrap();
    assert!(
        violations3
            .iter()
            .any(|v| v.rule_id == "inline-suppression-disabled"),
        "disabled inline suppressions must flag even unmatched directives: {violations3:?}"
    );
}

#[test]
fn ctid_tid_scan_predicates_skip_unindexed_scan_while_casts_and_unindexed_or_still_flag() {
    let mut cache = synced_cache();
    cache.relations.insert(
        ObjectId::new("public", "events"),
        make_table(
            "events",
            &[("id", "bigint", false), ("note", "text", true)],
            2_000_000,
        ),
    );
    let engine = setup_engine();

    let mut state_batch = AnalysisState::new(cache.clone());
    let v_batch = engine
        .analyze(
            "DELETE FROM events WHERE ctid IN (SELECT ctid FROM events LIMIT 10000);",
            &mut state_batch,
        )
        .unwrap();
    assert!(
        !v_batch.iter().any(|v| v.rule_id == "unindexed-dml-scan"),
        "batched ctid IN subquery uses Tid Scan and must not flag unindexed-dml-scan: {v_batch:?}"
    );

    let mut state_range = AnalysisState::new(cache.clone());
    let v_range = engine
        .analyze(
            "DELETE FROM events WHERE ctid >= '(0,1)' AND ctid < '(100,1)';",
            &mut state_range,
        )
        .unwrap();
    assert!(
        !v_range.iter().any(|v| v.rule_id == "unindexed-dml-scan"),
        "ctid range uses Tid Range Scan and must not flag unindexed-dml-scan: {v_range:?}"
    );

    let mut state_cast = AnalysisState::new(cache.clone());
    let v_cast = engine
        .analyze(
            "DELETE FROM events WHERE ctid::text = '(0,1)';",
            &mut state_cast,
        )
        .unwrap();
    assert!(
        v_cast.iter().any(|v| v.rule_id == "unindexed-dml-scan"),
        "cast on ctid prevents Tid Scan and must still flag unindexed-dml-scan: {v_cast:?}"
    );

    let mut state_or = AnalysisState::new(cache);
    let v_or = engine
        .analyze(
            "DELETE FROM events WHERE ctid = '(0,1)' OR note = 'x';",
            &mut state_or,
        )
        .unwrap();
    assert!(
        v_or.iter().any(|v| v.rule_id == "unindexed-dml-scan"),
        "unindexed OR branch alongside ctid must still flag unindexed-dml-scan: {v_or:?}"
    );
}

#[test]
fn sql_function_body_with_coalesce_nullif_greatest_least_does_not_conflict() {
    let mut cache = synced_cache();
    cache.relations.insert(
        ObjectId::new("public", "order_items"),
        make_table(
            "order_items",
            &[
                ("order_id", "bigint", false),
                ("qty", "integer", false),
                ("unit_price_cents", "integer", false),
            ],
            10_000,
        ),
    );
    let engine = setup_engine();

    let mut state = AnalysisState::new(cache.clone());
    let violations = engine
        .analyze(
            "CREATE OR REPLACE FUNCTION order_total(p_order_id bigint) RETURNS int LANGUAGE sql STABLE AS $$ SELECT COALESCE(NULLIF(GREATEST(LEAST(sum(qty * unit_price_cents), 100000), 0), -1), 0)::int FROM order_items WHERE order_id = p_order_id $$;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "SQL special expression forms must not trigger missing-function chain-conflict: {violations:?}"
    );

    let mut state_qual = AnalysisState::new(cache);
    let v_qual = engine
        .analyze(
            "CREATE OR REPLACE FUNCTION bad_fn() RETURNS int LANGUAGE sql STABLE AS $$ SELECT public.coalesce(1, 2) $$;",
            &mut state_qual,
        )
        .unwrap();
    assert!(
        v_qual.iter().any(|v| v.rule_id == "chain-conflict"),
        "schema-qualified public.coalesce() is a real function call and must still conflict when absent: {v_qual:?}"
    );
}

#[test]
fn same_transaction_enum_value_use_in_dml_and_alter_table_halts() {
    use crate::_internal::model::schema::SchemaState;
    use crate::_internal::model::types::{TypeKind, TypeState};
    use crate::_internal::report::violations::ViolationTier;

    let mut cache = synced_cache();
    cache.schemas.insert(
        "core".to_string(),
        SchemaState {
            name: "core".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );
    cache.types.insert(
        ObjectId::new("core", "order_status"),
        TypeState {
            id: ObjectId::new("core", "order_status"),
            owner: ObjectId::new("", "postgres"),
            kind: TypeKind::Enum {
                variants: vec!["pending".to_string(), "paid".to_string()],
            },
            generation: 0,
        },
    );
    let mut orders = make_table(
        "orders",
        &[
            ("id", "bigint", false),
            ("status", "core.order_status", false),
        ],
        1_000,
    );
    orders.id = ObjectId::new("core", "orders");
    orders.columns[1].type_id = Some(ObjectId::new("core", "order_status"));
    cache
        .relations
        .insert(ObjectId::new("core", "orders"), orders);

    let engine_in_tx = SafeMigrateEngine::new(Config::default().with_assume_in_transaction(true));

    // Exact C39 repro: UPDATE SET using newly added enum value under --assume-in-transaction
    let unsafe_cases = [
        (
            "UPDATE SET",
            "ALTER TYPE core.order_status ADD VALUE 'refunded';
             UPDATE core.orders SET status = 'refunded' WHERE id = 1;",
        ),
        (
            "UPDATE SET with cast",
            "ALTER TYPE core.order_status ADD VALUE 'refunded';
             UPDATE core.orders SET status = 'refunded'::core.order_status WHERE id = 1;",
        ),
        (
            "INSERT VALUES",
            "ALTER TYPE core.order_status ADD VALUE 'refunded';
             INSERT INTO core.orders (id, status) VALUES (99, 'refunded');",
        ),
        (
            "DELETE WHERE equality",
            "ALTER TYPE core.order_status ADD VALUE 'refunded';
             DELETE FROM core.orders WHERE status = 'refunded';",
        ),
        (
            "DELETE WHERE IN tuple",
            "ALTER TYPE core.order_status ADD VALUE 'refunded';
             DELETE FROM core.orders WHERE status IN ('paid', 'refunded');",
        ),
        (
            "ALTER TABLE SET DEFAULT",
            "ALTER TYPE core.order_status ADD VALUE 'refunded';
             ALTER TABLE core.orders ALTER COLUMN status SET DEFAULT 'refunded';",
        ),
        (
            "ALTER TABLE ADD COLUMN DEFAULT",
            "ALTER TYPE core.order_status ADD VALUE 'refunded';
             ALTER TABLE core.orders ADD COLUMN prev_status core.order_status DEFAULT 'refunded';",
        ),
    ];

    for (label, sql) in unsafe_cases {
        let mut state = AnalysisState::new(cache.clone());
        let violations = engine_in_tx.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.tier == ViolationTier::Tier1
                    && v.reason.contains("unsafe use of new value 'refunded'")
            }),
            "{label} must emit Tier 1 chain-conflict for same-tx enum value use: {violations:?}"
        );
    }

    // Safe control 1: using an already-committed enum label in the same transaction
    let mut state_existing = AnalysisState::new(cache.clone());
    let v_existing = engine_in_tx
        .analyze(
            "ALTER TYPE core.order_status ADD VALUE 'refunded';
             UPDATE core.orders SET status = 'paid' WHERE id = 1;",
            &mut state_existing,
        )
        .unwrap();
    assert!(
        !v_existing.iter().any(|v| v.rule_id == "chain-conflict"),
        "existing enum label 'paid' must not trigger chain-conflict: {v_existing:?}"
    );

    // Safe control 2: committing before using the new enum value
    let engine_default = setup_engine();
    let mut state_committed = AnalysisState::new(cache.clone());
    let v_committed = engine_default
        .analyze(
            "BEGIN;
             ALTER TYPE core.order_status ADD VALUE 'refunded';
             COMMIT;
             UPDATE core.orders SET status = 'refunded' WHERE id = 1;",
            &mut state_committed,
        )
        .unwrap();
    assert!(
        !v_committed.iter().any(|v| v.rule_id == "chain-conflict"),
        "enum value used after COMMIT must not trigger chain-conflict: {v_committed:?}"
    );

    // Safe control 3: bare statements without --assume-in-transaction (autocommit)
    let mut state_autocommit = AnalysisState::new(cache);
    let v_autocommit = engine_default
        .analyze(
            "ALTER TYPE core.order_status ADD VALUE 'refunded';
             UPDATE core.orders SET status = 'refunded' WHERE id = 1;",
            &mut state_autocommit,
        )
        .unwrap();
    assert!(
        !v_autocommit.iter().any(|v| v.rule_id == "chain-conflict"),
        "autocommit statements outside a transaction must not trigger chain-conflict: {v_autocommit:?}"
    );
}
