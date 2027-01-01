//! Integration tests for opt-in rule configuration and index, constraint, and timeout rules.

use crate::common::*;
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::db::cache::{DbCache, IndexCache};
use safe_migrate::_internal::model::column::Column;
use safe_migrate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use safe_migrate::_internal::model::index::{IndexDefinition, IndexKey, IndexPredicate};
use safe_migrate::_internal::model::relation::{
    GeneratedColumnKind, GeneratedColumnState, Persistence, RelationKind, RelationState,
};
use safe_migrate::_internal::report::violations::{Violation, ViolationTier};
use safe_migrate::api::config::{Config, RuleConfig};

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

fn make_index(name: &str, table: &str, cols: &[&str], unique: bool, valid: bool) -> IndexCache {
    let keys = cols.iter().map(|c| IndexKey::column(*c)).collect();
    IndexCache {
        index_id: ObjectId::new("public", name),
        table_id: ObjectId::new("public", table),
        definition: IndexDefinition {
            method: Some("btree".to_string()),
            keys,
            included: Vec::new(),
            expression_keys: 0,
            unique,
            nulls_not_distinct: Some(false),
            predicate: IndexPredicate::None,
            unestablished: false,
            valid,
            ready: valid,
            live: true,
        },
        dependency_columns: cols.iter().map(|c| (*c).to_string()).collect(),
        dependency_columns_known: true,
        is_immediate: true,
    }
}

fn baseline_schema(pg_version_num: u32) -> DbCache {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(pg_version_num);
    cache.relations.insert(
        ObjectId::new("public", "users"),
        make_table("users", &[("id", "integer", false)], 250_000),
    );
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "users"),
        name: "users_pkey".to_string(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: Some("PRIMARY KEY (id)".to_string()),
        backing_index: Some(ObjectId::new("public", "users_pkey")),
    });
    cache
        .indexes
        .push(make_index("users_pkey", "users", &["id"], true, true));

    let mut orders = make_table(
        "orders",
        &[
            ("id", "integer", false),
            ("user_id", "integer", false),
            ("code", "text", true),
            ("meta", "jsonb", true),
            ("bio", "text", true),
            ("embedding", "vector(1536)", true),
            ("created_at", "timestamptz", false),
            ("total", "integer", false),
        ],
        250_000,
    );
    orders.generated_columns.insert(
        "total".to_string(),
        GeneratedColumnState {
            kind: GeneratedColumnKind::Stored,
            expression: Some("id * 2".to_string()),
        },
    );
    cache
        .relations
        .insert(ObjectId::new("public", "orders"), orders);
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "orders"),
        name: "orders_pkey".to_string(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: Some("PRIMARY KEY (id)".to_string()),
        backing_index: Some(ObjectId::new("public", "orders_pkey")),
    });
    cache
        .indexes
        .push(make_index("orders_pkey", "orders", &["id"], true, true));
    cache.indexes.push(make_index(
        "idx_orders_invalid",
        "orders",
        &["code"],
        false,
        false,
    ));
    cache.indexes.push(make_index(
        "idx_orders_code_unique",
        "orders",
        &["code"],
        true,
        true,
    ));
    cache.indexes.push(make_index(
        "idx_orders_user_code",
        "orders",
        &["user_id", "code"],
        false,
        true,
    ));

    cache
}

fn enable_rule(rule_id: &str) -> Config {
    let mut cfg = Config::default();
    cfg.rules
        .insert(rule_id.to_string(), RuleConfig::new().disabled(false));
    cfg
}

fn analyze(sql: &str, cache: DbCache, config: Config) -> Vec<Violation> {
    let engine = safe_migrate::_internal::engine::engine::SafeMigrateEngine::new(config);
    let mut state = AnalysisState::new(cache);
    engine.analyze(sql, &mut state).expect("analyze")
}

#[test]
fn opt_in_rules_are_disabled_by_default_and_enabled_via_config() {
    let default_rules = safe_migrate::api::rules(&Config::default()).expect("rules");
    let explicit_idx = default_rules
        .iter()
        .find(|r| r.id == "require-explicit-index-name")
        .expect("opt-in rule registered");
    assert!(!explicit_idx.enabled);

    let enabled_cfg = enable_rule("require-explicit-index-name");
    let enabled_rule =
        safe_migrate::api::rule(&enabled_cfg, "require-explicit-index-name").expect("rule");
    assert!(enabled_rule.enabled);

    let sql = "CREATE INDEX CONCURRENTLY ON public.orders (created_at);";
    let default_v = analyze(sql, baseline_schema(180_000), Config::default());
    assert!(
        !default_v
            .iter()
            .any(|v| v.rule_id == "require-explicit-index-name")
    );

    let enabled_v = analyze(sql, baseline_schema(180_000), enabled_cfg);
    assert!(
        enabled_v
            .iter()
            .any(|v| v.rule_id == "require-explicit-index-name")
    );
}

#[test]
fn invalid_index_if_not_exists_fires_tier1_on_invalid_index_only() {
    let v_invalid = analyze(
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_invalid ON public.orders (code);",
        baseline_schema(180_000),
        Config::default(),
    );
    assert!(
        v_invalid
            .iter()
            .any(|v| v.rule_id == "invalid-index-if-not-exists" && v.tier == ViolationTier::Tier1),
        "expected Tier1 invalid-index-if-not-exists, got: {v_invalid:?}"
    );

    let v_valid = analyze(
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_code_unique ON public.orders (code);",
        baseline_schema(180_000),
        Config::default(),
    );
    assert!(
        !v_valid
            .iter()
            .any(|v| v.rule_id == "invalid-index-if-not-exists"),
        "valid index must not trigger invalid-index-if-not-exists: {v_valid:?}"
    );
}

#[test]
fn missing_fk_index_detects_unindexed_child_columns_and_skips_covered() {
    let v_missing = analyze(
        "CREATE TABLE public.invoices (id integer PRIMARY KEY, user_id integer REFERENCES public.users (id));",
        baseline_schema(180_000),
        Config::default(),
    );
    assert!(
        v_missing
            .iter()
            .any(|v| v.rule_id == "missing-fk-index" && v.tier == ViolationTier::Tier2),
        "expected missing-fk-index, got: {v_missing:?}"
    );

    let v_covered_create = analyze(
        "CREATE TABLE public.profiles (id integer PRIMARY KEY, user_id integer UNIQUE REFERENCES public.users (id));",
        baseline_schema(180_000),
        Config::default(),
    );
    assert!(
        !v_covered_create
            .iter()
            .any(|v| v.rule_id == "missing-fk-index"),
        "covered FK must not trigger missing-fk-index: {v_covered_create:?}"
    );

    let v_covered_alter = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES public.users (id) NOT VALID;",
        baseline_schema(180_000),
        Config::default(),
    );
    assert!(
        !v_covered_alter
            .iter()
            .any(|v| v.rule_id == "missing-fk-index"),
        "leading index (user_id, code) covers FK on (user_id): {v_covered_alter:?}"
    );
}

#[test]
fn drop_generated_expression_warns_tier2_on_stored_generated_column() {
    let v = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ALTER COLUMN total DROP EXPRESSION;",
        baseline_schema(180_000),
        Config::default(),
    );
    assert!(
        v.iter()
            .any(|v| v.rule_id == "drop-generated-expression" && v.tier == ViolationTier::Tier2),
        "expected drop-generated-expression, got: {v:?}"
    );
}

#[test]
fn add_primary_key_using_index_flags_nullable_column_and_nulls_not_distinct_warns() {
    let mut cache = baseline_schema(180_000);
    cache.relations.insert(
        ObjectId::new("public", "items"),
        make_table(
            "items",
            &[("code", "text", true), ("sku", "text", false)],
            250_000,
        ),
    );
    cache.indexes.push(make_index(
        "idx_items_code_u",
        "items",
        &["code"],
        true,
        true,
    ));
    cache
        .indexes
        .push(make_index("idx_items_sku_u", "items", &["sku"], true, true));

    let v_nullable_pk = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.items ADD PRIMARY KEY USING INDEX idx_items_code_u;",
        cache.clone(),
        Config::default(),
    );
    assert!(
        v_nullable_pk
            .iter()
            .any(|v| v.rule_id == "blocking-constraint" && v.tier == ViolationTier::Tier1),
        "nullable USING INDEX PK must trigger blocking-constraint: {v_nullable_pk:?}"
    );

    let v_not_null_pk = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.items ADD PRIMARY KEY USING INDEX idx_items_sku_u;",
        cache.clone(),
        Config::default(),
    );
    assert!(
        !v_not_null_pk
            .iter()
            .any(|v| v.rule_id == "blocking-constraint"),
        "NOT NULL USING INDEX PK must not trigger blocking-constraint: {v_not_null_pk:?}"
    );

    let v_nnd = analyze(
        "CREATE UNIQUE INDEX CONCURRENTLY idx_items_nnd ON public.items (code) NULLS NOT DISTINCT;",
        cache,
        Config::default(),
    );
    assert!(
        v_nnd
            .iter()
            .any(|v| v.rule_id == "nulls-not-distinct-nullable" && v.tier == ViolationTier::Tier2),
        "NULLS NOT DISTINCT on nullable column must warn: {v_nnd:?}"
    );
}

#[test]
fn volatile_check_constraint_and_pg18_fk_restrict_sqlstate() {
    let v_check = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD CONSTRAINT chk_now CHECK (created_at <= now()) NOT VALID;",
        baseline_schema(180_000),
        Config::default(),
    );
    assert!(
        v_check
            .iter()
            .any(|v| v.rule_id == "volatile-check-constraint" && v.tier == ViolationTier::Tier2),
        "volatile function in CHECK must warn: {v_check:?}"
    );

    let v_restrict_18 = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD CONSTRAINT fk_r FOREIGN KEY (user_id) REFERENCES public.users (id) ON DELETE RESTRICT NOT VALID;",
        baseline_schema(180_000),
        Config::default(),
    );
    assert!(
        v_restrict_18
            .iter()
            .any(|v| v.rule_id == "fk-restrict-sqlstate-change" && v.reason.contains("23001")),
        "PG 18+ RESTRICT FK must note 23001 SQLSTATE change: {v_restrict_18:?}"
    );

    let v_restrict_17 = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD CONSTRAINT fk_r FOREIGN KEY (user_id) REFERENCES public.users (id) ON DELETE RESTRICT NOT VALID;",
        baseline_schema(170_000),
        Config::default(),
    );
    assert!(
        !v_restrict_17
            .iter()
            .any(|v| v.rule_id == "fk-restrict-sqlstate-change"),
        "PG 17 must not emit PG 18 RESTRICT SQLSTATE advisory: {v_restrict_17:?}"
    );
}

#[test]
fn opt_in_timeout_rules_respect_settings_and_pg17_version_gate() {
    let sql_missing = "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD COLUMN notes text;";
    let v_idle = analyze(
        sql_missing,
        baseline_schema(180_000),
        enable_rule("require-idle-in-transaction-timeout"),
    );
    assert!(
        v_idle
            .iter()
            .any(|v| v.rule_id == "require-idle-in-transaction-timeout")
    );

    let sql_with_idle = "SET idle_in_transaction_session_timeout = '30s'; SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD COLUMN notes text;";
    let v_idle_ok = analyze(
        sql_with_idle,
        baseline_schema(180_000),
        enable_rule("require-idle-in-transaction-timeout"),
    );
    assert!(
        !v_idle_ok
            .iter()
            .any(|v| v.rule_id == "require-idle-in-transaction-timeout")
    );

    let v_tx_18 = analyze(
        sql_missing,
        baseline_schema(180_000),
        enable_rule("require-transaction-timeout"),
    );
    assert!(
        v_tx_18
            .iter()
            .any(|v| v.rule_id == "require-transaction-timeout")
    );

    let v_tx_16 = analyze(
        sql_missing,
        baseline_schema(160_000),
        enable_rule("require-transaction-timeout"),
    );
    assert!(
        !v_tx_16
            .iter()
            .any(|v| v.rule_id == "require-transaction-timeout"),
        "transaction_timeout does not exist on PG 16"
    );

    let sql_with_tx = "SET transaction_timeout = '60s'; SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD COLUMN notes text;";
    let v_tx_ok = analyze(
        sql_with_tx,
        baseline_schema(180_000),
        enable_rule("require-transaction-timeout"),
    );
    assert!(
        !v_tx_ok
            .iter()
            .any(|v| v.rule_id == "require-transaction-timeout")
    );
}

#[test]
fn opt_in_index_and_fk_rules_fire_only_when_enabled() {
    let v_jsonb = analyze(
        "CREATE INDEX CONCURRENTLY idx_meta ON public.orders USING gin (meta);",
        baseline_schema(180_000),
        enable_rule("prefer-jsonb-path-ops"),
    );
    assert!(v_jsonb.iter().any(|v| v.rule_id == "prefer-jsonb-path-ops"));

    let v_jsonb_ok = analyze(
        "CREATE INDEX CONCURRENTLY idx_meta ON public.orders USING gin (meta jsonb_path_ops);",
        baseline_schema(180_000),
        enable_rule("prefer-jsonb-path-ops"),
    );
    assert!(
        !v_jsonb_ok
            .iter()
            .any(|v| v.rule_id == "prefer-jsonb-path-ops")
    );

    let v_jsonb_expr = analyze(
        "CREATE INDEX CONCURRENTLY idx_meta_expr ON public.orders USING gin ((meta -> 'a'), meta);",
        baseline_schema(180_000),
        enable_rule("prefer-jsonb-path-ops"),
    );
    assert!(
        v_jsonb_expr
            .iter()
            .any(|v| v.rule_id == "prefer-jsonb-path-ops")
    );

    let v_jsonb_expr_ok = analyze(
        "CREATE INDEX CONCURRENTLY idx_meta_expr_ok ON public.orders USING gin ((meta -> 'a'), meta jsonb_path_ops);",
        baseline_schema(180_000),
        enable_rule("prefer-jsonb-path-ops"),
    );
    assert!(
        !v_jsonb_expr_ok
            .iter()
            .any(|v| v.rule_id == "prefer-jsonb-path-ops")
    );

    let v_btree_size = analyze(
        "CREATE INDEX CONCURRENTLY idx_bio ON public.orders (bio);",
        baseline_schema(180_000),
        enable_rule("btree-index-row-size"),
    );
    assert!(
        v_btree_size
            .iter()
            .any(|v| v.rule_id == "btree-index-row-size")
    );

    let v_btree_expr_then_col = analyze(
        "CREATE INDEX CONCURRENTLY idx_bio_expr ON public.orders (lower(code), bio);",
        baseline_schema(180_000),
        enable_rule("btree-index-row-size"),
    );
    assert!(
        v_btree_expr_then_col
            .iter()
            .any(|v| v.rule_id == "btree-index-row-size")
    );

    let v_hot = analyze(
        "CREATE INDEX CONCURRENTLY idx_created ON public.orders (created_at);",
        baseline_schema(180_000),
        enable_rule("index-blocks-hot-updates"),
    );
    assert!(
        v_hot
            .iter()
            .any(|v| v.rule_id == "index-blocks-hot-updates")
    );

    let v_hot_brin = analyze(
        "CREATE INDEX CONCURRENTLY idx_created_brin ON public.orders USING brin (created_at);",
        baseline_schema(180_000),
        enable_rule("index-blocks-hot-updates"),
    );
    assert!(
        !v_hot_brin
            .iter()
            .any(|v| v.rule_id == "index-blocks-hot-updates")
    );

    let v_hot_brin_pg15 = analyze(
        "CREATE INDEX CONCURRENTLY idx_created_brin ON public.orders USING brin (created_at);",
        baseline_schema(150_000),
        enable_rule("index-blocks-hot-updates"),
    );
    assert!(
        v_hot_brin_pg15
            .iter()
            .any(|v| v.rule_id == "index-blocks-hot-updates")
    );

    let v_redundant = analyze(
        "CREATE INDEX CONCURRENTLY idx_user_only ON public.orders (user_id);",
        baseline_schema(180_000),
        enable_rule("redundant-index-prefix"),
    );
    assert!(
        v_redundant
            .iter()
            .any(|v| v.rule_id == "redundant-index-prefix")
    );

    let v_hnsw = analyze(
        "CREATE INDEX CONCURRENTLY idx_vec ON public.orders USING hnsw (embedding vector_l2_ops);",
        baseline_schema(180_000),
        enable_rule("pgvector-hnsw-params"),
    );
    assert!(v_hnsw.iter().any(|v| v.rule_id == "pgvector-hnsw-params"));

    let v_hnsw_ok = analyze(
        "CREATE INDEX CONCURRENTLY idx_vec ON public.orders USING hnsw (embedding vector_l2_ops) WITH (m = 16, ef_construction = 64);",
        baseline_schema(180_000),
        enable_rule("pgvector-hnsw-params"),
    );
    assert!(
        !v_hnsw_ok
            .iter()
            .any(|v| v.rule_id == "pgvector-hnsw-params")
    );

    let v_gist = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD CONSTRAINT ex_uid EXCLUDE USING gist (user_id WITH =);",
        baseline_schema(180_000),
        enable_rule("require-btree-gist-extension"),
    );
    assert!(
        v_gist
            .iter()
            .any(|v| v.rule_id == "require-btree-gist-extension")
    );

    let v_gist_ok = analyze(
        "CREATE EXTENSION btree_gist; SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD CONSTRAINT ex_uid EXCLUDE USING gist (user_id WITH =);",
        baseline_schema(180_000),
        enable_rule("require-btree-gist-extension"),
    );
    assert!(
        !v_gist_ok
            .iter()
            .any(|v| v.rule_id == "require-btree-gist-extension")
    );

    let v_fk_on_del = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES public.users (id) NOT VALID;",
        baseline_schema(180_000),
        enable_rule("require-explicit-fk-on-delete"),
    );
    assert!(
        v_fk_on_del
            .iter()
            .any(|v| v.rule_id == "require-explicit-fk-on-delete")
    );

    let v_fk_defer = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES public.users (id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED NOT VALID;",
        baseline_schema(180_000),
        enable_rule("ban-deferrable-fk"),
    );
    assert!(v_fk_defer.iter().any(|v| v.rule_id == "ban-deferrable-fk"));
}

#[test]
fn partitioned_drop_index_recipe_avoids_concurrently_and_btree_gist_skips_arrays() {
    use safe_migrate::_internal::db::cache::IndexCache;
    let mut cache = baseline_schema(180_000);
    let mut part = RelationState::new(
        ObjectId::new("public", "events"),
        ObjectId::new("public", "postgres"),
        0,
        Some(500_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    part.partition_type = Some("RANGE".into());
    part.columns.push(Column::migration_created(
        "id".into(),
        Some("bigint".into()),
        false,
        None,
    ));
    cache.insert_baseline(ObjectId::new("public", "events"), part);
    cache.indexes.push(IndexCache {
        index_id: ObjectId::new("public", "idx_events_id"),
        table_id: ObjectId::new("public", "events"),
        definition: safe_migrate::_internal::model::index::IndexDefinition {
            method: Some("btree".into()),
            keys: vec![safe_migrate::_internal::model::index::IndexKey::column(
                "id",
            )],
            included: vec![],
            expression_keys: 0,
            unique: false,
            nulls_not_distinct: Some(false),
            predicate: safe_migrate::_internal::model::index::IndexPredicate::None,
            unestablished: false,
            valid: true,
            ready: true,
            live: true,
        },
        dependency_columns: vec!["id".into()],
        dependency_columns_known: true,
        is_immediate: true,
    });

    let v_drop = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; DROP INDEX public.idx_events_id;",
        cache,
        Config::default(),
    );
    let drop_viol = v_drop
        .iter()
        .find(|v| v.rule_id == "require-concurrent-drop-index")
        .expect("DROP INDEX on partitioned table should still emit concurrent-index");
    assert!(
        drop_viol
            .recipe
            .contains("does not support DROP INDEX CONCURRENTLY on partitioned tables"),
        "Partitioned DROP INDEX recipe must not recommend invalid DROP INDEX CONCURRENTLY: {drop_viol:#?}"
    );

    // Array columns use native GiST array ops, not btree_gist.
    let mut arr_cache = baseline_schema(180_000);
    if let Some(orders) = arr_cache
        .relations
        .get_mut(&ObjectId::new("public", "orders"))
    {
        orders.columns.push(Column::migration_created(
            "tags".into(),
            Some("text[]".into()),
            true,
            None,
        ));
    }
    let v_arr = analyze(
        "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD CONSTRAINT ex_tags EXCLUDE USING gist (tags WITH &&);",
        arr_cache,
        enable_rule("require-btree-gist-extension"),
    );
    assert!(
        !v_arr
            .iter()
            .any(|v| v.rule_id == "require-btree-gist-extension"),
        "Array column in EXCLUDE USING gist must not trigger require-btree-gist-extension: {v_arr:#?}"
    );
}

#[test]
fn validate_constraint_after_weak_lock_does_not_escalate_to_tier1() {
    let mut cache = baseline_schema(180_000);
    if let Some(orders) = cache.relations.get_mut(&ObjectId::new("public", "orders")) {
        orders.estimated_rows = Some(500_000);
    }
    let engine = safe_migrate::_internal::engine::engine::SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '2s'; SET statement_timeout = '30s';
             ALTER TABLE public.orders ADD CONSTRAINT chk_user CHECK (user_id > 0) NOT VALID;",
            &mut state,
        )
        .unwrap();
    let v = engine
        .analyze(
            "SET lock_timeout = '2s'; SET statement_timeout = '30s';
             CREATE INDEX CONCURRENTLY idx_orders_user ON public.orders (user_id);
             ALTER TABLE public.orders VALIDATE CONSTRAINT chk_user;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|x| x.rule_id == "blocking-constraint" && x.tier == ViolationTier::Tier1),
        "VALIDATE CONSTRAINT after SHARE UPDATE EXCLUSIVE (CREATE INDEX CONCURRENTLY) must not escalate to Tier1: {v:#?}"
    );
}
