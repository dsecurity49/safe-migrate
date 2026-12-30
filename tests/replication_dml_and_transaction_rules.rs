//! Tests for logical replication, DML selectivity, materialized view sizing, and transaction-assumed rules.

use crate::common::*;
use safe_migrate::_internal::analysis::facts::{
    PublicationObjectFact, PublicationRowFilter, PublicationScope,
};
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::ast::identifiers::{Ident, ObjectId, QualifiedName};
use safe_migrate::_internal::model::column::{Column, ColumnStatsCache};
use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::model::replication::PublicationState;
use safe_migrate::_internal::report::violations::ViolationTier;
use std::collections::BTreeMap;

fn make_col(name: &str, data_type: &str, is_nullable: bool) -> Column {
    Column::migration_created(
        name.to_string(),
        Some(data_type.to_string()),
        is_nullable,
        None,
    )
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
        .map(|(cname, ty, nullable)| make_col(cname, ty, *nullable))
        .collect();
    rel.columns_complete = true;
    rel
}

#[test]
fn attach_partition_with_timestamptz_check_skips_scan() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);

    let mut parent = make_table(
        "events",
        &[
            ("id", "bigint", false),
            ("created_at", "timestamptz", false),
        ],
        0,
    );
    parent.partition_type = Some("RANGE".to_string());
    parent.partition_keys = vec![("created_at".to_string(), "created_at".to_string())];
    cache.relations.insert(parent.id.clone(), parent);

    let child = make_table(
        "events_2026_12",
        &[
            ("id", "bigint", false),
            ("created_at", "timestamptz", false),
        ],
        500_000,
    );
    cache.relations.insert(child.id.clone(), child);

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let sql = "
        SET lock_timeout = '5s';
        ALTER TABLE public.events_2026_12
            ADD CONSTRAINT chk_2026_12
            CHECK (created_at >= '2026-12-01 00:00:00+00'::timestamptz AND created_at < '2027-01-01 00:00:00+00'::timestamptz) NOT VALID;
        ALTER TABLE public.events_2026_12 VALIDATE CONSTRAINT chk_2026_12;
        ALTER TABLE public.events ATTACH PARTITION public.events_2026_12 FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
    ";
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "blocking-partition-mutation" && v.tier == ViolationTier::Tier1),
        "Pre-validated matching timestamptz CHECK must avoid Tier1 blocking-partition-mutation: {violations:?}"
    );
}

#[test]
fn for_all_tables_publication_does_not_hard_halt_routine_ddl() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let users = make_table(
        "users",
        &[("id", "bigint", false), ("bio", "varchar(50)", true)],
        10_000,
    );
    cache.relations.insert(users.id.clone(), users);
    cache.publications.insert(
        "pub_all".to_string(),
        PublicationState {
            name: "pub_all".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![],
            generation: 0,
            all_sequences: false,
        },
    );

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let sql = "
        SET lock_timeout = '5s';
        SET statement_timeout = '5s';
        ALTER TABLE public.users ADD COLUMN IF NOT EXISTS note text;
        ALTER TABLE public.users ALTER COLUMN bio TYPE varchar(255);
        CREATE TABLE IF NOT EXISTS public.scratch_staging (x int);
    ";
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !violations.iter().any(|v| {
            (v.rule_id == "replicated-table-breaking-ddl"
                || v.rule_id == "publication-missing-replica-identity")
                && v.tier == ViolationTier::Tier1
        }),
        "FOR ALL TABLES publication must not Tier1 hard-HALT routine ADD COLUMN / widening / scratch CREATE TABLE: {violations:?}"
    );
}

#[test]
fn pg_stats_mcv_selectivity_evaluates_in_list() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let mut orders = make_table(
        "orders",
        &[("id", "bigint", false), ("status", "text", false)],
        500_000,
    );
    let mut stats = BTreeMap::new();
    stats.insert(
        "status".to_string(),
        ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(3.0),
            most_common_vals: vec!["active".into(), "pending".into(), "closed".into()],
            most_common_freqs: vec![0.60, 0.399, 0.001],
            histogram_bounds: vec![],
        },
    );
    orders.column_stats = stats;
    cache.relations.insert(orders.id.clone(), orders);

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let v_big = engine
        .analyze(
            "SET statement_timeout = '5s'; UPDATE public.orders SET status = 'archived' WHERE status IN ('active', 'pending');",
            &mut state,
        )
        .unwrap();
    assert!(
        v_big
            .iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "99.9% MCV IN list must trigger Tier1 unbounded-dml: {v_big:?}"
    );
}

#[test]
fn sleep_after_ddl_without_explicit_begin_is_flagged() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let users = make_table("users", &[("id", "bigint", false)], 50_000);
    cache.relations.insert(users.id.clone(), users);

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.users ADD COLUMN x int; SELECT pg_sleep(5);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "sleep-while-holding-lock" && x.tier == ViolationTier::Tier1),
        "DDL followed by pg_sleep without explicit BEGIN must flag sleep-while-holding-lock: {v:?}"
    );
}

#[test]
fn pg18_alter_constraint_enforced_flags_full_scan() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(180_000);
    let parent = make_table("parents", &[("id", "bigint", false)], 1_000);
    let child = make_table(
        "children",
        &[("id", "bigint", false), ("parent_id", "bigint", true)],
        500_000,
    );
    cache.relations.insert(parent.id.clone(), parent);
    cache.relations.insert(child.id.clone(), child);

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let sql = "
        SET lock_timeout = '5s';
        ALTER TABLE public.parents ADD PRIMARY KEY (id);
        ALTER TABLE public.children ADD CONSTRAINT fk_child_parent FOREIGN KEY (parent_id) REFERENCES public.parents (id) NOT ENFORCED;
        ALTER TABLE public.children ALTER CONSTRAINT fk_child_parent ENFORCED;
    ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "blocking-constraint" && x.tier == ViolationTier::Tier1),
        "PG 18 ALTER CONSTRAINT ... ENFORCED on 500k table must flag Tier1 synchronous-constraint-scan: {v:?}"
    );
}

#[test]
fn security_definer_without_search_path() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let engine = setup_engine();

    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze(
            "CREATE FUNCTION public.f_bad() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;",
            &mut s1,
        )
        .unwrap();
    assert!(
        v1.iter()
            .any(|x| x.rule_id == "security-definer-without-search-path"),
        "SECURITY DEFINER without SET search_path must be flagged: {v1:?}"
    );

    let mut s2 = AnalysisState::new(cache);
    let v2 = engine
        .analyze(
            "CREATE FUNCTION public.f_good() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1; $$;",
            &mut s2,
        )
        .unwrap();
    assert!(
        !v2.iter()
            .any(|x| x.rule_id == "security-definer-without-search-path"),
        "SECURITY DEFINER with SET search_path must pass: {v2:?}"
    );
}

#[test]
fn publication_where_row_filter_set_type_and_rename() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let items = make_table(
        "items",
        &[("id", "bigint", false), ("tenant_id", "int4", false)],
        10_000,
    );
    cache.relations.insert(items.id.clone(), items);
    cache.publications.insert(
        "pub_filtered".to_string(),
        PublicationState {
            name: "pub_filtered".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: QualifiedName::new(
                    Some(Ident::new("public", false)),
                    Ident::new("items", false),
                ),
                only: false,
                include_partitions: false,
                columns: None,
                row_filter: Some(PublicationRowFilter::CatalogSql(
                    "(tenant_id > 0)".to_string(),
                )),
            }]),
            params: vec![],
            generation: 0,
            all_sequences: false,
        },
    );

    let engine = setup_engine();

    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.items ALTER COLUMN tenant_id TYPE bigint;",
            &mut s1,
        )
        .unwrap();
    assert!(
        v1.iter().any(|x| x.rule_id == "chain-conflict"),
        "ALTER COLUMN TYPE on publication WHERE row-filter column must emit chain-conflict: {v1:?}"
    );

    let mut s2 = AnalysisState::new(cache);
    let v2 = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.items RENAME COLUMN tenant_id TO org_id;",
            &mut s2,
        )
        .unwrap();
    assert!(
        v2.iter()
            .any(|x| x.rule_id == "publication-row-filter-eviction"),
        "RENAME COLUMN on publication WHERE row-filter column must emit publication-row-filter-eviction: {v2:?}"
    );
}

#[test]
fn ctas_with_no_data_not_flagged() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let src = make_table("src", &[("id", "bigint", false)], 500_000);
    cache.relations.insert(src.id.clone(), src);

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "CREATE TABLE IF NOT EXISTS public.dst AS SELECT * FROM public.src WITH NO DATA;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "create-table-as-select"),
        "CTAS WITH NO DATA must not emit create-table-as-select: {v:?}"
    );
}

#[test]
fn benign_do_block_skips_opaque_dynamic_sql() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "DO $$ BEGIN -- ALTER TABLE public.users DROP COLUMN id;\n RAISE NOTICE 'done'; END $$;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "opaque-dynamic-sql"),
        "Benign DO block with only comments and RAISE NOTICE must not emit opaque-dynamic-sql: {v:?}"
    );
}

#[test]
fn pg18_edge_catalog_conflicts_and_array_domain() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut ft = make_table("ft_csv", &[("id", "int4", true)], 10);
    ft.kind = RelationKind::ForeignTable;
    cache.relations.insert(ft.id.clone(), ft);

    let t = make_table("t_nn", &[("val", "int4", false)], 100);
    cache.relations.insert(t.id.clone(), t);

    let engine = setup_engine();

    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze("TRUNCATE TABLE public.ft_csv;", &mut s1)
        .unwrap();
    assert!(
        !v1.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 14+ supports FDW TRUNCATE on foreign tables without unconditional chain-conflict: {v1:?}"
    );

    let mut s2 = AnalysisState::new(cache.clone());
    let v2 = engine
        .analyze(
            "ALTER TABLE public.t_nn ADD CONSTRAINT nn_val NOT NULL val NOT VALID;",
            &mut s2,
        )
        .unwrap();
    assert!(
        v2.iter().any(|x| x.rule_id == "chain-conflict"),
        "ADD CONSTRAINT NOT NULL NOT VALID on already NOT NULL column must emit chain-conflict: {v2:?}"
    );

    let mut s3 = AnalysisState::new(cache);
    let v3 = engine
        .analyze("CREATE DOMAIN public.domainint4arr AS int4[1];", &mut s3)
        .unwrap();
    assert!(
        !v3.iter().any(|x| x.rule_id == "chain-conflict"),
        "Valid array-bounded CREATE DOMAIN int4[1] must not emit chain-conflict: {v3:?}"
    );
}

#[test]
fn cross_version_ddl_gates_and_diffs() {
    // PG 14 rejects FOR TABLES IN SCHEMA and ADD COLUMN ... GENERATED AS IDENTITY on partitioned table
    let mut cache14 = synced_cache();
    cache14.pg_version_num = Some(140_015);
    let mut part = make_table("p_events", &[("id", "bigint", false)], 0);
    part.partition_type = Some("RANGE".to_string());
    part.partition_keys = vec![("id".to_string(), "id".to_string())];
    cache14.relations.insert(part.id.clone(), part);

    let engine = setup_engine();

    let mut s_pub = AnalysisState::new(cache14.clone());
    let v_pub = engine
        .analyze(
            "CREATE PUBLICATION p_schema FOR TABLES IN SCHEMA public;",
            &mut s_pub,
        )
        .unwrap();
    assert!(
        v_pub.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 14 must reject FOR TABLES IN SCHEMA: {v_pub:?}"
    );

    let mut s_id = AnalysisState::new(cache14);
    let v_id = engine
        .analyze(
            "ALTER TABLE public.p_events ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY;",
            &mut s_id,
        )
        .unwrap();
    assert!(
        v_id.iter().any(|x| x.rule_id == "chain-conflict"),
        "PG 14 must reject ADD COLUMN GENERATED AS IDENTITY on partitioned table: {v_id:?}"
    );

    // S-0016: WHERE val = val + 0 is non-sargable on 1M table even with index on val
    let mut cache17 = synced_cache();
    cache17.pg_version_num = Some(170_000);
    let big = make_table("big_sarg", &[("val", "int4", false)], 1_000_000);
    cache17.relations.insert(big.id.clone(), big);
    let mut s_sarg = AnalysisState::new(cache17);
    engine
        .analyze(
            "CREATE INDEX CONCURRENTLY idx_big_sarg_val ON public.big_sarg (val);",
            &mut s_sarg,
        )
        .unwrap();
    let v_sarg = engine
        .analyze(
            "SET statement_timeout = '5s'; UPDATE public.big_sarg SET val = 1 WHERE val = val + 0;",
            &mut s_sarg,
        )
        .unwrap();
    assert!(
        v_sarg.iter().any(|x| x.rule_id == "unindexed-dml-scan"),
        "WHERE val = val + 0 must be flagged as non-sargable unindexed-dml-scan: {v_sarg:?}"
    );
}

#[test]
fn assume_in_transaction_flags_concurrent_index_and_enum_add_value() {
    let mut cache = synced_cache();
    let t = make_table("orders", &[("id", "bigint", false)], 50_000);
    cache.relations.insert(t.id.clone(), t);

    // Default (autocommit): CREATE INDEX CONCURRENTLY is allowed
    let default_engine = setup_engine();
    let mut s_default = AnalysisState::new(cache.clone());
    let v_default = default_engine
        .analyze(
            "CREATE INDEX CONCURRENTLY idx_orders_id ON public.orders (id);",
            &mut s_default,
        )
        .unwrap();
    assert!(
        !v_default
            .iter()
            .any(|v| v.rule_id == "concurrent-in-transaction"),
        "Autocommit mode must allow CREATE INDEX CONCURRENTLY: {v_default:?}"
    );

    // --assume-in-transaction: C24 (CREATE INDEX CONCURRENTLY) is Tier1
    let tx_engine = crate::_internal::engine::engine::SafeMigrateEngine::new(
        crate::api::Config::default().with_assume_in_transaction(true),
    );
    let mut s_c24 = AnalysisState::new(cache.clone());
    let v_c24 = tx_engine
        .analyze(
            "CREATE INDEX CONCURRENTLY idx_orders_id ON public.orders (id);",
            &mut s_c24,
        )
        .unwrap();
    assert!(
        v_c24
            .iter()
            .any(|v| v.rule_id == "concurrent-in-transaction" && v.tier == ViolationTier::Tier1),
        "assume_in_transaction must flag CREATE INDEX CONCURRENTLY as Tier1: {v_c24:?}"
    );

    // --assume-in-transaction: C39 (ALTER TYPE ADD VALUE + use in same migration)
    let mut s_c39 = AnalysisState::new(cache);
    let v_c39 = tx_engine
        .analyze(
            "CREATE TYPE public.order_status AS ENUM ('open');
             ALTER TYPE public.order_status ADD VALUE 'refunded';
             CREATE TABLE public.refund_log (s public.order_status DEFAULT 'refunded');",
            &mut s_c39,
        )
        .unwrap();
    assert!(
        v_c39
            .iter()
            .any(|v| v.rule_id == "alter-type-add-value-txn"),
        "assume_in_transaction must flag ALTER TYPE ADD VALUE: {v_c39:?}"
    );
    assert!(
        v_c39.iter().any(|v| v.rule_id == "chain-conflict"),
        "assume_in_transaction must flag same-transaction enum use: {v_c39:?}"
    );
}

#[test]
fn publication_drop_and_set_table_removal_flags_breaking_ddl() {
    let mut cache = synced_cache();
    let t1 = make_table(
        "orders",
        &[("id", "bigint", false), ("note", "text", true)],
        10_000,
    );
    let t2 = make_table("payments", &[("id", "bigint", false)], 10_000);
    cache.relations.insert(t1.id.clone(), t1);
    cache.relations.insert(t2.id.clone(), t2);

    let engine = setup_engine();

    // C40: ALTER PUBLICATION ... DROP TABLE -> Tier1 replicated-table-breaking-ddl
    let mut s_drop = AnalysisState::new(cache.clone());
    engine
        .analyze(
            "CREATE PUBLICATION app_pub FOR TABLE public.orders, public.payments;",
            &mut s_drop,
        )
        .unwrap();
    let v_drop = engine
        .analyze(
            "ALTER PUBLICATION app_pub DROP TABLE public.orders;",
            &mut s_drop,
        )
        .unwrap();
    assert!(
        v_drop
            .iter()
            .any(|v| v.rule_id == "replicated-table-breaking-ddl"
                && v.tier == ViolationTier::Tier1),
        "DROP TABLE from publication must emit Tier1 replicated-table-breaking-ddl: {v_drop:?}"
    );

    // SET TABLE removing payments -> Tier1 replicated-table-breaking-ddl
    let mut s_set = AnalysisState::new(cache.clone());
    engine
        .analyze(
            "CREATE PUBLICATION app_pub FOR TABLE public.orders, public.payments;",
            &mut s_set,
        )
        .unwrap();
    let v_set = engine
        .analyze(
            "ALTER PUBLICATION app_pub SET TABLE public.orders;",
            &mut s_set,
        )
        .unwrap();
    assert!(
        v_set
            .iter()
            .any(|v| v.rule_id == "replicated-table-breaking-ddl"
                && v.tier == ViolationTier::Tier1),
        "SET TABLE removing an existing table must emit Tier1 replicated-table-breaking-ddl: {v_set:?}"
    );

    // SET TABLE retaining both tables (only adding column list) -> no removal violation
    let mut s_keep = AnalysisState::new(cache);
    engine
        .analyze(
            "CREATE PUBLICATION app_pub FOR TABLE public.orders, public.payments;",
            &mut s_keep,
        )
        .unwrap();
    let v_keep = engine
        .analyze(
            "ALTER PUBLICATION app_pub SET TABLE public.orders (id, note), public.payments;",
            &mut s_keep,
        )
        .unwrap();
    assert!(
        !v_keep
            .iter()
            .any(|v| v.rule_id == "replicated-table-breaking-ddl"),
        "SET TABLE retaining all published tables must not emit removal violation: {v_keep:?}"
    );
}

#[test]
fn matview_refresh_scales_with_source_table_size() {
    let mut cache = synced_cache();
    let src = make_table("events", &[("id", "bigint", false)], 1_000_000);
    cache.relations.insert(src.id.clone(), src);

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "CREATE MATERIALIZED VIEW public.daily_summary AS SELECT count(*) AS cnt FROM public.events;",
            &mut state,
        )
        .unwrap();
    let v = engine
        .analyze(
            "REFRESH MATERIALIZED VIEW public.daily_summary;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "blocking-mat-view-refresh" && x.tier == ViolationTier::Tier1),
        "Small matview over 1M-row source table must escalate to Tier1 blocking-mat-view-refresh: {v:?}"
    );
}

#[test]
fn utf8_temporal_literals_and_opaque_do_raise_guards() {
    // [29] Multibyte UTF-8 literal in temporal parser must not panic
    let mut cache = synced_cache();
    let t = make_table("t_utf8", &[("created_at", "timestamptz", false)], 100_000);
    cache.relations.insert(t.id.clone(), t);
    let engine = setup_engine();
    let mut s_utf8 = AnalysisState::new(cache.clone());
    let _ = engine
        .analyze(
            "UPDATE public.t_utf8 SET created_at = NOW() WHERE created_at >= '2026-01-01 00:00:0é';",
            &mut s_utf8,
        )
        .unwrap();

    // [16] RAISE NOTICE with function call expression stays opaque
    let mut s_raise = AnalysisState::new(cache.clone());
    let v_raise = engine
        .analyze(
            "DO $$ BEGIN RAISE NOTICE '%', pg_sleep(1); END $$;",
            &mut s_raise,
        )
        .unwrap();
    assert!(
        v_raise.iter().any(|v| v.rule_id == "opaque-dynamic-sql"),
        "RAISE NOTICE with expression argument must remain opaque: {v_raise:?}"
    );

    // [27] & [28] SET search_path TO DEFAULT and ALTER FUNCTION SECURITY DEFINER
    let mut s_sec = AnalysisState::new(cache.clone());
    let v_sec = engine
        .analyze(
            "CREATE FUNCTION public.fn_def() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path TO DEFAULT AS $$ SELECT 1; $$;",
            &mut s_sec,
        )
        .unwrap();
    assert!(
        v_sec
            .iter()
            .any(|v| v.rule_id == "security-definer-without-search-path"),
        "SET search_path TO DEFAULT must not count as pinned: {v_sec:?}"
    );

    let mut s_alt = AnalysisState::new(cache);
    let v_alt = engine
        .analyze(
            "CREATE FUNCTION public.fn_inv() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;
             ALTER FUNCTION public.fn_inv() SECURITY DEFINER;",
            &mut s_alt,
        )
        .unwrap();
    assert!(
        v_alt
            .iter()
            .any(|v| v.rule_id == "security-definer-without-search-path"),
        "ALTER FUNCTION ... SECURITY DEFINER without SET search_path must warn: {v_alt:?}"
    );
}

#[test]
fn baseline_not_enforced_fk_hydrates_from_typed_enforced_field() {
    use crate::_internal::model::constraint::{ConstraintKind, ConstraintState};

    let mut cache = synced_cache();
    let parent = make_table("parent_enf", &[("id", "bigint", false)], 10_000);
    let child = make_table(
        "child_enf",
        &[("id", "bigint", false), ("parent_id", "bigint", true)],
        100_000,
    );
    let child_id = child.id.clone();
    cache.relations.insert(parent.id.clone(), parent);
    cache.relations.insert(child_id.clone(), child);
    cache.constraints.push(ConstraintState {
        table_id: child_id.clone(),
        name: "fk_not_enforced".to_string(),
        kind: ConstraintKind::ForeignKey,
        validated: false,
        enforced: false,
        definition: None,
        backing_index: None,
    });
    cache.constraints.push(ConstraintState {
        table_id: child_id,
        name: "fk_already_enforced".to_string(),
        kind: ConstraintKind::ForeignKey,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: None,
    });

    let engine = setup_engine();

    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze(
            "ALTER TABLE public.child_enf ALTER CONSTRAINT fk_not_enforced ENFORCED;",
            &mut s1,
        )
        .unwrap();
    assert!(
        v1.iter().any(|v| v.rule_id == "blocking-constraint"),
        "baseline NOT ENFORCED FK (definition: None, enforced: false) must trigger blocking-constraint: {v1:?}"
    );

    let mut s2 = AnalysisState::new(cache);
    let v2 = engine
        .analyze(
            "ALTER TABLE public.child_enf ALTER CONSTRAINT fk_already_enforced ENFORCED;",
            &mut s2,
        )
        .unwrap();
    assert!(
        !v2.iter().any(|v| v.rule_id == "blocking-constraint"),
        "already-enforced baseline FK must be a no-op: {v2:?}"
    );
}
