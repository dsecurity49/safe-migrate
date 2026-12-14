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
fn fix1_attach_partition_with_timestamptz_check_skips_scan() {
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
fn v16_01_for_all_tables_publication_does_not_hard_halt_routine_ddl() {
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
fn v16_02_pg_stats_mcv_selectivity_evaluates_in_list() {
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
fn v16_03_sleep_after_ddl_without_explicit_begin_is_flagged() {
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
fn v16_04_pg18_alter_constraint_enforced_flags_full_scan() {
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
fn v16_05_security_definer_without_search_path() {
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
fn v16_07_publication_where_row_filter_set_type_and_rename() {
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
fn v16_09_ctas_with_no_data_not_flagged() {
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
fn v16_10_benign_do_block_skips_opaque_dynamic_sql() {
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
fn v16_11_pg18_edge_catalog_conflicts_and_array_domain() {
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
        v1.iter().any(|x| x.rule_id == "chain-conflict"),
        "TRUNCATE foreign table must emit chain-conflict: {v1:?}"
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
fn v16_12_and_cross_version_diffs() {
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
