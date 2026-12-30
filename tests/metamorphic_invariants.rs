use crate::_internal::analysis::facts::{
    PublicationObjectFact, PublicationRowFilter, PublicationScope,
};
use crate::_internal::analysis::state::{AnalysisState, Confidence};
use crate::_internal::ast::identifiers::{Ident, ObjectId, QualifiedName};
use crate::_internal::db::cache::{
    CAPABILITY_COLUMN_STATS, CAPABILITY_LOGICAL_SLOTS, CAPABILITY_PUB_REL_COLUMNS,
    CAPABILITY_SERVER_TIMEZONE, CAPABILITY_SUB_RELS, CatalogCoverageBuilder, CatalogFamily,
    DbCache, DbCacheVersioned, IndexCache,
};
use crate::_internal::engine::engine::SafeMigrateEngine;
use crate::_internal::model::column::{Column, ColumnStatsCache};
use crate::_internal::model::index::{IndexDefinition, IndexKey, IndexPredicate};
use crate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use crate::_internal::model::replication::PublicationState;
use crate::_internal::model::role::RoleState;
use crate::_internal::model::schema::SchemaState;
use crate::_internal::report::violations::ViolationTier;
use crate::api::Config;
use std::collections::{BTreeMap, BTreeSet};

fn base_cache_with_table(estimated_rows: u64) -> DbCache {
    let mut cache = DbCache::new();
    cache.pg_version_num = Some(160_000);
    let mut builder = CatalogCoverageBuilder::from_sync_scope(None);
    for family in CatalogFamily::ALL {
        builder.record(*family);
    }
    cache.coverage = builder.finish();
    cache.capability_bits = CAPABILITY_PUB_REL_COLUMNS
        | CAPABILITY_LOGICAL_SLOTS
        | CAPABILITY_SUB_RELS
        | CAPABILITY_SERVER_TIMEZONE
        | CAPABILITY_COLUMN_STATS;
    cache.server_timezone_is_utc = Some(true);

    let postgres = ObjectId::new("", "postgres");
    cache.roles.insert(
        postgres.clone(),
        RoleState {
            id: postgres.clone(),
            is_superuser: true,
            can_login: true,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    cache.schemas.insert(
        "public".to_string(),
        SchemaState {
            name: "public".to_string(),
            owner: postgres.clone(),
            generation: 0,
        },
    );

    let rel_id = ObjectId::new("public", "orders");
    let mut rel = RelationState::new(
        rel_id.clone(),
        postgres,
        0,
        Some(estimated_rows),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns.push(Column::migration_created(
        "id".to_string(),
        Some("bigint".to_string()),
        false,
        None,
    ));
    rel.columns.push(Column::migration_created(
        "status".to_string(),
        Some("varchar(50)".to_string()),
        true,
        None,
    ));
    rel.columns.push(Column::migration_created(
        "amount".to_string(),
        Some("integer".to_string()),
        true,
        None,
    ));
    rel.columns.push(Column::migration_created(
        "created_at".to_string(),
        Some("timestamp without time zone".to_string()),
        true,
        None,
    ));
    rel.columns_complete = true;
    rel.column_stats.insert(
        "status".to_string(),
        ColumnStatsCache {
            null_frac: Some(0.05),
            n_distinct: Some(5.0),
            most_common_vals: vec!["pending".to_string(), "paid".to_string()],
            most_common_freqs: vec![0.4, 0.5],
            histogram_bounds: Vec::new(),
        },
    );
    cache.relations.insert(rel_id, rel);
    cache
}

fn cache_with_amount_index(estimated_rows: u64) -> DbCache {
    let mut cache = base_cache_with_table(estimated_rows);
    cache.indexes.push(IndexCache {
        index_id: ObjectId::new("public", "idx_orders_amount"),
        table_id: ObjectId::new("public", "orders"),
        is_immediate: true,
        dependency_columns: vec!["amount".to_string()],
        dependency_columns_known: true,
        definition: IndexDefinition {
            method: Some("btree".to_string()),
            keys: vec![IndexKey::column("amount")],
            included: Vec::new(),
            expression_keys: 0,
            unique: false,
            nulls_not_distinct: None,
            predicate: IndexPredicate::None,
            valid: true,
            ready: true,
            live: true,
            unestablished: false,
        },
    });
    cache
}

fn cache_with_publication(estimated_rows: u64) -> DbCache {
    let mut cache = base_cache_with_table(estimated_rows);
    cache.publications.insert(
        "pub_orders".to_string(),
        PublicationState {
            name: "pub_orders".to_string(),
            owner: Some("postgres".to_string()),
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: QualifiedName::new(
                    Some(Ident::new("public", false)),
                    Ident::new("orders", false),
                ),
                only: false,
                include_partitions: false,
                columns: Some(vec!["id".to_string(), "status".to_string()]),
                row_filter: Some(PublicationRowFilter::CatalogSql(
                    "(status = 'pending'::text)".to_string(),
                )),
            }]),
            params: Vec::new(),
            generation: 0,
            all_sequences: false,
        },
    );
    cache
}

type FindingMultiset = BTreeMap<(String, ViolationTier), usize>;

fn analyze_multiset(sql: &str, cache: DbCache) -> (FindingMultiset, Confidence, BTreeSet<String>) {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    let violations = engine.analyze(sql, &mut state).expect("analyze migration");
    let mut multiset: FindingMultiset = BTreeMap::new();
    for v in violations {
        *multiset.entry((v.rule_id.to_string(), v.tier)).or_insert(0) += 1;
    }
    let not_evaluated = state
        .not_evaluated()
        .iter()
        .map(|entry| entry.rule_id.to_string())
        .collect();
    (multiset, state.confidence().clone(), not_evaluated)
}

fn rule_ids(multiset: &FindingMultiset) -> BTreeSet<String> {
    multiset.keys().map(|(id, _)| id.clone()).collect()
}

#[test]
fn mr_rewrite_and_lock_rules_are_monotonic_in_estimated_rows() {
    let migrations = [
        "ALTER TABLE public.orders ADD COLUMN rnd double precision DEFAULT random() NOT NULL;",
        "ALTER TABLE public.orders ALTER COLUMN status TYPE integer USING 1;",
        "ALTER TABLE public.orders ADD CONSTRAINT chk_amt CHECK (amount > 0);",
        "CREATE INDEX idx_orders_status ON public.orders (status);",
        "UPDATE public.orders SET status = 'archived';",
        "DELETE FROM public.orders WHERE status = 'pending';",
    ];
    let row_tiers = [0_u64, 1_000, 15_000, 250_000, 5_000_000];

    for sql in migrations {
        let mut prev_rules: BTreeSet<String> = BTreeSet::new();
        for &rows in &row_tiers {
            let (curr_ms, _, _) = analyze_multiset(sql, base_cache_with_table(rows));
            let curr_rules = rule_ids(&curr_ms);
            assert!(
                prev_rules.is_subset(&curr_rules),
                "monotonicity violated for `{sql}` at rows={rows}: lost {:?} (prev={prev_rules:?}, curr={curr_rules:?})",
                prev_rules.difference(&curr_rules).collect::<Vec<_>>()
            );
            prev_rules = curr_rules;
        }
    }
}

#[test]
fn mr_v13_cache_roundtrip_preserves_analysis_findings_and_confidence() {
    let cache = base_cache_with_table(50_000);
    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded =
        bincode::serde::encode_to_vec(DbCacheVersioned::current(cache.clone()), config).unwrap();
    let decoded: DbCacheVersioned = bincode::serde::decode_from_slice(&encoded, config)
        .unwrap()
        .0;
    let roundtripped = decoded.into_cache().expect("V13 roundtrip must validate");

    let sql = "\
        SET lock_timeout = '2s';\n\
        SET statement_timeout = '30s';\n\
        ALTER TABLE public.orders ALTER COLUMN status TYPE integer USING 1;\n\
        DELETE FROM public.orders WHERE status = 'pending';\n";

    let (before_ms, before_conf, before_ne) = analyze_multiset(sql, cache);
    let (after_ms, after_conf, after_ne) = analyze_multiset(sql, roundtripped);
    assert_eq!(before_ms, after_ms);
    assert_eq!(before_conf, after_conf);
    assert_eq!(before_ne, after_ne);
}

#[test]
fn mr_clearing_capability_bits_degrades_dependent_rules_and_never_promotes_confidence() {
    // 1. Clearing CAPABILITY_LOGICAL_SLOTS or CAPABILITY_SUB_RELS marks
    //    subscription-uncoordinated-teardown as not_evaluated.
    {
        let full = cache_with_publication(20_000);
        let sql = "DROP PUBLICATION pub_orders;";
        let (_, base_conf, base_ne) = analyze_multiset(sql, full.clone());
        assert_eq!(base_conf, Confidence::Exact);
        assert!(
            !base_ne.contains("subscription-uncoordinated-teardown"),
            "full capabilities should evaluate subscription-uncoordinated-teardown: {base_ne:?}"
        );

        for bit in [CAPABILITY_LOGICAL_SLOTS, CAPABILITY_SUB_RELS] {
            let mut degraded = full.clone();
            degraded.capability_bits &= !bit;
            let (_, _, deg_ne) = analyze_multiset(sql, degraded);
            assert!(
                deg_ne.contains("subscription-uncoordinated-teardown"),
                "clearing bit {bit:#x} must mark subscription-uncoordinated-teardown not_evaluated: {deg_ne:?}"
            );
        }
    }

    // 2. Clearing CAPABILITY_PUB_REL_COLUMNS marks publication-row-filter-eviction not_evaluated.
    {
        let full = cache_with_publication(20_000);
        let sql = "ALTER TABLE public.orders DROP COLUMN status;";
        let (base_ms, base_conf, base_ne) = analyze_multiset(sql, full.clone());
        assert_eq!(base_conf, Confidence::Exact);
        assert!(
            rule_ids(&base_ms).contains("publication-row-filter-eviction"),
            "full capabilities must fire publication-row-filter-eviction: {base_ms:?}"
        );
        assert!(!base_ne.contains("publication-row-filter-eviction"));

        let mut degraded = full;
        degraded.capability_bits &= !CAPABILITY_PUB_REL_COLUMNS;
        for pub_state in degraded.publications.values_mut() {
            if let PublicationScope::Explicit(items) = &mut pub_state.scope {
                for item in items {
                    if let PublicationObjectFact::Table {
                        columns,
                        row_filter,
                        ..
                    } = item
                    {
                        *columns = None;
                        *row_filter = None;
                    }
                }
            }
        }
        let (_, _, deg_ne) = analyze_multiset(sql, degraded);
        assert!(
            deg_ne.contains("publication-row-filter-eviction"),
            "clearing CAPABILITY_PUB_REL_COLUMNS must mark publication-row-filter-eviction not_evaluated: {deg_ne:?}"
        );
    }

    // 3. Clearing CAPABILITY_SERVER_TIMEZONE prevents UTC fast-path from assuming no rewrite on
    //    timestamp -> timestamptz (findings must be a superset or equal, never promoted).
    {
        let full = base_cache_with_table(50_000);
        let sql = "ALTER TABLE public.orders ALTER COLUMN created_at TYPE timestamptz;";
        let (utc_ms, utc_conf, _) = analyze_multiset(sql, full.clone());
        assert_eq!(utc_conf, Confidence::Exact);
        assert!(
            !rule_ids(&utc_ms).contains("type-change-rewrite"),
            "UTC server_timezone_is_utc=true avoids timestamp->timestamptz rewrite: {utc_ms:?}"
        );

        let mut degraded = full;
        degraded.capability_bits &= !CAPABILITY_SERVER_TIMEZONE;
        let (deg_ms, _, _) = analyze_multiset(sql, degraded);
        assert!(
            rule_ids(&deg_ms).contains("type-change-rewrite"),
            "clearing CAPABILITY_SERVER_TIMEZONE must not assume UTC no-rewrite: {deg_ms:?}"
        );
    }

    // 4. Clearing CAPABILITY_COLUMN_STATS never promotes confidence or silently drops unindexed scan.
    {
        let full = base_cache_with_table(50_000);
        let sql = "DELETE FROM public.orders WHERE status = 'pending';";
        let (base_ms, base_conf, _) = analyze_multiset(sql, full.clone());
        let mut degraded = full;
        degraded.capability_bits &= !CAPABILITY_COLUMN_STATS;
        for rel in degraded.relations.values_mut() {
            rel.column_stats.clear();
        }
        let (deg_ms, deg_conf, _) = analyze_multiset(sql, degraded);
        if base_conf == Confidence::Tainted {
            assert_eq!(deg_conf, Confidence::Tainted);
        }
        assert!(
            rule_ids(&deg_ms).contains("unindexed-dml-scan"),
            "clearing CAPABILITY_COLUMN_STATS must still flag unindexed-dml-scan: {deg_ms:?} (base: {base_ms:?})"
        );
    }
}

#[test]
fn mr_non_suppression_comments_and_whitespace_do_not_change_findings() {
    let bare = "ALTER TABLE public.orders ADD CONSTRAINT chk_amt CHECK (amount > 0);";
    let decorated = "\
        -- leading note\n\
        /* multi-line\n\
           comment */\n\
        ALTER   TABLE\n\
            public.orders\n\
        ADD CONSTRAINT   chk_amt\n\
            CHECK (amount > 0) /* trailing */;\n";

    let (bare_ms, bare_conf, bare_ne) = analyze_multiset(bare, base_cache_with_table(50_000));
    let (dec_ms, dec_conf, dec_ne) = analyze_multiset(decorated, base_cache_with_table(50_000));
    assert_eq!(bare_ms, dec_ms);
    assert_eq!(bare_conf, dec_conf);
    assert_eq!(bare_ne, dec_ne);
}

#[test]
fn mr_keyword_casing_preserves_findings_and_confidence() {
    let upper = "ALTER TABLE public.orders ALTER COLUMN status TYPE integer USING 1;";
    let lower = "alter table public.orders alter column status type integer using 1;";
    let mixed = "Alter Table public.orders Alter Column status Type integer Using 1;";

    let (u_ms, u_conf, u_ne) = analyze_multiset(upper, base_cache_with_table(50_000));
    let (l_ms, l_conf, l_ne) = analyze_multiset(lower, base_cache_with_table(50_000));
    let (m_ms, m_conf, m_ne) = analyze_multiset(mixed, base_cache_with_table(50_000));
    assert_eq!(u_ms, l_ms);
    assert_eq!(u_conf, l_conf);
    assert_eq!(u_ne, l_ne);
    assert_eq!(u_ms, m_ms);
    assert_eq!(u_conf, m_conf);
    assert_eq!(u_ne, m_ne);
}

#[test]
fn mr_lowercase_identifier_quoting_preserves_findings() {
    let unquoted = "ALTER TABLE public.orders ALTER COLUMN status TYPE integer USING 1;";
    let quoted = r#"ALTER TABLE "public"."orders" ALTER COLUMN "status" TYPE integer USING 1;"#;

    let (u_ms, u_conf, u_ne) = analyze_multiset(unquoted, base_cache_with_table(50_000));
    let (q_ms, q_conf, q_ne) = analyze_multiset(quoted, base_cache_with_table(50_000));
    assert_eq!(u_ms, q_ms);
    assert_eq!(u_conf, q_conf);
    assert_eq!(u_ne, q_ne);
}

#[test]
fn mr_search_path_equivalence_with_schema_qualification() {
    let qualified = "ALTER TABLE public.orders ADD CONSTRAINT chk_amt CHECK (amount > 0);";
    let via_search_path =
        "SET search_path TO public;\nALTER TABLE orders ADD CONSTRAINT chk_amt CHECK (amount > 0);";

    let (q_ms, q_conf, q_ne) = analyze_multiset(qualified, base_cache_with_table(50_000));
    let (s_ms, s_conf, s_ne) = analyze_multiset(via_search_path, base_cache_with_table(50_000));
    assert_eq!(q_ms, s_ms);
    assert_eq!(q_conf, s_conf);
    assert_eq!(q_ne, s_ne);
}

#[test]
fn mr_do_block_wrapping_is_monotone() {
    let bare = "ALTER TABLE public.orders ADD CONSTRAINT chk_amt CHECK (amount > 0);";
    let wrapped =
        "DO $$ BEGIN ALTER TABLE public.orders ADD CONSTRAINT chk_amt CHECK (amount > 0); END $$;";

    let (bare_ms, _, _) = analyze_multiset(bare, base_cache_with_table(50_000));
    let (wrapped_ms, _, _) = analyze_multiset(wrapped, base_cache_with_table(50_000));
    let bare_ids = rule_ids(&bare_ms);
    let wrapped_ids = rule_ids(&wrapped_ms);
    assert!(
        bare_ids.is_subset(&wrapped_ids),
        "DO $$ wrapping must preserve core DDL findings: lost {:?} (bare={bare_ids:?}, wrapped={wrapped_ids:?})",
        bare_ids.difference(&wrapped_ids).collect::<Vec<_>>()
    );
}

#[test]
fn mr_sargability_degradation_is_monotone() {
    let sargable = "DELETE FROM public.orders WHERE amount = 42;";
    let non_sargable = "DELETE FROM public.orders WHERE amount + 0 = 42;";

    let (sarg_ms, _, _) = analyze_multiset(sargable, cache_with_amount_index(50_000));
    let (non_sarg_ms, _, _) = analyze_multiset(non_sargable, cache_with_amount_index(50_000));
    let sarg_ids = rule_ids(&sarg_ms);
    let non_sarg_ids = rule_ids(&non_sarg_ms);
    assert!(
        sarg_ids.is_subset(&non_sarg_ids),
        "sargability degradation must not lose findings: lost {:?} (sarg={sarg_ids:?}, non_sarg={non_sarg_ids:?})",
        sarg_ids.difference(&non_sarg_ids).collect::<Vec<_>>()
    );
    assert!(
        !sarg_ids.contains("unindexed-dml-scan"),
        "indexed equality predicate should not fire unindexed-dml-scan: {sarg_ids:?}"
    );
    assert!(
        non_sarg_ids.contains("unindexed-dml-scan"),
        "non-sargable amount + 0 predicate must fire unindexed-dml-scan: {non_sarg_ids:?}"
    );
}
