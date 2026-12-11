use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::analysis::state::Confidence;
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::{
    CAPABILITY_COLUMN_STATS, CAPABILITY_LOGICAL_SLOTS, CAPABILITY_PUB_REL_COLUMNS,
    CAPABILITY_SERVER_TIMEZONE, CAPABILITY_SUB_RELS, CatalogCoverageBuilder, CatalogFamily,
    DbCache, DbCacheVersioned,
};
use crate::_internal::engine::engine::SafeMigrateEngine;
use crate::_internal::model::column::{Column, ColumnStatsCache};
use crate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use crate::_internal::model::role::RoleState;
use crate::_internal::model::schema::SchemaState;
use crate::api::Config;
use std::collections::BTreeSet;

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

fn rule_set(sql: &str, cache: DbCache) -> (BTreeSet<String>, Confidence) {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    let findings = engine.analyze(sql, &mut state).expect("analyze migration");
    let rules = findings
        .into_iter()
        .map(|v| v.rule_id.to_string())
        .collect();
    (rules, state.confidence().clone())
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
            let (curr_rules, _) = rule_set(sql, base_cache_with_table(rows));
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

    let (before_rules, before_conf) = rule_set(sql, cache);
    let (after_rules, after_conf) = rule_set(sql, roundtripped);
    assert_eq!(before_rules, after_rules);
    assert_eq!(before_conf, after_conf);
}

#[test]
fn mr_clearing_capability_bits_never_increases_confidence() {
    let all_caps = [
        CAPABILITY_PUB_REL_COLUMNS,
        CAPABILITY_LOGICAL_SLOTS,
        CAPABILITY_SUB_RELS,
        CAPABILITY_SERVER_TIMEZONE,
        CAPABILITY_COLUMN_STATS,
    ];
    let sql = "ALTER TABLE public.orders ADD COLUMN note text;";
    let full_cache = base_cache_with_table(20_000);
    let (_, base_conf) = rule_set(sql, full_cache.clone());

    for bit in all_caps {
        let mut degraded = full_cache.clone();
        degraded.capability_bits &= !bit;
        if bit == CAPABILITY_SERVER_TIMEZONE {
            degraded.server_timezone_is_utc = None;
        }
        if bit == CAPABILITY_COLUMN_STATS {
            for rel in degraded.relations.values_mut() {
                rel.column_stats.clear();
            }
        }
        let (_, degraded_conf) = rule_set(sql, degraded);
        if base_conf == Confidence::Tainted {
            assert_eq!(
                degraded_conf,
                Confidence::Tainted,
                "clearing capability bit {bit:#x} must never promote Tainted to Exact"
            );
        }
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

    let (bare_rules, bare_conf) = rule_set(bare, base_cache_with_table(50_000));
    let (dec_rules, dec_conf) = rule_set(decorated, base_cache_with_table(50_000));
    assert_eq!(bare_rules, dec_rules);
    assert_eq!(bare_conf, dec_conf);
}
