//! Integration tests for RLS default-deny, DROP OWNED, SET SCHEMA, column default,
//! enum evolution, view/matview, quadratic OFFSET backfill, autovacuum, and hot-table trigger rules.

use crate::common::*;
use safe_migrate::_internal::analysis::expr_ir::ExprIr;
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
use safe_migrate::_internal::model::column::Column;
use safe_migrate::_internal::model::extension::ExtensionState;
use safe_migrate::_internal::model::function::{FunctionState, RoutineKind};
use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::model::role::RoleState;
use safe_migrate::_internal::model::schema::SchemaState;
use safe_migrate::_internal::model::sequence::{
    SequenceKind, SequenceParameters, SequenceRuntime, SequenceState,
};
use safe_migrate::_internal::report::violations::ViolationTier;
use safe_migrate::api::config::{Config, RuleConfig};

fn make_relation(
    name: &str,
    owner: &str,
    kind: RelationKind,
    cols: &[(&str, &str, bool)],
    rows: u64,
) -> RelationState {
    let mut rel = RelationState::new(
        ObjectId::new("public", name),
        ObjectId::new("", owner),
        0,
        Some(rows),
        kind,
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

fn enable_rule(rule_id: &str) -> Config {
    let mut config = Config::default();
    config.rules.insert(
        rule_id.to_string(),
        RuleConfig {
            disabled: Some(false),
            ..RuleConfig::default()
        },
    );
    config
}

#[test]
fn rls_default_deny_defers_to_commit_and_catches_missing_policies() {
    let mut cache = synced_cache();
    cache.insert_baseline(
        ObjectId::new("public", "tenants"),
        make_relation(
            "tenants",
            "postgres",
            RelationKind::Table,
            &[("id", "bigint", false), ("org_id", "bigint", false)],
            50_000,
        ),
    );

    // Autocommit ENABLE RLS without policy -> Tier1
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache.clone());
    let v = engine
        .analyze(
            "ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "rls-default-deny" && x.tier == ViolationTier::Tier1),
        "Expected Tier1 rls-default-deny on non-empty baseline table: {v:#?}"
    );

    // Same-transaction ENABLE RLS + CREATE POLICY -> zero false positives
    let mut state_tx_safe = AnalysisState::new(cache.clone());
    let v_tx_safe = engine
        .analyze(
            "BEGIN;
             ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
             CREATE POLICY p_org ON public.tenants FOR SELECT USING (org_id > 0);
             COMMIT;",
            &mut state_tx_safe,
        )
        .unwrap();
    assert!(
        !v_tx_safe.iter().any(|x| x.rule_id == "rls-default-deny"),
        "Same-transaction ENABLE RLS + CREATE POLICY must not trigger rls-default-deny: {v_tx_safe:#?}"
    );

    // Same-transaction ENABLE RLS without policy -> Tier1 at COMMIT
    let mut state_tx_bad = AnalysisState::new(cache.clone());
    let v_tx_bad = engine
        .analyze(
            "BEGIN;
             ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
             COMMIT;",
            &mut state_tx_bad,
        )
        .unwrap();
    assert!(
        v_tx_bad
            .iter()
            .any(|x| x.rule_id == "rls-default-deny" && x.tier == ViolationTier::Tier1),
        "Committed transaction with ENABLE RLS and no policy must fire Tier1: {v_tx_bad:#?}"
    );

    // Rolled-back transaction -> zero violations
    let mut state_rb = AnalysisState::new(cache.clone());
    let v_rb = engine
        .analyze(
            "BEGIN;
             ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
             ROLLBACK;",
            &mut state_rb,
        )
        .unwrap();
    assert!(
        !v_rb.iter().any(|x| x.rule_id == "rls-default-deny"),
        "Rolled-back ENABLE RLS must not trigger rls-default-deny: {v_rb:#?}"
    );

    // Implicit transaction (--assume-in-transaction) evaluated at EOF
    let implicit_engine = SafeMigrateEngine::new(Config {
        assume_in_transaction: Some(true),
        ..Config::default()
    });
    let mut state_imp_safe = AnalysisState::new(cache.clone());
    let v_imp_safe = implicit_engine
        .analyze(
            "ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
             CREATE POLICY p_org ON public.tenants FOR SELECT USING (org_id > 0);",
            &mut state_imp_safe,
        )
        .unwrap();
    assert!(
        !v_imp_safe.iter().any(|x| x.rule_id == "rls-default-deny"),
        "Implicit tx ENABLE RLS + CREATE POLICY must not trigger rls-default-deny: {v_imp_safe:#?}"
    );

    let mut state_imp_bad = AnalysisState::new(cache.clone());
    let v_imp_bad = implicit_engine
        .analyze(
            "ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;",
            &mut state_imp_bad,
        )
        .unwrap();
    assert!(
        v_imp_bad
            .iter()
            .any(|x| x.rule_id == "rls-default-deny" && x.tier == ViolationTier::Tier1),
        "Implicit tx ENABLE RLS without policy must fire Tier1 at EOF: {v_imp_bad:#?}"
    );

    // FORCE ROW LEVEL SECURITY without policy -> Tier2
    let mut state_force = AnalysisState::new(cache);
    let v_force = engine
        .analyze(
            "ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;",
            &mut state_force,
        )
        .unwrap();
    assert!(
        v_force
            .iter()
            .any(|x| x.rule_id == "rls-default-deny" && x.tier == ViolationTier::Tier2),
        "FORCE ROW LEVEL SECURITY without policy must fire Tier2: {v_force:#?}"
    );
}

#[test]
fn drop_owned_flags_cascade_and_owned_objects() {
    let mut cache = synced_cache();
    cache.insert_baseline(
        ObjectId::new("public", "owned_tbl"),
        make_relation(
            "owned_tbl",
            "app_writer",
            RelationKind::Table,
            &[("id", "int", false)],
            1_000,
        ),
    );
    for role_name in ["app_writer", "empty_role"] {
        let id = ObjectId::new("", role_name);
        cache.roles.insert(
            id.clone(),
            RoleState {
                id,
                can_login: true,
                is_superuser: false,
                inherits: true,
                member_of: vec![],
                can_administer_membership: vec![],
                can_inherit_from: vec![],
                can_set_role_to: vec![],
            },
        );
    }
    let engine = setup_engine();

    let mut state_owned = AnalysisState::new(cache.clone());
    let v_owned = engine
        .analyze("DROP OWNED BY app_writer;", &mut state_owned)
        .unwrap();
    assert!(
        v_owned
            .iter()
            .any(|x| x.rule_id == "destructive-object-drop" && x.tier == ViolationTier::Tier1),
        "DROP OWNED BY role owning baseline table must be Tier1: {v_owned:#?}"
    );

    let mut state_cascade = AnalysisState::new(cache.clone());
    let v_cascade = engine
        .analyze("DROP OWNED BY empty_role CASCADE;", &mut state_cascade)
        .unwrap();
    assert!(
        v_cascade
            .iter()
            .any(|x| x.rule_id == "destructive-object-drop" && x.tier == ViolationTier::Tier1),
        "DROP OWNED BY ... CASCADE must be Tier1: {v_cascade:#?}"
    );

    let mut state_empty = AnalysisState::new(cache);
    let v_empty = engine
        .analyze("DROP OWNED BY empty_role;", &mut state_empty)
        .unwrap();
    assert!(
        v_empty
            .iter()
            .any(|x| x.rule_id == "destructive-object-drop" && x.tier == ViolationTier::Tier2),
        "DROP OWNED BY role with no known objects must be Tier2: {v_empty:#?}"
    );
}

#[test]
fn alter_set_schema_flags_baseline_objects_and_skips_new_objects() {
    let mut cache = synced_cache();
    cache.schemas.insert(
        "archive".to_string(),
        SchemaState {
            name: "archive".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );
    cache.insert_baseline(
        ObjectId::new("public", "users"),
        make_relation(
            "users",
            "postgres",
            RelationKind::Table,
            &[("id", "int", false)],
            100,
        ),
    );
    cache.insert_baseline(
        ObjectId::new("public", "v_users"),
        make_relation(
            "v_users",
            "postgres",
            RelationKind::View,
            &[("id", "int", false)],
            0,
        ),
    );
    cache.insert_baseline(
        ObjectId::new("public", "mv_users"),
        make_relation(
            "mv_users",
            "postgres",
            RelationKind::MaterializedView,
            &[("id", "int", false)],
            100,
        ),
    );
    cache.sequences.insert(
        ObjectId::new("public", "seq_users"),
        SequenceState {
            id: ObjectId::new("public", "seq_users"),
            owner: ObjectId::new("", "postgres"),
            owned_by: None,
            kind: SequenceKind::Standalone,
            parameters: SequenceParameters::default(),
            runtime: SequenceRuntime::unknown(),
            runtime_exact: false,
            generation: 0,
        },
    );
    cache.functions.insert(
        ObjectId::new("public", "fn_users()"),
        FunctionState::with_inputs(
            ObjectId::new("public", "fn_users()"),
            RoutineKind::Function,
            vec![],
        ),
    );
    cache.extensions.insert(
        "pg_trgm".to_string(),
        ExtensionState {
            name: "pg_trgm".to_string(),
            schema: Some("public".to_string()),
            version: Some("1.6".to_string()),
            relocatable: Some(true),
            owner: ObjectId::new("", "postgres"),
            members: std::collections::BTreeSet::new(),
            members_complete: true,
            config_tables: vec![],
            generation: 0,
        },
    );

    let engine = setup_engine();
    for sql in [
        "ALTER TABLE public.users SET SCHEMA archive;",
        "ALTER VIEW public.v_users SET SCHEMA archive;",
        "ALTER MATERIALIZED VIEW public.mv_users SET SCHEMA archive;",
        "ALTER SEQUENCE public.seq_users SET SCHEMA archive;",
        "ALTER FUNCTION public.fn_users() SET SCHEMA archive;",
        "ALTER EXTENSION pg_trgm SET SCHEMA archive;",
    ] {
        let mut state = AnalysisState::new(cache.clone());
        let v = engine.analyze(sql, &mut state).unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "backwards-incompatible-rename"
                    && x.tier == ViolationTier::Tier2),
            "Expected backwards-incompatible-rename for `{sql}`, got {v:#?}"
        );
    }

    // Newly created table moved to another schema should not trigger backwards-incompatible-rename
    let mut state_new = AnalysisState::new(cache);
    let v_new = engine
        .analyze(
            "CREATE TABLE public.fresh_tbl (id int);
             ALTER TABLE public.fresh_tbl SET SCHEMA archive;",
            &mut state_new,
        )
        .unwrap();
    assert!(
        !v_new
            .iter()
            .any(|x| x.rule_id == "backwards-incompatible-rename"),
        "Moving a newly created table must not fire backwards-incompatible-rename: {v_new:#?}"
    );
}

#[test]
fn drop_default_on_not_null_and_opt_in_ban_set_default() {
    let mut cache = synced_cache();
    let mut tbl = make_relation(
        "orders",
        "postgres",
        RelationKind::Table,
        &[("status", "text", false), ("note", "text", true)],
        1_000,
    );
    tbl.columns[0].default = Some(ExprIr::Literal("'pending'".to_string()));
    tbl.columns[1].default = Some(ExprIr::Literal("''".to_string()));
    cache.insert_baseline(ObjectId::new("public", "orders"), tbl);

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache.clone());
    let v_drop_nn = engine
        .analyze(
            "ALTER TABLE public.orders ALTER COLUMN status DROP DEFAULT;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_drop_nn
            .iter()
            .any(|x| x.rule_id == "destructive-object-drop" && x.tier == ViolationTier::Tier2),
        "DROP DEFAULT on baseline NOT NULL column must fire Tier2: {v_drop_nn:#?}"
    );

    let mut state_null = AnalysisState::new(cache.clone());
    let v_drop_null = engine
        .analyze(
            "ALTER TABLE public.orders ALTER COLUMN note DROP DEFAULT;",
            &mut state_null,
        )
        .unwrap();
    assert!(
        !v_drop_null
            .iter()
            .any(|x| x.rule_id == "destructive-object-drop"),
        "DROP DEFAULT on nullable column must not fire destructive-object-drop: {v_drop_null:#?}"
    );

    // ban-set-default is opt-in
    let mut state_default_off = AnalysisState::new(cache.clone());
    let v_off = engine
        .analyze(
            "ALTER TABLE public.orders ALTER COLUMN status SET DEFAULT 'new';",
            &mut state_default_off,
        )
        .unwrap();
    assert!(
        !v_off.iter().any(|x| x.rule_id == "ban-set-default"),
        "ban-set-default must be opt-in: {v_off:#?}"
    );

    let opt_in_engine = SafeMigrateEngine::new(enable_rule("ban-set-default"));
    let mut state_on = AnalysisState::new(cache);
    let v_on = opt_in_engine
        .analyze(
            "ALTER TABLE public.orders ALTER COLUMN status SET DEFAULT 'new';",
            &mut state_on,
        )
        .unwrap();
    assert!(
        v_on.iter()
            .any(|x| x.rule_id == "ban-set-default" && x.tier == ViolationTier::Tier3),
        "ban-set-default when enabled must fire Tier3 on baseline SET DEFAULT: {v_on:#?}"
    );
}

#[test]
fn enum_add_value_refinement_and_opt_in_ban_add_enum_value() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v_noop = engine
        .analyze(
            "CREATE TYPE public.job_state AS ENUM ('queued', 'done');
             BEGIN;
             ALTER TYPE public.job_state ADD VALUE IF NOT EXISTS 'done';
             COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_noop
            .iter()
            .any(|x| x.rule_id == "alter-type-add-value-txn"),
        "No-op ADD VALUE IF NOT EXISTS must not fire alter-type-add-value-txn: {v_noop:#?}"
    );

    let mut state_tx = setup_state();
    let v_tx = engine
        .analyze(
            "CREATE TYPE public.job_state AS ENUM ('queued', 'done');
             BEGIN;
             ALTER TYPE public.job_state ADD VALUE 'failed';
             COMMIT;",
            &mut state_tx,
        )
        .unwrap();
    let finding = v_tx
        .iter()
        .find(|x| x.rule_id == "alter-type-add-value-txn")
        .expect("expected alter-type-add-value-txn");
    assert!(finding.reason.contains("55P04"), "{}", finding.reason);
    assert!(
        finding.reason.contains("BEFORE/AFTER"),
        "{}",
        finding.reason
    );

    // opt-in ban-add-enum-value fires even outside a transaction
    let opt_in_engine = SafeMigrateEngine::new(enable_rule("ban-add-enum-value"));
    let mut state_ban = setup_state();
    let v_ban = opt_in_engine
        .analyze(
            "CREATE TYPE public.job_state AS ENUM ('queued');
             ALTER TYPE public.job_state ADD VALUE 'running';",
            &mut state_ban,
        )
        .unwrap();
    assert!(
        v_ban
            .iter()
            .any(|x| x.rule_id == "ban-add-enum-value" && x.tier == ViolationTier::Tier2),
        "ban-add-enum-value must fire Tier2 when enabled: {v_ban:#?}"
    );
}

#[test]
fn materialized_view_with_data_and_view_security_invoker_rules() {
    let mut cache = synced_cache();
    cache.insert_baseline(
        ObjectId::new("public", "big_events"),
        make_relation(
            "big_events",
            "postgres",
            RelationKind::Table,
            &[("id", "bigint", false)],
            500_000,
        ),
    );
    cache.insert_baseline(
        ObjectId::new("public", "v_public"),
        make_relation(
            "v_public",
            "postgres",
            RelationKind::View,
            &[("id", "bigint", false)],
            0,
        ),
    );
    let engine = setup_engine();

    let mut state_data = AnalysisState::new(cache.clone());
    let v_data = engine
        .analyze(
            "CREATE MATERIALIZED VIEW public.mv_big AS SELECT id FROM public.big_events;",
            &mut state_data,
        )
        .unwrap();
    assert!(
        v_data.iter().any(|x| {
            x.rule_id == "create-materialized-view-with-data" && x.tier == ViolationTier::Tier1
        }),
        "CREATE MATERIALIZED VIEW WITH DATA on 500k-row table must fire Tier1: {v_data:#?}"
    );

    let mut state_nodata = AnalysisState::new(cache.clone());
    let v_nodata = engine
        .analyze(
            "CREATE MATERIALIZED VIEW public.mv_big AS SELECT id FROM public.big_events WITH NO DATA;",
            &mut state_nodata,
        )
        .unwrap();
    assert!(
        !v_nodata
            .iter()
            .any(|x| x.rule_id == "create-materialized-view-with-data"),
        "WITH NO DATA must not fire create-materialized-view-with-data: {v_nodata:#?}"
    );

    for sql in [
        "ALTER VIEW public.v_public SET (security_invoker = true);",
        "ALTER VIEW public.v_public RESET (security_invoker);",
    ] {
        let mut s = AnalysisState::new(cache.clone());
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| {
                x.rule_id == "alter-view-security-invoker" && x.tier == ViolationTier::Tier2
            }),
            "Expected alter-view-security-invoker for `{sql}`, got {v:#?}"
        );
    }
}

#[test]
fn quadratic_offset_backfill_flags_nonzero_and_skips_zero_or_keyset() {
    let mut cache = synced_cache();
    cache.insert_baseline(
        ObjectId::new("public", "items"),
        make_relation(
            "items",
            "postgres",
            RelationKind::Table,
            &[("id", "bigint", false), ("flag", "boolean", true)],
            100_000,
        ),
    );
    let engine = setup_engine();

    for bad_sql in [
        "UPDATE public.items SET flag = true WHERE id IN (SELECT id FROM public.items ORDER BY id LIMIT 1000 OFFSET 5000);",
        "WITH batch AS (SELECT id FROM public.items ORDER BY id LIMIT 500 OFFSET 1000) DELETE FROM public.items WHERE id IN (SELECT id FROM batch);",
    ] {
        let mut s = AnalysisState::new(cache.clone());
        let v = engine.analyze(bad_sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| {
                x.rule_id == "quadratic-offset-backfill" && x.tier == ViolationTier::Tier2
            }),
            "Expected quadratic-offset-backfill for `{bad_sql}`, got {v:#?}"
        );
    }

    for safe_sql in [
        "UPDATE public.items SET flag = true WHERE id IN (SELECT id FROM public.items ORDER BY id LIMIT 1000 OFFSET 0);",
        "UPDATE public.items SET flag = true WHERE id > 5000 AND id <= 6000;",
    ] {
        let mut s = AnalysisState::new(cache.clone());
        let v = engine.analyze(safe_sql, &mut s).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "quadratic-offset-backfill"),
            "Must not fire quadratic-offset-backfill for `{safe_sql}`: {v:#?}"
        );
    }
}

#[test]
fn create_trigger_on_hot_table_scales_by_size_and_skips_new_tables() {
    let mut cache = synced_cache();
    cache.insert_baseline(
        ObjectId::new("public", "hot_orders"),
        make_relation(
            "hot_orders",
            "postgres",
            RelationKind::Table,
            &[("id", "bigint", false)],
            500_000,
        ),
    );
    cache.insert_baseline(
        ObjectId::new("public", "tiny_cfg"),
        make_relation(
            "tiny_cfg",
            "postgres",
            RelationKind::Table,
            &[("id", "bigint", false)],
            10,
        ),
    );
    let engine = setup_engine();

    let mut s_hot = AnalysisState::new(cache.clone());
    let v_hot = engine
        .analyze(
            "CREATE FUNCTION public.audit_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
             CREATE TRIGGER trg_hot AFTER INSERT ON public.hot_orders FOR EACH ROW EXECUTE FUNCTION public.audit_fn();",
            &mut s_hot,
        )
        .unwrap();
    assert!(
        v_hot.iter().any(|x| {
            x.rule_id == "create-trigger-on-hot-table" && x.tier == ViolationTier::Tier1
        }),
        "CREATE TRIGGER on 500k-row baseline table must fire Tier1: {v_hot:#?}"
    );

    let mut s_small = AnalysisState::new(cache.clone());
    let v_small = engine
        .analyze(
            "CREATE FUNCTION public.audit_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
             CREATE TRIGGER trg_tiny AFTER INSERT ON public.tiny_cfg FOR EACH ROW EXECUTE FUNCTION public.audit_fn();",
            &mut s_small,
        )
        .unwrap();
    assert!(
        !v_small
            .iter()
            .any(|x| x.rule_id == "create-trigger-on-hot-table"),
        "CREATE TRIGGER on tiny 10-row baseline table must be silent: {v_small:#?}"
    );

    let mut s_new = AnalysisState::new(cache);
    let v_new = engine
        .analyze(
            "CREATE TABLE public.fresh_orders (id bigint);
             CREATE FUNCTION public.audit_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
             CREATE TRIGGER trg_fresh AFTER INSERT ON public.fresh_orders FOR EACH ROW EXECUTE FUNCTION public.audit_fn();",
            &mut s_new,
        )
        .unwrap();
    assert!(
        !v_new
            .iter()
            .any(|x| x.rule_id == "create-trigger-on-hot-table"),
        "CREATE TRIGGER on newly created table must be silent: {v_new:#?}"
    );
}

#[test]
fn rls_default_deny_fires_when_policy_created_and_dropped_in_same_transaction() {
    let mut cache = synced_cache();
    cache.insert_baseline(
        ObjectId::new("public", "accounts"),
        make_relation(
            "accounts",
            "postgres",
            RelationKind::Table,
            &[("id", "bigint", false)],
            5_000,
        ),
    );
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "BEGIN;
             ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
             CREATE POLICY temp_read ON public.accounts FOR SELECT USING (true);
             DROP POLICY temp_read ON public.accounts;
             COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "rls-default-deny" && v.tier == ViolationTier::Tier1),
        "dropping the only permissive policy before COMMIT must still trigger rls-default-deny: {violations:#?}"
    );
}

#[test]
fn alter_extension_set_schema_skips_newly_created_extension() {
    let mut cache = synced_cache();
    cache.insert_baseline(
        ObjectId::new("public", "placeholder"),
        make_relation(
            "placeholder",
            "postgres",
            RelationKind::Table,
            &[("id", "bigint", false)],
            10,
        ),
    );
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "CREATE SCHEMA ext_schema;
             CREATE EXTENSION citext SCHEMA public;
             ALTER EXTENSION citext SET SCHEMA ext_schema;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "backwards-incompatible-rename"),
        "moving a newly created extension must not trigger backwards-incompatible-rename: {violations:#?}"
    );
}

#[test]
fn force_rls_on_already_enabled_nonempty_baseline_fires_tier1() {
    let mut cache = synced_cache();
    let mut rel = make_relation(
        "tenants",
        "postgres",
        RelationKind::Table,
        &[("id", "bigint", false)],
        5_000,
    );
    rel.row_security = Some(true);
    cache.insert_baseline(ObjectId::new("public", "tenants"), rel);

    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "rls-default-deny" && x.tier == ViolationTier::Tier1),
        "FORCE ROW LEVEL SECURITY on a non-empty baseline table with RLS already enabled and no permissive policies must fire Tier1: {v:#?}"
    );
}
