//! Tests for RLS policy safety, column defaults, type rewrites, PG 18 constraints, and version gates.

use crate::common::*;
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::model::column::Column;
use safe_migrate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::report::violations::ViolationTier;
use std::collections::{HashMap, HashSet};

fn large_table_state(pg_version: u32, rel: RelationState) -> AnalysisState {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(pg_version);
    cache.relations.insert(rel.id.clone(), rel);
    AnalysisState::new(cache)
}

fn make_col(name: &str, data_type: &str, is_nullable: bool) -> Column {
    Column::migration_created(
        name.to_string(),
        Some(data_type.to_string()),
        is_nullable,
        None,
    )
}

fn make_table(name: &str, rows: Option<u64>, cols: Vec<Column>) -> RelationState {
    let id = ObjectId::new("public", name);
    let mut rel = RelationState::new(
        id,
        ObjectId::new("", "postgres"),
        0,
        rows,
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns = cols;
    rel
}

#[test]
fn niladic_sql_value_functions_allowed_in_defaults() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE TABLE public.events (id bigint PRIMARY KEY);",
            &mut state,
        )
        .unwrap();

    let sql = "
        SET lock_timeout = '5s';
        ALTER TABLE public.events ADD COLUMN created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP;
        ALTER TABLE public.events ADD COLUMN created_on date NOT NULL DEFAULT CURRENT_DATE;
        ALTER TABLE public.events ADD COLUMN created_by text NOT NULL DEFAULT CURRENT_USER;
        ALTER TABLE public.events ADD COLUMN local_ts timestamp NOT NULL DEFAULT LOCALTIMESTAMP;
        ALTER TABLE public.events ALTER COLUMN created_at SET DEFAULT CURRENT_TIMESTAMP;
    ";
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "niladic SQL value functions must not trigger chain-conflict: {violations:?}"
    );
}

#[test]
fn bit_to_bounded_varbit_triggers_rewrite_while_unbounded_stays_safe() {
    let engine = setup_engine();
    let rel = make_table(
        "bits_big",
        Some(500_000),
        vec![make_col("b4", "bit(4)", true)],
    );
    let mut state = large_table_state(170_000, rel);

    let bounded = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.bits_big ALTER COLUMN b4 TYPE varbit(8);",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        bounded
            .iter()
            .any(|v| v.rule_id == "type-change-rewrite" && v.tier == ViolationTier::Tier1),
        "bit(4) -> varbit(8) rewrites heap and must emit Tier1 type-change-rewrite: {bounded:?}"
    );

    let unbounded = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.bits_big ALTER COLUMN b4 TYPE varbit;",
            &mut state,
        )
        .unwrap();
    assert!(
        !unbounded.iter().any(|v| v.rule_id == "type-change-rewrite"),
        "bit(4) -> unbounded varbit skips heap rewrite: {unbounded:?}"
    );
}

#[test]
fn pg18_not_null_constraint_not_valid_and_partition_propagation() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);

    engine
        .analyze(
            "
            CREATE TABLE public.parent_nn (id int, val text) PARTITION BY RANGE (id);
            CREATE TABLE public.child_nn PARTITION OF public.parent_nn FOR VALUES FROM (0) TO (100);
            ALTER TABLE public.parent_nn ADD CONSTRAINT nn_val NOT NULL val NOT VALID;
            ",
            &mut state,
        )
        .unwrap();

    // In PG 18, NOT VALID NOT NULL sets attnotnull=true immediately (enforced on new writes)
    // while keeping the constraint unvalidated until VALIDATE CONSTRAINT runs.
    let parent_cols = state
        .relation_columns(&ObjectId::new("public", "parent_nn"))
        .unwrap();
    assert!(
        !parent_cols
            .iter()
            .find(|c| c.name == "val")
            .unwrap()
            .is_nullable,
        "PG 18 NOT VALID NOT NULL constraint enforces NOT NULL on new writes immediately"
    );
    assert!(
        !state
            .local
            .constraints
            .get(&(ObjectId::new("public", "parent_nn"), "nn_val".to_string()))
            .expect("nn_val constraint should exist")
            .validated,
        "NOT VALID NOT NULL constraint must remain unvalidated until VALIDATE"
    );

    // Validating marks parent and propagates NOT NULL to child partition.
    let v_val = engine
        .analyze(
            "ALTER TABLE public.parent_nn VALIDATE CONSTRAINT nn_val;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_val.iter().any(|v| v.rule_id == "chain-conflict"),
        "VALIDATE CONSTRAINT nn_val should succeed: {v_val:?}"
    );
    let child_cols = state
        .relation_columns(&ObjectId::new("public", "child_nn"))
        .unwrap();
    assert!(
        !child_cols
            .iter()
            .find(|c| c.name == "val")
            .unwrap()
            .is_nullable,
        "VALIDATE CONSTRAINT nn_val must propagate NOT NULL to child partition"
    );

    // Dropping NOT NULL on child partition while parent is NOT NULL must conflict.
    let v_drop = engine
        .analyze(
            "ALTER TABLE public.child_nn ALTER COLUMN val DROP NOT NULL;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_drop.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP NOT NULL on child partition must conflict when parent is NOT NULL: {v_drop:?}"
    );
}

#[test]
fn dml_sargability_rejects_ilike_non_pattern_ops_like_and_col_to_col() {
    let engine = setup_engine();
    let rel = make_table(
        "users_big",
        Some(1_000_000),
        vec![
            make_col("id", "bigint", false),
            make_col("val", "bigint", false),
            make_col("email", "text", false),
            make_col("slug", "text", false),
        ],
    );
    let mut state = large_table_state(170_000, rel);

    engine
        .analyze(
            "
            CREATE INDEX CONCURRENTLY idx_users_id ON public.users_big (id);
            CREATE INDEX CONCURRENTLY idx_users_email ON public.users_big (email);
            CREATE INDEX CONCURRENTLY idx_users_slug_ops ON public.users_big (slug text_pattern_ops);
            ",
            &mut state,
        )
        .unwrap();

    for bad_sql in [
        "UPDATE public.users_big SET val = 1 WHERE email LIKE '%abc%';",
        "UPDATE public.users_big SET val = 1 WHERE email ILIKE 'abc%';",
        "UPDATE public.users_big SET val = 1 WHERE email LIKE 'abc%';",
        "UPDATE public.users_big SET val = 1 WHERE id = val;",
    ] {
        let v = engine.analyze(bad_sql, &mut state.clone()).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "unindexed-dml-scan"),
            "Expected unindexed-dml-scan for `{bad_sql}`, got {v:?}"
        );
    }

    let good = engine
        .analyze(
            "UPDATE public.users_big SET val = 1 WHERE slug LIKE 'abc%';",
            &mut state,
        )
        .unwrap();
    assert!(
        !good.iter().any(|x| x.rule_id == "unindexed-dml-scan"),
        "Anchored prefix LIKE with text_pattern_ops should be sargable: {good:?}"
    );
}

#[test]
fn policy_and_trigger_column_dependencies_block_set_type_and_drop() {
    let engine = setup_engine();
    let mut rel = make_table(
        "docs",
        Some(100),
        vec![
            make_col("id", "int", false),
            make_col("tenant_id", "int", false),
            make_col("status", "text", false),
        ],
    );
    rel.policy_columns = HashMap::from([(
        "tenant_isolation".to_string(),
        HashSet::from(["tenant_id".to_string()]),
    )]);
    let mut state = large_table_state(170_000, rel);

    let v_pol = engine
        .analyze(
            "ALTER TABLE public.docs ALTER COLUMN tenant_id TYPE bigint;",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        v_pol.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER COLUMN TYPE on column referenced by RLS policy must conflict: {v_pol:?}"
    );

    engine
        .analyze(
            "
            CREATE FUNCTION public.noop_trg() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
            CREATE TRIGGER trg_status BEFORE UPDATE OF status ON public.docs FOR EACH ROW EXECUTE FUNCTION public.noop_trg();
            ",
            &mut state,
        )
        .unwrap();

    let v_trg_type = engine
        .analyze(
            "ALTER TABLE public.docs ALTER COLUMN status TYPE varchar(50);",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        v_trg_type.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER COLUMN TYPE on trigger UPDATE OF column must conflict: {v_trg_type:?}"
    );

    let v_trg_drop = engine
        .analyze("ALTER TABLE public.docs DROP COLUMN status;", &mut state)
        .unwrap();
    assert!(
        v_trg_drop.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP COLUMN on trigger UPDATE OF column must conflict: {v_trg_drop:?}"
    );
}

#[test]
fn pg18_virtual_generated_columns_and_alter_constraint_enforced() {
    let engine = setup_engine();
    let parent = make_table(
        "parent_v",
        Some(500_000),
        vec![make_col("id", "int", false)],
    );
    let child = make_table(
        "child_v",
        Some(500_000),
        vec![
            make_col("id", "int", false),
            make_col("parent_id", "int", true),
            make_col("qty", "int", false),
        ],
    );

    let mut cache = synced_cache();
    cache.pg_version_num = Some(180_000);
    cache.relations.insert(parent.id.clone(), parent);
    cache.relations.insert(child.id.clone(), child);
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "parent_v"),
        name: "parent_v_pkey".to_string(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: Some("PRIMARY KEY (id)".to_string()),
        backing_index: None,
    });
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "child_v"),
        name: "fk_parent".to_string(),
        kind: ConstraintKind::ForeignKey,
        validated: false,
        enforced: false,
        definition: None,
        backing_index: None,
    });
    let mut state = AnalysisState::new(cache);

    // Adding NOT NULL VIRTUAL generated column scans table -> blocking-constraint.
    let v_nn_virt = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.child_v ADD COLUMN doubled int NOT NULL GENERATED ALWAYS AS (qty * 2) VIRTUAL;",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        v_nn_virt.iter().any(|v| v.rule_id == "blocking-constraint"),
        "NOT NULL VIRTUAL generated column must flag blocking-constraint: {v_nn_virt:?}"
    );

    // ALTER CONSTRAINT ... ENFORCED scans table -> blocking-constraint.
    let v_enf = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.child_v ALTER CONSTRAINT fk_parent ENFORCED;",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        v_enf.iter().any(|v| v.rule_id == "blocking-constraint"),
        "ALTER CONSTRAINT ... ENFORCED must flag blocking-constraint: {v_enf:?}"
    );

    // Add nullable VIRTUAL column, then verify structural guards & no false type-change-rewrite.
    engine
        .analyze(
            "ALTER TABLE public.child_v ADD COLUMN doubled int GENERATED ALWAYS AS (qty * 2) VIRTUAL;",
            &mut state,
        )
        .unwrap();

    let v_type = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.child_v ALTER COLUMN doubled TYPE bigint;",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        !v_type.iter().any(|v| v.rule_id == "type-change-rewrite"),
        "SET TYPE on VIRTUAL generated column must not emit type-change-rewrite: {v_type:?}"
    );

    for bad_sql in [
        "CREATE INDEX idx_virt ON public.child_v (doubled);",
        "ALTER TABLE public.child_v ALTER COLUMN doubled DROP EXPRESSION;",
        "ALTER TABLE public.child_v ALTER COLUMN doubled SET DEFAULT 0;",
        "ALTER TABLE public.child_v ADD CONSTRAINT fk_v FOREIGN KEY (doubled) REFERENCES public.parent_v (id);",
    ] {
        let v = engine.analyze(bad_sql, &mut state.clone()).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "Expected chain-conflict for `{bad_sql}`, got {v:?}"
        );
    }
}

#[test]
fn collation_change_on_indexed_column_flags_type_change_rewrite() {
    let engine = setup_engine();
    let rel = make_table(
        "names_big",
        Some(500_000),
        vec![make_col("name", "varchar(100)", false)],
    );
    let mut state = large_table_state(170_000, rel);

    engine
        .analyze(
            "CREATE INDEX CONCURRENTLY idx_names_name ON public.names_big (name);",
            &mut state,
        )
        .unwrap();

    let v = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.names_big ALTER COLUMN name TYPE varchar(100) COLLATE \"POSIX\";",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "indexed-collation-rebuild" && x.tier == ViolationTier::Tier1),
        "Collation change on indexed 500k column must emit Tier1 indexed-collation-rebuild: {v:?}"
    );
}

#[test]
fn rls_tautologies_with_check_true_and_alter_policy_flagged() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "
            CREATE TABLE public.secrets (id int, owner text);
            ALTER TABLE public.secrets ENABLE ROW LEVEL SECURITY;
            CREATE POLICY p_existing ON public.secrets FOR SELECT USING (owner = current_user);
            ",
            &mut state,
        )
        .unwrap();

    for sql in [
        "CREATE POLICY p_taut1 ON public.secrets FOR SELECT USING (1 = 1);",
        "CREATE POLICY p_taut2 ON public.secrets FOR SELECT USING (NOT false);",
        "CREATE POLICY p_wc ON public.secrets FOR INSERT WITH CHECK (true);",
        "ALTER POLICY p_existing ON public.secrets USING (1 = 1);",
    ] {
        let v = engine.analyze(sql, &mut state.clone()).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "overbroad-grant"),
            "Expected overbroad-grant for `{sql}`, got {v:?}"
        );
    }
}

#[test]
fn transition_tables_and_create_table_column_ref_default_rejected() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "
            CREATE TABLE public.audit_src (id int, val int);
            CREATE FUNCTION public.trg_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$;
            ",
            &mut state,
        )
        .unwrap();

    for bad_sql in [
        "CREATE TRIGGER t1 AFTER INSERT OR UPDATE ON public.audit_src REFERENCING OLD TABLE AS old_t FOR EACH STATEMENT EXECUTE FUNCTION public.trg_fn();",
        "CREATE TRIGGER t2 AFTER INSERT ON public.audit_src REFERENCING OLD TABLE AS old_t FOR EACH STATEMENT EXECUTE FUNCTION public.trg_fn();",
        "CREATE TRIGGER t3 AFTER DELETE ON public.audit_src REFERENCING NEW TABLE AS new_t FOR EACH STATEMENT EXECUTE FUNCTION public.trg_fn();",
        "CREATE TABLE public.bad_default (a int, b int DEFAULT a);",
    ] {
        let v = engine.analyze(bad_sql, &mut state.clone()).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "Expected chain-conflict for `{bad_sql}`, got {v:?}"
        );
    }
}

#[test]
fn missing_assignment_casts_and_exclusion_operator_mismatch() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "
            CREATE TYPE public.mood_a AS ENUM ('happy', 'sad');
            CREATE TYPE public.mood_b AS ENUM ('calm', 'angry');
            CREATE TABLE public.cast_t (
                u uuid,
                m public.mood_a,
                r int4range,
                b bit(4)
            );
            ",
            &mut state,
        )
        .unwrap();

    for bad_sql in [
        "ALTER TABLE public.cast_t ALTER COLUMN u TYPE bytea;",
        "ALTER TABLE public.cast_t ALTER COLUMN m TYPE public.mood_b;",
        "ALTER TABLE public.cast_t ALTER COLUMN r TYPE int8range;",
        "ALTER TABLE public.cast_t ALTER COLUMN b TYPE integer;",
    ] {
        let v = engine.analyze(bad_sql, &mut state.clone()).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "Expected chain-conflict for `{bad_sql}`, got {v:?}"
        );
    }

    // Exclusion constraint `&&` operator mismatch when changing range column to scalar.
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    let bookings = make_table(
        "bookings",
        Some(100),
        vec![make_col("during", "tstzrange", false)],
    );
    cache.relations.insert(bookings.id.clone(), bookings);
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "bookings"),
        name: "no_overlap".to_string(),
        kind: ConstraintKind::Exclusion,
        validated: true,
        enforced: true,
        definition: Some("EXCLUDE USING gist (during WITH &&)".to_string()),
        backing_index: None,
    });
    let mut excl_state = AnalysisState::new(cache);
    let v_excl = engine
        .analyze(
            "ALTER TABLE public.bookings ALTER COLUMN during TYPE text USING during::text;",
            &mut excl_state,
        )
        .unwrap();
    assert!(
        v_excl.iter().any(|x| x.rule_id == "chain-conflict"),
        "Exclusion constraint `&&` mismatch must conflict: {v_excl:?}"
    );
}

#[test]
fn assume_pg_version_lower_than_cache_enforces_older_version_gate() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(180_000);
    let compat_t = make_table("compat_t", Some(100), vec![make_col("qty", "int", false)]);
    cache.relations.insert(compat_t.id.clone(), compat_t);
    let mut state = AnalysisState::new(cache).with_asserted_pg_version(Some(140_000));

    let v = engine
        .analyze(
            "ALTER TABLE public.compat_t ADD COLUMN doubled int GENERATED ALWAYS AS (qty * 2) VIRTUAL;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "chain-conflict"),
        "assume_pg_version=140000 must reject PG18 VIRTUAL column even with PG18 cache: {v:?}"
    );
}

#[test]
fn drop_role_without_if_exists_emits_missing_idempotency() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze("DROP ROLE unknown_app_role;", &mut state)
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "missing-idempotency"),
        "DROP ROLE without IF EXISTS must emit missing-idempotency: {v:?}"
    );
}

#[test]
fn psql_meta_commands_rejected_as_syntax_error() {
    let engine = setup_engine();
    let mut state = setup_state();

    for bad_sql in [
        "\\set foo 1\nSELECT 1;",
        "\\i other.sql\n",
        "SELECT 1;\n\\gexec\n",
    ] {
        let res = engine.analyze(bad_sql, &mut state.clone());
        assert!(
            res.is_err(),
            "psql meta-command `{bad_sql}` must return syntax error, got {res:?}"
        );
    }

    // String literals containing `\set` must not be flagged.
    let ok = engine.analyze("SELECT '\\set foo 1';", &mut state);
    assert!(
        ok.is_ok(),
        "String literal containing \\set must parse cleanly: {ok:?}"
    );
}

#[test]
fn zero_row_and_brand_new_tables_suppress_index_and_volatile_noise() {
    let engine = setup_engine();
    let mut empty_rel = make_table("t_0", Some(0), vec![make_col("id", "int", false)]);
    empty_rel.last_analyze = Some("2026-12-09T00:00:00Z".to_string());
    let mut state = large_table_state(180_000, empty_rel);

    // C1-01: CREATE INDEX on confirmed 0-row baseline table suppresses require-concurrent-index.
    let v_idx = engine
        .analyze(
            "SET lock_timeout = '5s'; CREATE INDEX idx_t0_id ON public.t_0 (id);",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        !v_idx
            .iter()
            .any(|v| v.rule_id == "require-concurrent-index"),
        "0-row baseline table must not emit require-concurrent-index: {v_idx:?}"
    );

    // C1-03: Volatile DEFAULT ADD COLUMN on confirmed 0-row table suppresses size-aware-add-column.
    let v_vol = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.t_0 ADD COLUMN token uuid DEFAULT gen_random_uuid();",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        !v_vol.iter().any(|v| v.rule_id == "size-aware-add-column"),
        "0-row baseline table must not emit size-aware-add-column for volatile default: {v_vol:?}"
    );

    // C4-06: CREATE TABLE + CREATE INDEX on brand-new table in same file suppresses require-concurrent-index.
    let v_new = engine
        .analyze(
            "SET lock_timeout = '5s'; CREATE TABLE public.fresh_t (id int); CREATE INDEX idx_fresh_id ON public.fresh_t (id);",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_new
            .iter()
            .any(|v| v.rule_id == "require-concurrent-index"),
        "Brand-new table in same migration must not emit require-concurrent-index: {v_new:?}"
    );
}

#[test]
fn rls_always_true_policies_are_tier1_halt() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "
            CREATE TABLE public.tenant_rows (id int, owner text);
            ALTER TABLE public.tenant_rows ENABLE ROW LEVEL SECURITY;
            ",
            &mut state,
        )
        .unwrap();

    for sql in [
        "CREATE POLICY p_true ON public.tenant_rows FOR SELECT USING (true);",
        "CREATE POLICY p_taut ON public.tenant_rows FOR SELECT USING (1 = 1);",
    ] {
        let v = engine.analyze(sql, &mut state.clone()).unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "overbroad-grant" && x.tier == ViolationTier::Tier1),
            "Always-true permissive RLS policy `{sql}` must be Tier1 HALT: {v:?}"
        );
    }
}

#[test]
fn attach_non_empty_partition_without_check_flags_warning() {
    let engine = setup_engine();
    let mut parent = make_table("events_p", Some(0), vec![make_col("id", "int", false)]);
    parent.partition_type = Some("RANGE".to_string());
    parent.partition_keys = vec![("id".to_string(), "int".to_string())];
    let child = make_table("events_cand", Some(500), vec![make_col("id", "int", false)]);

    let mut cache = synced_cache();
    cache.pg_version_num = Some(180_000);
    cache.relations.insert(parent.id.clone(), parent);
    cache.relations.insert(child.id.clone(), child);
    let mut state = AnalysisState::new(cache);

    let v = engine
        .analyze(
            "SET lock_timeout = '5s'; ALTER TABLE public.events_p ATTACH PARTITION public.events_cand FOR VALUES FROM (0) TO (1000);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "blocking-partition-mutation"),
        "Non-empty ATTACH PARTITION without CHECK constraint must flag blocking-partition-mutation: {v:?}"
    );
}
