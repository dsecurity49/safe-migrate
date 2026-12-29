//! Lock-mode, table-rewrite, and multi-table DDL transaction safety tests.

use crate::common::*;
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::db::cache::{DbCache, ForeignKeyCache};
use safe_migrate::_internal::model::column::Column;
use safe_migrate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::report::violations::ViolationTier;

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

fn baseline_users_and_orders() -> DbCache {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(180_000);
    cache.relations.insert(
        ObjectId::new("public", "users"),
        make_table(
            "users",
            &[("id", "bigint", false), ("email", "text", false)],
            100_000,
        ),
    );
    cache.relations.insert(
        ObjectId::new("public", "orders"),
        make_table(
            "orders",
            &[
                ("id", "bigint", false),
                ("user_id", "bigint", false),
                ("amount", "integer", false),
                ("code", "varchar(10)", true),
            ],
            500_000,
        ),
    );
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "users"),
        name: "users_pkey".to_string(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: Some("PRIMARY KEY (id)".to_string()),
        backing_index: None,
    });
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "orders"),
        name: "orders_user_id_fkey".to_string(),
        kind: ConstraintKind::ForeignKey,
        validated: true,
        enforced: true,
        definition: Some("FOREIGN KEY (user_id) REFERENCES public.users(id)".to_string()),
        backing_index: None,
    });
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "orders"),
        name: "orders_ck".to_string(),
        kind: ConstraintKind::Check,
        validated: false,
        enforced: true,
        definition: Some("CHECK (amount > 0)".to_string()),
        backing_index: None,
    });
    cache.foreign_keys.push(ForeignKeyCache {
        constraint_name: "orders_user_id_fkey".to_string(),
        from_table: ObjectId::new("public", "orders"),
        to_table: ObjectId::new("public", "users"),
        from_columns: vec!["user_id".to_string()],
        to_columns: vec!["id".to_string()],
        pk_fk_equality_operators: vec![],
        pk_pk_equality_operators: vec![],
        fk_fk_equality_operators: vec![],
    });
    cache
}

#[test]
fn multi_table_ddl_in_transaction_flags_cross_table_locks_without_false_positives() {
    let engine = setup_engine();

    // Positive: two distinct baseline tables altered in the same transaction
    let mut state = AnalysisState::new(baseline_users_and_orders());
    let v = engine
        .analyze(
            "BEGIN;
             ALTER TABLE public.orders ADD COLUMN note text;
             ALTER TABLE public.users ADD COLUMN bio text;
             COMMIT;",
            &mut state,
        )
        .unwrap();
    let hits: Vec<_> = v
        .iter()
        .filter(|x| x.rule_id == "multi-table-ddl-in-transaction")
        .collect();
    assert!(
        !hits.is_empty() && hits[0].tier == ViolationTier::Tier2,
        "expected Tier2 multi-table-ddl-in-transaction: {v:?}"
    );

    // Negative 1: outside BEGIN/COMMIT (autocommit)
    let mut state_auto = AnalysisState::new(baseline_users_and_orders());
    let v_auto = engine
        .analyze(
            "ALTER TABLE public.orders ADD COLUMN note text;
             ALTER TABLE public.users ADD COLUMN bio text;",
            &mut state_auto,
        )
        .unwrap();
    assert!(
        !v_auto
            .iter()
            .any(|x| x.rule_id == "multi-table-ddl-in-transaction"),
        "autocommit DDL must not trigger multi-table-ddl-in-transaction: {v_auto:?}"
    );

    // Negative 2: same table altered twice in one transaction
    let mut state_same = AnalysisState::new(baseline_users_and_orders());
    let v_same = engine
        .analyze(
            "BEGIN;
             ALTER TABLE public.orders ADD COLUMN a text;
             ALTER TABLE public.orders ADD COLUMN b text;
             COMMIT;",
            &mut state_same,
        )
        .unwrap();
    assert!(
        !v_same
            .iter()
            .any(|x| x.rule_id == "multi-table-ddl-in-transaction"),
        "single-table DDL must not trigger multi-table-ddl-in-transaction: {v_same:?}"
    );

    // Negative 3: one table is newly created in the transaction
    let mut state_new = AnalysisState::new(baseline_users_and_orders());
    let v_new = engine
        .analyze(
            "BEGIN;
             CREATE TABLE public.fresh (id int);
             ALTER TABLE public.fresh ADD COLUMN x text;
             ALTER TABLE public.orders ADD COLUMN y text;
             COMMIT;",
            &mut state_new,
        )
        .unwrap();
    assert!(
        !v_new
            .iter()
            .any(|x| x.rule_id == "multi-table-ddl-in-transaction"),
        "newly created table must not trigger multi-table-ddl-in-transaction: {v_new:?}"
    );

    // Negative 4: single-statement ADD FOREIGN KEY inside a transaction
    let mut state_fk = AnalysisState::new(baseline_users_and_orders());
    let v_fk = engine
        .analyze(
            "BEGIN;
             ALTER TABLE public.orders ADD CONSTRAINT orders_fk2 FOREIGN KEY (user_id) REFERENCES public.users(id) NOT VALID;
             COMMIT;",
            &mut state_fk,
        )
        .unwrap();
    assert!(
        !v_fk
            .iter()
            .any(|x| x.rule_id == "multi-table-ddl-in-transaction"),
        "single-statement FK lock must not trigger multi-table-ddl-in-transaction: {v_fk:?}"
    );
}

#[test]
fn compound_alter_mixed_locks_flags_escalated_subcommands_only() {
    let engine = setup_engine();

    // Positive: ACCESS EXCLUSIVE (ADD COLUMN) combined with weaker-lock VALIDATE CONSTRAINT
    let mut state = AnalysisState::new(baseline_users_and_orders());
    let v = engine
        .analyze(
            "ALTER TABLE public.orders ADD COLUMN note text, VALIDATE CONSTRAINT orders_ck;",
            &mut state,
        )
        .unwrap();
    let hits: Vec<_> = v
        .iter()
        .filter(|x| x.rule_id == "compound-alter-mixed-locks")
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "expected exactly 1 compound-alter-mixed-locks violation: {v:?}"
    );
    assert_eq!(hits[0].tier, ViolationTier::Tier2);

    // Negative 1: split into separate ALTER TABLE statements
    let mut state_split = AnalysisState::new(baseline_users_and_orders());
    let v_split = engine
        .analyze(
            "ALTER TABLE public.orders ADD COLUMN note text;
             ALTER TABLE public.orders VALIDATE CONSTRAINT orders_ck;",
            &mut state_split,
        )
        .unwrap();
    assert!(
        !v_split
            .iter()
            .any(|x| x.rule_id == "compound-alter-mixed-locks"),
        "separate ALTER TABLE statements must not trigger compound-alter-mixed-locks: {v_split:?}"
    );

    // Negative 2: compound ALTER with only ACCESS EXCLUSIVE subcommands
    let mut state_same_lock = AnalysisState::new(baseline_users_and_orders());
    let v_same_lock = engine
        .analyze(
            "ALTER TABLE public.orders ADD COLUMN a text, ADD COLUMN b text;",
            &mut state_same_lock,
        )
        .unwrap();
    assert!(
        !v_same_lock
            .iter()
            .any(|x| x.rule_id == "compound-alter-mixed-locks"),
        "same-lock compound ALTER must not trigger compound-alter-mixed-locks: {v_same_lock:?}"
    );
}

#[test]
fn unmerged_table_rewrite_flags_repeated_rewrites_and_allows_merged_compound_alter() {
    let engine = setup_engine();

    // Positive: two separate rewriting ALTER TABLE statements on the same baseline table
    let mut state = AnalysisState::new(baseline_users_and_orders());
    let v = engine
        .analyze(
            "ALTER TABLE public.orders ALTER COLUMN amount TYPE numeric(12,2);
             ALTER TABLE public.orders ALTER COLUMN code TYPE integer USING code::integer;",
            &mut state,
        )
        .unwrap();
    let hits: Vec<_> = v
        .iter()
        .filter(|x| x.rule_id == "unmerged-table-rewrite")
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "expected Tier2 unmerged-table-rewrite on second rewriting ALTER: {v:?}"
    );
    assert_eq!(hits[0].tier, ViolationTier::Tier2);

    // Negative 1: merged into a single compound ALTER TABLE statement
    let mut state_merged = AnalysisState::new(baseline_users_and_orders());
    let v_merged = engine
        .analyze(
            "ALTER TABLE public.orders
               ALTER COLUMN amount TYPE numeric(12,2),
               ALTER COLUMN code TYPE integer USING code::integer;",
            &mut state_merged,
        )
        .unwrap();
    assert!(
        !v_merged
            .iter()
            .any(|x| x.rule_id == "unmerged-table-rewrite"),
        "merged compound ALTER must not trigger unmerged-table-rewrite: {v_merged:?}"
    );

    // Negative 2: metadata-only type widening + one rewrite = only 1 rewrite
    let mut state_one = AnalysisState::new(baseline_users_and_orders());
    let v_one = engine
        .analyze(
            "ALTER TABLE public.orders ALTER COLUMN code TYPE text;
             ALTER TABLE public.orders ALTER COLUMN amount TYPE numeric(12,2);",
            &mut state_one,
        )
        .unwrap();
    assert!(
        !v_one.iter().any(|x| x.rule_id == "unmerged-table-rewrite"),
        "one metadata-only ALTER + one rewrite must not trigger unmerged-table-rewrite: {v_one:?}"
    );
}

#[test]
fn drop_fk_constraint_predicts_dual_table_access_exclusive_lock() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(baseline_users_and_orders());
    let v = engine
        .analyze(
            "ALTER TABLE public.orders DROP CONSTRAINT orders_user_id_fkey;",
            &mut state,
        )
        .unwrap();
    let lock_hits: Vec<_> = v.iter().filter(|x| x.rule_id == "lock-risk").collect();
    assert!(
        lock_hits
            .iter()
            .any(|x| x.reason.contains("ACCESS EXCLUSIVE")
                && x.reason.contains("public.orders")
                && x.reason.contains("public.users")),
        "dropping a FK constraint must predict ACCESS EXCLUSIVE on both child and parent: {v:?}"
    );
}

#[test]
fn create_table_with_foreign_key_predicts_share_row_exclusive_on_referenced_parent() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(baseline_users_and_orders());
    let v = engine
        .analyze(
            "CREATE TABLE public.invoices (
                id bigint PRIMARY KEY,
                user_id bigint REFERENCES public.users(id)
             );",
            &mut state,
        )
        .unwrap();
    let lock_hits: Vec<_> = v.iter().filter(|x| x.rule_id == "lock-risk").collect();
    assert!(
        lock_hits
            .iter()
            .any(|x| x.reason.contains("SHARE ROW EXCLUSIVE") && x.reason.contains("public.users")),
        "CREATE TABLE with FK must predict SHARE ROW EXCLUSIVE on referenced parent: {v:?}"
    );

    // Self-referencing new table must not predict a lock on an existing parent
    let mut state_self = AnalysisState::new(baseline_users_and_orders());
    let v_self = engine
        .analyze(
            "CREATE TABLE public.nodes (
                id bigint PRIMARY KEY,
                parent_id bigint REFERENCES public.nodes(id)
             );",
            &mut state_self,
        )
        .unwrap();
    assert!(
        !v_self.iter().any(|x| x.rule_id == "lock-risk"),
        "self-referencing CREATE TABLE must not emit lock-risk: {v_self:?}"
    );
}

#[test]
fn multi_table_ddl_skips_rename_of_newly_created_table_in_public() {
    let cache = baseline_users_and_orders();
    let sql = "
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        ALTER TABLE public.users ADD COLUMN note text;
        CREATE TABLE public.staging_tmp (id bigint);
        ALTER TABLE public.staging_tmp RENAME TO staging_renamed;
        COMMIT;
    ";
    let violations = {
        let engine = safe_migrate::_internal::engine::engine::SafeMigrateEngine::new(
            safe_migrate::api::config::Config::default(),
        );
        let mut state = AnalysisState::new(cache);
        engine.analyze(sql, &mut state).expect("analyze")
    };
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "multi-table-ddl-in-transaction"),
        "renaming a table created in the same transaction must not trigger multi-table-ddl-in-transaction: {violations:?}"
    );
}

#[test]
fn unmerged_table_rewrite_rolls_back_across_rollback_and_savepoint() {
    let cache = baseline_users_and_orders();
    let sql_rollback = "
        SET lock_timeout = '2s';
        SET statement_timeout = '30s';
        BEGIN;
        ALTER TABLE public.orders ALTER COLUMN amount TYPE numeric(12, 2);
        ROLLBACK;
        ALTER TABLE public.orders ALTER COLUMN code TYPE integer USING code::integer;
    ";
    let violations_rb = {
        let engine = safe_migrate::_internal::engine::engine::SafeMigrateEngine::new(
            safe_migrate::api::config::Config::default(),
        );
        let mut state = AnalysisState::new(cache.clone());
        engine.analyze(sql_rollback, &mut state).expect("analyze")
    };
    assert!(
        !violations_rb
            .iter()
            .any(|v| v.rule_id == "chain-conflict" || v.rule_id == "unmerged-table-rewrite"),
        "rolled-back rewrite must succeed cleanly without unmerged-table-rewrite: {violations_rb:?}"
    );

    let sql_savepoint = "
        SET lock_timeout = '2s';
        SET statement_timeout = '30s';
        BEGIN;
        SAVEPOINT sp1;
        ALTER TABLE public.orders ALTER COLUMN amount TYPE numeric(12, 2);
        ROLLBACK TO SAVEPOINT sp1;
        ALTER TABLE public.orders ALTER COLUMN code TYPE integer USING code::integer;
        COMMIT;
    ";
    let violations_sp = {
        let engine = safe_migrate::_internal::engine::engine::SafeMigrateEngine::new(
            safe_migrate::api::config::Config::default(),
        );
        let mut state = AnalysisState::new(cache);
        engine.analyze(sql_savepoint, &mut state).expect("analyze")
    };
    assert!(
        !violations_sp
            .iter()
            .any(|v| v.rule_id == "chain-conflict" || v.rule_id == "unmerged-table-rewrite"),
        "savepoint-rolled-back rewrite must succeed cleanly without unmerged-table-rewrite: {violations_sp:?}"
    );
}
