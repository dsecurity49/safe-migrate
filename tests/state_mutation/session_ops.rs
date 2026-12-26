use super::*;

#[test]
fn merge_not_matched_by_source_requires_pg17() {
    let engine = setup_engine();
    let sql = "CREATE TABLE tgt (id int, val int); \
               CREATE TABLE src (id int, val int); \
               MERGE INTO tgt USING src ON tgt.id = src.id \
               WHEN NOT MATCHED BY SOURCE THEN DELETE;";

    let mut cache16 = synced_cache();
    cache16.pg_version_num = Some(160_000);
    let mut state16 = AnalysisState::new(cache16);
    let v16 = engine.analyze(sql, &mut state16).unwrap();
    assert!(
        v16.iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("PostgreSQL 17")),
        "expected PG 17 gate for WHEN NOT MATCHED BY SOURCE on PG 16, got: {v16:#?}"
    );

    let mut cache17 = synced_cache();
    cache17.pg_version_num = Some(170_000);
    let mut state17 = AnalysisState::new(cache17);
    let v17 = engine.analyze(sql, &mut state17).unwrap();
    assert!(
        !v17.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected WHEN NOT MATCHED BY SOURCE to pass on PG 17, got: {v17:#?}"
    );
}

#[test]
fn merge_on_clause_catches_tx_added_enum_value() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "CREATE TYPE status_enum AS ENUM ('open'); \
               CREATE TABLE tgt (id int, status status_enum); \
               CREATE TABLE src (id int); \
               BEGIN; \
               ALTER TYPE status_enum ADD VALUE 'closed'; \
               MERGE INTO tgt USING src ON tgt.id = src.id AND tgt.status = 'closed' \
               WHEN MATCHED THEN DELETE; \
               COMMIT;";
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("closed")),
        "expected MERGE ON to detect uncommitted enum value, got: {violations:#?}"
    );
}

#[test]
fn copy_from_validates_target_columns_and_taints_unmodeled_state() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "CREATE TABLE items (id int, name text, double_id int GENERATED ALWAYS AS (id * 2) STORED); \
               COPY items (id, name) FROM STDIN;";
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "chain-conflict" || v.rule_id == "opaque-dynamic-sql"),
        "valid COPY FROM should not fail or be opaque, got: {violations:#?}"
    );
    assert!(
        state
            .evidence()
            .iter()
            .any(|r| r.code == EvidenceCode::UnmodeledState),
        "COPY FROM should taint UnmodeledState; evidence={:?}, violations={:?}",
        state.evidence(),
        violations
    );

    // Missing column
    let mut s_missing = setup_state();
    let v_missing = engine
        .analyze(
            "CREATE TABLE items (id int); COPY items (nope) FROM STDIN;",
            &mut s_missing,
        )
        .unwrap();
    assert!(
        v_missing
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("nope")),
        "expected missing column conflict, got: {v_missing:#?}"
    );

    // Duplicate column
    let mut s_dup = setup_state();
    let v_dup = engine
        .analyze(
            "CREATE TABLE items (id int); COPY items (id, id) FROM STDIN;",
            &mut s_dup,
        )
        .unwrap();
    assert!(
        v_dup
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("more than once")),
        "expected duplicate column conflict, got: {v_dup:#?}"
    );

    // Generated column
    let mut s_gen = setup_state();
    let v_gen = engine
        .analyze(
            "CREATE TABLE items (id int, g int GENERATED ALWAYS AS (id * 2) STORED); COPY items (g) FROM STDIN;",
            &mut s_gen,
        )
        .unwrap();
    assert!(
        v_gen
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("generated column")),
        "expected generated column conflict, got: {v_gen:#?}"
    );
}

#[test]
fn copy_rejects_views_matviews_and_where_on_copy_to() {
    let engine = setup_engine();

    let mut s_view_from = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE base (id int); CREATE VIEW v AS SELECT id FROM base; COPY v FROM STDIN;",
            &mut s_view_from,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("cannot copy to view")),
        "expected COPY FROM view conflict, got: {v:#?}"
    );

    let mut s_view_to = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE base (id int); CREATE VIEW v AS SELECT id FROM base; COPY v TO STDOUT;",
            &mut s_view_to,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("cannot copy from view")),
        "expected COPY TO view conflict, got: {v:#?}"
    );

    let mut s_where_to = setup_state();
    let err = engine
        .analyze(
            "CREATE TABLE base (id int); COPY base TO STDOUT WHERE id > 0;",
            &mut s_where_to,
        )
        .unwrap_err();
    assert!(
        err.iter()
            .any(|msg| msg.contains("where") && msg.contains("copy to")),
        "expected WHERE on COPY TO parse error, got: {err:#?}"
    );

    let mut s_query_to = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE base (id int); COPY (SELECT id FROM base) TO STDOUT;",
            &mut s_query_to,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|v| v.rule_id == "chain-conflict" || v.rule_id == "opaque-dynamic-sql"),
        "COPY (SELECT) TO STDOUT should be clean, got: {v:#?}"
    );
    assert_eq!(s_query_to.confidence(), &Confidence::Exact);

    let mut s_dml_query = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE base (id int); COPY (INSERT INTO base (missing_col) VALUES (1) RETURNING *) TO STDOUT;",
            &mut s_dml_query,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("missing_col")),
        "COPY (INSERT ...) TO should validate inner DML, got: {v:#?}"
    );
}

#[test]
fn call_validates_procedure_existence_kind_and_taints_unmodeled_state() {
    let engine = setup_engine();

    // Valid procedure with default arg
    let mut s_ok = setup_state();
    let v_ok = engine
        .analyze(
            "CREATE PROCEDURE do_work(a int, b int DEFAULT 0) LANGUAGE sql AS $$ SELECT 1; $$; \
             CALL do_work(42);",
            &mut s_ok,
        )
        .unwrap();
    assert!(
        !v_ok
            .iter()
            .any(|v| v.rule_id == "chain-conflict" || v.rule_id == "opaque-dynamic-sql"),
        "CALL on existing procedure should succeed, got: {v_ok:#?}"
    );
    assert!(
        s_ok.evidence()
            .iter()
            .any(|r| r.code == EvidenceCode::UnmodeledState),
        "CALL should taint UnmodeledState"
    );

    // Calling a function instead of a procedure against authoritative catalog
    let mut s_fn = AnalysisState::new(synced_cache());
    let v_fn = engine
        .analyze(
            "CREATE FUNCTION compute(a int) RETURNS int LANGUAGE sql AS $$ SELECT a; $$; \
             CALL compute(1);",
            &mut s_fn,
        )
        .unwrap();
    assert!(
        v_fn.iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("is not a procedure")),
        "CALL on a function should conflict on authoritative catalog, got: {v_fn:#?}"
    );

    // Calling a dropped procedure against authoritative catalog
    let mut s_drop = AnalysisState::new(synced_cache());
    let v_drop = engine
        .analyze(
            "CREATE PROCEDURE temp_proc() LANGUAGE sql AS $$ SELECT 1; $$; \
             DROP PROCEDURE temp_proc(); \
             CALL temp_proc();",
            &mut s_drop,
        )
        .unwrap();
    assert!(
        v_drop
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("does not exist")),
        "CALL on dropped procedure should conflict on authoritative catalog, got: {v_drop:#?}"
    );

    // Calling missing procedure against authoritative synced catalog
    let mut s_auth = AnalysisState::new(synced_cache());
    let v_auth = engine.analyze("CALL missing_proc();", &mut s_auth).unwrap();
    assert!(
        v_auth
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("does not exist")),
        "CALL on missing procedure in authoritative catalog should conflict, got: {v_auth:#?}"
    );
}

#[test]
fn explain_readonly_vs_explain_analyze_execution() {
    let engine = setup_engine();

    let baseline_with_t = || {
        let mut cache = synced_cache();
        let tid = object_id("public", "t");
        cache.relations.insert(
            tid.clone(),
            RelationState {
                id: tid,
                kind: RelationKind::Table,
                persistence: Persistence::Permanent,
                columns: vec![Column::migration_created(
                    "id".to_string(),
                    Some("integer".to_string()),
                    true,
                    None,
                )],
                ..Default::default()
            },
        );
        AnalysisState::new(cache)
    };

    // Plain EXPLAIN does not execute pg_sleep or mutate state
    let mut s_plain = baseline_with_t();
    let v_plain = engine
        .analyze(
            "BEGIN; ALTER TABLE t ADD COLUMN x int; EXPLAIN SELECT pg_sleep(5); EXPLAIN (ANALYZE false) SELECT pg_sleep(5); COMMIT;",
            &mut s_plain,
        )
        .unwrap();
    assert!(
        !v_plain
            .iter()
            .any(|v| v.rule_id == "sleep-while-holding-lock" || v.rule_id == "opaque-dynamic-sql"),
        "plain EXPLAIN should not trigger sleep or opaque rules, got: {v_plain:#?}"
    );
    assert_eq!(s_plain.confidence(), &Confidence::Exact);

    // EXPLAIN ANALYZE executes pg_sleep and reports it once
    let mut s_sleep = baseline_with_t();
    let v_sleep = engine
        .analyze(
            "BEGIN; ALTER TABLE t ADD COLUMN x int; EXPLAIN ANALYZE SELECT pg_sleep(5); COMMIT;",
            &mut s_sleep,
        )
        .unwrap();
    let sleep_count = v_sleep
        .iter()
        .filter(|v| v.rule_id == "sleep-while-holding-lock")
        .count();
    assert_eq!(
        sleep_count, 1,
        "EXPLAIN ANALYZE SELECT pg_sleep(5) should emit exactly 1 sleep violation, got: {v_sleep:#?}"
    );

    // EXPLAIN (ANALYZE) validates and executes inner DML
    let mut s_dml = setup_state();
    let v_dml = engine
        .analyze(
            "CREATE TABLE t (id int); EXPLAIN (ANALYZE) INSERT INTO t (missing_col) VALUES (1);",
            &mut s_dml,
        )
        .unwrap();
    assert!(
        v_dml
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("missing_col")),
        "EXPLAIN (ANALYZE) should validate inner DML, got: {v_dml:#?}"
    );
}

#[test]
fn prepare_execute_deallocate_session_lifecycle() {
    let engine = setup_engine();

    // Normal lifecycle: PREPARE -> EXECUTE -> DEALLOCATE
    let mut s_ok = setup_state();
    let v_ok = engine
        .analyze(
            "CREATE TABLE t (id int); \
             PREPARE ins(int) AS INSERT INTO t (id) VALUES ($1); \
             EXECUTE ins(1); \
             DEALLOCATE ins;",
            &mut s_ok,
        )
        .unwrap();
    assert!(
        !v_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "valid PREPARE/EXECUTE/DEALLOCATE should not drift, got: {v_ok:#?}"
    );
    assert!(
        v_ok.iter().any(|v| v.rule_id == "opaque-dynamic-sql"),
        "EXECUTE should still emit opaque-dynamic-sql, got: {v_ok:#?}"
    );

    // Duplicate PREPARE conflicts
    let mut s_dup = setup_state();
    let v_dup = engine
        .analyze("PREPARE p AS SELECT 1; PREPARE p AS SELECT 2;", &mut s_dup)
        .unwrap();
    assert!(
        v_dup
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("already exists")),
        "duplicate PREPARE should conflict, got: {v_dup:#?}"
    );

    // DEALLOCATE of unknown statement conflicts
    let mut s_missing = setup_state();
    let v_missing = engine.analyze("DEALLOCATE nope;", &mut s_missing).unwrap();
    assert!(
        v_missing
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("does not exist")),
        "DEALLOCATE missing should conflict, got: {v_missing:#?}"
    );

    // DEALLOCATE ALL clears all and allows re-PREPARE
    let mut s_all = setup_state();
    let v_all = engine
        .analyze(
            "DEALLOCATE ALL; PREPARE p AS SELECT 1; DEALLOCATE ALL; PREPARE p AS SELECT 2;",
            &mut s_all,
        )
        .unwrap();
    assert!(
        !v_all.iter().any(|v| v.rule_id == "chain-conflict"),
        "DEALLOCATE ALL should clear prepared statements cleanly, got: {v_all:#?}"
    );

    // PostgreSQL PREPARE survives ROLLBACK (session-scoped)
    let mut s_rb = setup_state();
    let v_rb = engine
        .analyze(
            "BEGIN; PREPARE p AS SELECT 1; ROLLBACK; DEALLOCATE p;",
            &mut s_rb,
        )
        .unwrap();
    assert!(
        !v_rb.iter().any(|v| v.rule_id == "chain-conflict"),
        "PREPARE must survive ROLLBACK in PostgreSQL, got: {v_rb:#?}"
    );
}

#[test]
fn copy_skips_missing_column_conflict_when_columns_incomplete() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let tid = object_id("public", "partial_tbl");
    cache.relations.insert(
        tid.clone(),
        RelationState {
            id: tid,
            kind: RelationKind::Table,
            persistence: Persistence::Permanent,
            columns: vec![Column::migration_created(
                "id".to_string(),
                Some("integer".to_string()),
                true,
                None,
            )],
            columns_complete: false,
            ..Default::default()
        },
    );
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "COPY partial_tbl (id, uncached_col) FROM STDIN;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "incomplete column list must not falsely conflict on COPY, got: {v:#?}"
    );
}

#[test]
fn call_dropped_overload_does_not_conflict_different_arity_on_non_authoritative_state() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(safe_migrate::_internal::db::cache::DbCache::default());
    let v = engine
        .analyze(
            "CREATE PROCEDURE ov(int) LANGUAGE sql AS $$ SELECT 1; $$;              DROP PROCEDURE ov(int);              CALL ov(1, 2);",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "dropping ov(int) must not conflict with CALL ov(1, 2) on non-authoritative state, got: {v:#?}"
    );
}

#[test]
fn copy_from_view_with_instead_of_insert_trigger_succeeds() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_cache());
    let sql = "
        CREATE TABLE base_t (id int);
        CREATE VIEW v_t AS SELECT id FROM base_t;
        CREATE FUNCTION ins_v_t() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
        CREATE TRIGGER trg_v_t INSTEAD OF INSERT ON v_t FOR EACH ROW EXECUTE FUNCTION ins_v_t();
        COPY v_t FROM STDIN;
    ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "COPY FROM view with INSTEAD OF INSERT trigger must succeed, got: {v:#?}"
    );
}

#[test]
fn call_searches_later_schemas_and_stays_unresolved_without_routine_baseline() {
    let engine = setup_engine();
    // Earlier schema function with identical canonical signature masks a later schema procedure.
    let mut state = setup_state();
    let sql = "
        CREATE SCHEMA s1;
        CREATE SCHEMA s2;
        SET search_path TO s1, s2;
        CREATE FUNCTION s1.run_job(int) RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;
        CREATE PROCEDURE s2.run_job(int) LANGUAGE sql AS $$ SELECT 1; $$;
        CALL run_job(1);
    ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("is not a procedure")),
        "earlier-schema function with identical signature must mask later procedure, got: {v:#?}"
    );

    // Earlier schema function with a DIFFERENT signature does not mask a later schema procedure.
    let mut state_diff = setup_state();
    let sql_diff = "
        CREATE SCHEMA s1;
        CREATE SCHEMA s2;
        SET search_path TO s1, s2;
        CREATE FUNCTION s1.run_job(int, int) RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;
        CREATE PROCEDURE s2.run_job(int) LANGUAGE sql AS $$ SELECT 1; $$;
        CALL run_job(1);
    ";
    let v_diff = engine.analyze(sql_diff, &mut state_diff).unwrap();
    assert!(
        !v_diff.iter().any(|x| x.rule_id == "chain-conflict"),
        "earlier-schema function with different signature must not mask later procedure, got: {v_diff:#?}"
    );

    // Without authoritative routine catalog, dropping one overload must not conflict same-arity call.
    let mut s_non_auth = AnalysisState::new(safe_migrate::_internal::db::cache::DbCache::default());
    let v_non_auth = engine
        .analyze(
            "CREATE PROCEDURE ov(int) LANGUAGE sql AS $$ SELECT 1; $$;              DROP PROCEDURE ov(int);              CALL ov('other_type');",
            &mut s_non_auth,
        )
        .unwrap();
    assert!(
        !v_non_auth.iter().any(|x| x.rule_id == "chain-conflict"),
        "dropping ov(int) without authoritative routine catalog must not conflict, got: {v_non_auth:#?}"
    );
}

#[test]
fn prepare_validates_body_without_mutating_state_and_rejects_invalid_body() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_cache());
    let sql_bad = "PREPARE bad_plan AS INSERT INTO missing_tbl VALUES (1);";
    let v_bad = engine.analyze(sql_bad, &mut state).unwrap();
    assert!(
        v_bad.iter().any(|x| x.rule_id == "chain-conflict"),
        "PREPARE with missing target table must conflict, got: {v_bad:#?}"
    );
    // Failed PREPARE must not have registered bad_plan.
    let v_dealloc = engine.analyze("DEALLOCATE bad_plan;", &mut state).unwrap();
    assert!(
        v_dealloc
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("does not exist")),
        "failed PREPARE must not register statement name, got: {v_dealloc:#?}"
    );

    // Valid PREPARE must not mutate target table row estimate.
    let mut s_ok = AnalysisState::new(synced_cache());
    let v_ok = engine
        .analyze(
            "CREATE TABLE prep_t (id int); PREPARE good_plan AS INSERT INTO prep_t VALUES (1);",
            &mut s_ok,
        )
        .unwrap();
    assert!(
        !v_ok.iter().any(|x| x.rule_id == "chain-conflict"),
        "valid PREPARE should succeed, got: {v_ok:#?}"
    );
    let rows_of = |st: &AnalysisState, name: &str| match st.get_relation(&object_id("public", name))
    {
        Some(safe_migrate::_internal::model::relation::RelationOverlay::Present(r)) => {
            r.estimated_rows
        }
        other => panic!("expected present relation {name}, got {other:?}"),
    };
    assert_eq!(
        rows_of(&s_ok, "prep_t"),
        Some(0),
        "PREPARE must not execute INSERT or change estimated_rows"
    );
}

#[test]
fn explain_last_analyze_option_wins_and_cte_dml_executes_in_explain_analyze_and_copy() {
    let rows_of = |st: &AnalysisState, name: &str| match st.get_relation(&object_id("public", name))
    {
        Some(safe_migrate::_internal::model::relation::RelationOverlay::Present(r)) => {
            r.estimated_rows
        }
        other => panic!("expected present relation {name}, got {other:?}"),
    };
    let engine = setup_engine();
    let mut s_false = AnalysisState::new(synced_cache());
    let v_false = engine
        .analyze(
            "CREATE TABLE ex_t (id int); EXPLAIN (ANALYZE true, ANALYZE false) INSERT INTO ex_t VALUES (1);",
            &mut s_false,
        )
        .unwrap();
    assert!(!v_false.iter().any(|x| x.rule_id == "chain-conflict"));
    assert_eq!(
        rows_of(&s_false, "ex_t"),
        Some(0),
        "EXPLAIN (ANALYZE true, ANALYZE false) must not execute INSERT"
    );

    let mut s_true = AnalysisState::new(synced_cache());
    let v_true = engine
        .analyze(
            "CREATE TABLE ex_t (id int); EXPLAIN (ANALYZE false, ANALYZE true) INSERT INTO ex_t VALUES (1);",
            &mut s_true,
        )
        .unwrap();
    assert!(!v_true.iter().any(|x| x.rule_id == "chain-conflict"));
    assert_ne!(
        rows_of(&s_true, "ex_t"),
        Some(0),
        "EXPLAIN (ANALYZE false, ANALYZE true) must execute INSERT"
    );

    let mut s_cte_ex = AnalysisState::new(synced_cache());
    let v_cte_ex = engine
        .analyze(
            "CREATE TABLE cte_t (id int); EXPLAIN ANALYZE WITH ins AS (INSERT INTO cte_t VALUES (1) RETURNING *) SELECT * FROM ins;",
            &mut s_cte_ex,
        )
        .unwrap();
    assert!(!v_cte_ex.iter().any(|x| x.rule_id == "chain-conflict"));
    assert_ne!(
        rows_of(&s_cte_ex, "cte_t"),
        Some(0),
        "EXPLAIN ANALYZE WITH data-modifying CTE must execute CTE DML"
    );

    let mut s_cte_copy = AnalysisState::new(synced_cache());
    let v_cte_copy = engine
        .analyze(
            "CREATE TABLE cte_c (id int); COPY (WITH ins AS (INSERT INTO cte_c VALUES (1) RETURNING *) SELECT * FROM ins) TO STDOUT;",
            &mut s_cte_copy,
        )
        .unwrap();
    assert!(!v_cte_copy.iter().any(|x| x.rule_id == "chain-conflict"));
    assert_ne!(
        rows_of(&s_cte_copy, "cte_c"),
        Some(0),
        "COPY (WITH data-modifying CTE) TO STDOUT must execute CTE DML"
    );
}

#[test]
fn prepare_skips_execution_time_not_null_checks() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
        CREATE TABLE prep_nn (id int NOT NULL, label text NOT NULL);
        PREPARE p_ins AS INSERT INTO prep_nn (id, label) VALUES (NULL, 'ok');
        PREPARE p_upd AS UPDATE prep_nn SET label = NULL WHERE id = 1;
    ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "PREPARE only parses/analyzes and must not run execution-time NOT NULL checks, got: {v:#?}"
    );
}

#[test]
fn explain_analyze_extracts_both_cte_dml_and_select_set_config() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
        CREATE SCHEMA s2;
        CREATE TABLE public.log_t (id int);
        EXPLAIN ANALYZE
            WITH ins AS (INSERT INTO public.log_t VALUES (1) RETURNING 1)
            SELECT set_config('search_path', 's2', false);
        CREATE TABLE in_s2 (id int);
    ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "EXPLAIN ANALYZE with CTE DML + set_config must succeed, got: {v:#?}"
    );
    assert!(
        state.local.relations.contains_key(
            &safe_migrate::_internal::ast::identifiers::ObjectId::new("s2", "in_s2")
        ),
        "set_config inside EXPLAIN ANALYZE CTE SELECT must update search_path to s2"
    );
}

#[test]
fn call_masking_uses_resolved_parameter_type_identities_across_schemas() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
        CREATE SCHEMA a;
        CREATE SCHEMA b;
        CREATE TYPE a.kind AS ENUM ('x');
        CREATE TYPE b.kind AS ENUM ('y');
        SET search_path TO a;
        CREATE FUNCTION a.run(kind) RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;
        SET search_path TO b;
        CREATE PROCEDURE b.run(kind) LANGUAGE sql AS $$ SELECT 1; $$;
        SET search_path TO a, b;
        CALL run('y'::b.kind);
    ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("is not a procedure")),
        "a.run(a.kind) must not mask b.run(b.kind) when parameter type identities differ, got: {v:#?}"
    );
}

#[test]
fn prepare_validates_select_compound_paren_and_table_references() {
    let engine = setup_engine();
    let mut base = AnalysisState::new(synced_cache());
    engine
        .analyze(
            "CREATE TABLE public.prep_sel (id int, name text);",
            &mut base,
        )
        .unwrap();

    for (plan, bad_sql) in [
        (
            "p1",
            "PREPARE p1 AS SELECT missing_col FROM public.prep_sel;",
        ),
        (
            "p2",
            "PREPARE p2(int) AS SELECT id FROM public.prep_sel WHERE missing_col = $1;",
        ),
        (
            "p3",
            "PREPARE p3 AS SELECT id FROM public.prep_sel UNION SELECT missing_col FROM public.prep_sel;",
        ),
        (
            "p4",
            "PREPARE p4 AS (SELECT missing_col FROM public.prep_sel);",
        ),
        ("p5", "PREPARE p5 AS TABLE public.missing_tbl;"),
        ("p6", "PREPARE p6 AS SELECT * FROM public.missing_tbl;"),
    ] {
        let mut s = base.clone();
        let v = engine.analyze(bad_sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected chain-conflict for `{bad_sql}`, got: {v:#?}"
        );
        let dealloc = engine
            .analyze(&format!("DEALLOCATE {plan};"), &mut s)
            .unwrap();
        assert!(
            dealloc.iter().any(|x| x.rule_id == "chain-conflict"),
            "failed PREPARE `{plan}` must not register statement name"
        );
    }

    for good_sql in [
        "PREPARE p_ok1(int) AS SELECT id, name FROM public.prep_sel WHERE id = $1;",
        "PREPARE p_ok2 AS TABLE public.prep_sel;",
        "PREPARE p_ok3 AS SELECT 1;",
        "PREPARE p_ok4 AS SELECT * FROM pg_catalog.pg_class;",
    ] {
        let mut s = base.clone();
        let v = engine.analyze(good_sql, &mut s).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "valid PREPARE `{good_sql}` must succeed, got: {v:#?}"
        );
    }
}
