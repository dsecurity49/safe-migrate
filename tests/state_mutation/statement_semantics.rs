use super::*;

#[test]
fn generated_expression_text_tracks_create_add_change_and_rollback() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine.analyze("CREATE TABLE generated_text(base integer, doubled integer GENERATED ALWAYS AS (base * 2) STORED); ALTER TABLE generated_text ADD COLUMN tripled integer GENERATED ALWAYS AS (base * 3) STORED;", &mut state).unwrap();
    let id = object_id("public", "generated_text");
    let Some(RelationOverlay::Present(relation)) = state.get_relation(&id) else {
        panic!("missing relation")
    };
    assert_eq!(
        relation.generated_columns["doubled"].expression.as_deref(),
        Some("base * 2")
    );
    assert_eq!(
        relation.generated_columns["tripled"].expression.as_deref(),
        Some("base * 3")
    );
    engine
        .analyze(
            "BEGIN; ALTER TABLE generated_text ALTER COLUMN doubled SET EXPRESSION AS (base * 4);",
            &mut state,
        )
        .unwrap();
    let Some(RelationOverlay::Present(relation)) = state.get_relation(&id) else {
        panic!("missing relation")
    };
    assert_eq!(
        relation.generated_columns["doubled"].expression.as_deref(),
        Some("base * 4")
    );
    engine.analyze("ROLLBACK;", &mut state).unwrap();
    let Some(RelationOverlay::Present(relation)) = state.get_relation(&id) else {
        panic!("missing relation")
    };
    assert_eq!(
        relation.generated_columns["doubled"].expression.as_deref(),
        Some("base * 2")
    );
}

#[test]
fn aborted_compound_statement_does_not_leak_not_evaluated_records() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache_with_table("public", "t", None));

    engine.analyze("BEGIN;", &mut state).unwrap();
    let findings = engine
        .analyze(
            "ALTER TABLE t DROP COLUMN missing, ADD COLUMN a integer, ADD COLUMN a integer;",
            &mut state,
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "the duplicate column should abort the statement: {findings:?}"
    );
    assert!(
        state.not_evaluated().is_empty(),
        "the aborted statement leaked not-evaluated records: {:?}",
        state.not_evaluated()
    );
}

#[test]
fn create_if_not_exists_skips_when_another_relation_kind_uses_the_name() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
            .analyze(
                "CREATE SEQUENCE occupied; CREATE TABLE IF NOT EXISTS occupied (id int); CREATE TABLE after_skip (id int);",
                &mut state,
            )
            .unwrap();

    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict")
    );
    assert!(state.relation_is_present(&object_id("public", "after_skip")));
}

#[test]
fn like_extended_statistics_follow_column_lifecycle_and_rollback() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze("CREATE TABLE source (a integer, b integer);", &mut state)
        .unwrap();
    let source = object_id("public", "source");
    let statistics_id = object_id("public", "source_a_b_stat");
    let Some(RelationOverlay::Present(source_relation)) = state.local.relations.get_mut(&source)
    else {
        panic!("source relation missing")
    };
    source_relation.extended_statistics.insert(
        statistics_id.clone(),
        safe_migrate::_internal::model::relation::ExtendedStatisticsState {
            id: statistics_id,
            kinds: vec!["d".to_string(), "f".to_string()],
            columns: vec!["a".to_string(), "b".to_string()],
            expressions: Some("(a + b), (a * b)".to_string()),
            target: Some(250),
            owner: None,
        },
    );

    let findings = engine
        .analyze(
            "CREATE TABLE copy (LIKE source INCLUDING STATISTICS);
                 ALTER TABLE copy RENAME COLUMN a TO renamed;
                 BEGIN;
                 ALTER TABLE copy DROP COLUMN renamed CASCADE;
                 ROLLBACK;",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "extended-statistics lifecycle unexpectedly conflicted: {findings:?}"
    );
    let copy = object_id("public", "copy");
    let Some(RelationOverlay::Present(copy_relation)) = state.local.relations.get(&copy) else {
        panic!("copy relation missing")
    };
    let cloned = copy_relation
        .extended_statistics
        .values()
        .next()
        .expect("cloned extended statistics");
    assert_eq!(cloned.columns, vec!["renamed", "b"]);
    assert_eq!(
        cloned.expressions.as_deref(),
        Some("(renamed + b), (renamed * b)")
    );
    assert_eq!(cloned.target, None);

    let findings = engine
        .analyze("ALTER TABLE copy DROP COLUMN renamed RESTRICT;", &mut state)
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "PostgreSQL records DEPENDENCY_AUTO on extended statistics columns and drops the statistics automatically on DROP COLUMN RESTRICT: {findings:?}"
    );
    assert!(state
            .get_relation(&copy)
            .is_some_and(|overlay| matches!(overlay, RelationOverlay::Present(relation) if !relation.has_column("renamed") && relation.extended_statistics.is_empty())));
}

#[test]
fn autocommit_runs_on_commit_drop_before_the_next_statement() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TEMPORARY TABLE work (id integer) ON COMMIT DROP;
                 CREATE INDEX work_id_idx ON work (id);",
            &mut state,
        )
        .unwrap();

    assert!(!state.relation_is_present(&object_id("public", "work")));
    assert!(!state.index_is_present(&object_id("public", "work_id_idx")));
}

#[test]
fn a_statement_the_build_claims_keeps_every_action() {
    use safe_migrate::_internal::model::relation::RelationOverlay;
    use safe_migrate::_internal::model::sequence::SequenceOverlay;

    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE t (a int, b int);
                 CREATE SEQUENCE s INCREMENT BY 1;
                 ALTER TABLE t ADD COLUMN c int, ALTER COLUMN a SET DEFAULT 1;
                 ALTER SEQUENCE s INCREMENT BY 2 CACHE 5;",
            &mut state,
        )
        .expect("the statements should analyze");

    assert!(
        state
            .local
            .relations
            .get(&object_id("public", "t"))
            .is_some_and(|overlay| matches!(
                overlay,
                RelationOverlay::Present(relation)
                    if relation.has_column("c") && relation.has_column("a")
            )),
        "ALTER TABLE must apply every action it carries"
    );
    assert!(
        state
            .local
            .sequences
            .get(&object_id("public", "s"))
            .is_some_and(|overlay| matches!(
                overlay,
                SequenceOverlay::Present(sequence)
                    if sequence.parameters.increment == 2
                        && sequence.parameters.cache_size == 5
            )),
        "ALTER SEQUENCE must apply every option it carries"
    );
}

#[test]
fn if_exists_guards_only_the_relation_lookup() {
    let conflicts = |sql: &str| {
        let engine = setup_engine();
        let mut state = setup_state();
        engine
            .analyze(sql, &mut state)
            .unwrap()
            .iter()
            .filter(|violation| violation.rule_id == "chain-conflict")
            .map(|violation| violation.reason.clone())
            .collect::<Vec<_>>()
    };

    // PostgreSQL notices and skips; neither statement is an error.
    assert!(
        conflicts("ALTER VIEW IF EXISTS missing RENAME TO other;").is_empty(),
        "ALTER VIEW IF EXISTS must skip a missing view"
    );
    assert!(
        conflicts("ALTER MATERIALIZED VIEW IF EXISTS missing RENAME TO other;").is_empty(),
        "ALTER MATERIALIZED VIEW IF EXISTS must skip a missing view"
    );

    // The guard does not cover a relation of the wrong kind.
    assert!(
        conflicts("CREATE TABLE t (a int); ALTER VIEW IF EXISTS t RENAME TO other;")
            .iter()
            .any(|message| message.contains("is not a view")),
        "IF EXISTS must not suppress the wrong-kind error"
    );

    // Without the guard the same statement conflicts.
    assert!(
        conflicts("ALTER VIEW missing RENAME TO other;")
            .iter()
            .any(|message| message.contains("does not exist")),
        "an unguarded ALTER of a missing view must conflict"
    );
}

#[test]
fn a_rejected_declaration_does_not_block_the_valid_ones() {
    let engine = setup_engine();
    let mut state = setup_state();
    let violations = engine
        .analyze(
            "CREATE TABLE ok_a (c text, d text[], e serial, f bigserial);
                 CREATE DOMAIN ok_dom AS text;
                 CREATE TYPE ok_enum AS ENUM ('a', 'b');
                 CREATE TYPE ok_comp AS (a int, b text);
                 CREATE TYPE ok_range AS RANGE (subtype = int4);
                 CREATE TYPE ok_range2 AS RANGE (subtype = text);",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict"),
        "valid declarations must still apply"
    );
}

#[test]
fn a_canonical_alias_is_not_a_rewrite() {
    let engine = setup_engine();
    let mut state = setup_state();
    let violations = engine
        .analyze(
            "CREATE TABLE alias_probe (a int, b integer, c int4);
                 ALTER TABLE alias_probe ALTER COLUMN a TYPE integer;
                 ALTER TABLE alias_probe ALTER COLUMN b TYPE int4;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "type-change-rewrite"),
        "two spellings of one type are one type"
    );
}

#[test]
fn rollback_restores_every_destructively_rewritten_graph_edge() {
    let engine = setup_engine();
    let mut state = setup_state();
    state.pg_version_num = Some(180_000);

    let findings = engine
        .analyze(
            "CREATE TABLE items (id integer NOT NULL);
                 CREATE INDEX items_idx ON items (id);
                 ALTER TABLE items ADD CONSTRAINT items_check CHECK (id > 0) NOT VALID;
                 CREATE TABLE parent (id integer) PARTITION BY RANGE (id);
                 CREATE TABLE child PARTITION OF parent FOR VALUES FROM (0) TO (10);
                 BEGIN;
                 DROP INDEX items_idx;
                 ALTER TABLE items DROP CONSTRAINT items_check;
                 ALTER TABLE items ALTER COLUMN id DROP NOT NULL;
                 ALTER TABLE parent DETACH PARTITION child;
                 ROLLBACK;",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "rollback setup unexpectedly conflicted: {findings:?}"
    );

    let items = object_id("public", "items");
    let index = object_id("public", "items_idx");
    let parent = object_id("public", "parent");
    let child = object_id("public", "child");
    assert!(matches!(
        state.get_relation(&child),
        Some(RelationOverlay::Present(relation)) if relation.has_column("id")
    ));
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.dependent == index
            && edge.referenced == items
            && matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
    }));
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.dependent == items
            && matches!(
                &edge.kind,
                DependencyKind::ConstraintDependency {
                    constraint_name,
                    ..
                } if constraint_name == "items_check"
            )
    }));
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.dependent == items
            && matches!(
                &edge.kind,
                DependencyKind::ConstraintOnRelation {
                    columns,
                    is_primary: false,
                    ..
                } if columns == &["id"]
            )
    }));
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.dependent == child
            && edge.referenced == parent
            && matches!(edge.kind, DependencyKind::PartitionOf)
    }));
}

#[test]
fn analyze_on_view_sequence_index_and_composite_type_is_a_noop_like_postgres() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE t (id integer, name text);
             CREATE VIEW v AS SELECT id FROM t;
             CREATE SEQUENCE seq;
             CREATE INDEX idx ON t (id);
             CREATE TYPE comp AS (a integer, b text);
             ANALYZE v (nonexistent_col);
             ANALYZE seq (nonexistent_col);
             ANALYZE idx (nonexistent_col);
             ANALYZE comp;
             ANALYZE t (id);",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings.iter().any(|f| f.rule_id == "chain-conflict"),
        "ANALYZE on view/sequence/index/composite must not conflict: {findings:?}"
    );
    assert_eq!(*state.confidence(), Confidence::Exact);

    let bad = engine
        .analyze("ANALYZE t (missing_col);", &mut state)
        .unwrap();
    assert!(
        bad.iter()
            .any(|f| f.rule_id == "chain-conflict" && f.reason.contains("missing_col")),
        "ANALYZE on table with missing column must conflict: {bad:?}"
    );
}

#[test]
fn create_statistics_enforces_max_dimensions_btree_opclass_and_expression_columns() {
    let engine = setup_engine();
    let mut state = setup_state();
    let setup = engine
        .analyze(
            "CREATE TABLE stats_probe (
                 c1 int, c2 int, c3 int, c4 int, c5 int, c6 int, c7 int, c8 int, c9 int,
                 pt point,
                 pt_arr point[],
                 js json,
                 xm xml,
                 virt int GENERATED ALWAYS AS (c1 + 1) VIRTUAL
             );",
            &mut state,
        )
        .unwrap();
    assert!(!setup.iter().any(|f| f.rule_id == "chain-conflict"));

    for (sql, expected_substr) in [
        (
            "CREATE STATISTICS s_too_many ON c1, c2, c3, c4, c5, c6, c7, c8, c9 FROM stats_probe;",
            "cannot have more than 8 columns in statistics",
        ),
        (
            "CREATE STATISTICS s_too_many_expr ON c1, c2, c3, c4, c5, c6, c7, c8, ((c9 + 1)) FROM stats_probe;",
            "cannot have more than 8 columns in statistics",
        ),
        (
            "CREATE STATISTICS s_point ON pt, c1 FROM stats_probe;",
            "has no default btree operator class",
        ),
        (
            "CREATE STATISTICS s_point_paren ON (pt), c1 FROM stats_probe;",
            "has no default btree operator class",
        ),
        (
            "CREATE STATISTICS s_point_arr ON pt_arr, c1 FROM stats_probe;",
            "has no default btree operator class",
        ),
        (
            "CREATE STATISTICS s_json ON js, c1 FROM stats_probe;",
            "has no default btree operator class",
        ),
        (
            "CREATE STATISTICS s_xml ON xm, c1 FROM stats_probe;",
            "has no default btree operator class",
        ),
        (
            "CREATE STATISTICS s_missing_expr ON ((missing_col + 1)), c1 FROM stats_probe;",
            "column \"missing_col\" does not exist",
        ),
        (
            "CREATE STATISTICS s_dup_paren ON c1, (c1) FROM stats_probe;",
            "duplicate column name in statistics definition",
        ),
        (
            "CREATE STATISTICS s_dup_expr ON ((c1 + 1)), ((c1 + 1)) FROM stats_probe;",
            "duplicate expression in statistics definition",
        ),
        (
            "CREATE STATISTICS s_single_expr_kinds (ndistinct) ON ((c1 + 1)) FROM stats_probe;",
            "when building statistics on a single expression, statistics kinds may not be specified",
        ),
        (
            "CREATE STATISTICS s_syscol ON ctid, c1 FROM stats_probe;",
            "statistics creation on system columns is not supported",
        ),
        (
            "CREATE STATISTICS s_syscol_expr ON ((xmin::text)), c1 FROM stats_probe;",
            "statistics creation on system columns is not supported",
        ),
        (
            "CREATE STATISTICS s_virt ON virt, c1 FROM stats_probe;",
            "statistics creation on virtual generated columns is not supported",
        ),
        (
            "CREATE STATISTICS s_virt_expr ON ((virt + 1)), c1 FROM stats_probe;",
            "statistics creation on virtual generated columns is not supported",
        ),
    ] {
        let mut probe_state = state.clone();
        let findings = engine.analyze(sql, &mut probe_state).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "chain-conflict" && f.reason.contains(expected_substr)),
            "expected '{expected_substr}' for `{sql}`, got: {findings:?}"
        );
    }

    let created = engine
        .analyze(
            "CREATE STATISTICS s_valid_single_expr ON ((c1 + 1)) FROM stats_probe;
             CREATE STATISTICS s_valid_expr_and_col ON ((c1 + c2)), c3 FROM stats_probe;",
            &mut state,
        )
        .unwrap();
    assert!(
        !created.iter().any(|f| f.rule_id == "chain-conflict"),
        "creating expression statistics must succeed: {created:?}"
    );
    assert!(
        state
            .get_relation(&object_id("public", "stats_probe"))
            .is_some_and(|r| match r {
                RelationOverlay::Present(rel) => rel
                    .extended_statistics
                    .contains_key(&object_id("public", "s_valid_expr_and_col")),
                RelationOverlay::Dropped => false,
            }),
        "s_valid_expr_and_col must exist before dropping c2"
    );
    let ok = engine
        .analyze("ALTER TABLE stats_probe DROP COLUMN c2;", &mut state)
        .unwrap();
    assert!(
        !ok.iter().any(|f| f.rule_id == "chain-conflict"),
        "valid expression statistics and DROP COLUMN auto-drop must succeed: {ok:?}"
    );
    let Some(RelationOverlay::Present(rel)) =
        state.get_relation(&object_id("public", "stats_probe"))
    else {
        panic!("stats_probe missing");
    };
    assert!(
        rel.extended_statistics
            .contains_key(&object_id("public", "s_valid_single_expr"))
    );
    assert!(
        !rel.extended_statistics
            .contains_key(&object_id("public", "s_valid_expr_and_col")),
        "dropping c2 must auto-drop s_valid_expr_and_col which references c2 in an expression"
    );
}

#[test]
fn create_and_drop_cast_full_vertical_slice_and_function_dependencies() {
    let engine = setup_engine();
    let mut state = setup_state();
    let setup = engine
        .analyze(
            "CREATE TYPE c_src AS (v int);
             CREATE TYPE c_dst AS (v int);
             CREATE TYPE c_other AS (v int);
             CREATE DOMAIN d_int AS integer;
             CREATE FUNCTION fn_cast_ok(c_src) RETURNS c_dst LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).v)::c_dst';
             CREATE FUNCTION fn_cast_2arg(c_src, integer) RETURNS c_dst LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).v)::c_dst';
             CREATE FUNCTION fn_cast_3arg(c_src, integer, boolean) RETURNS c_dst LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).v)::c_dst';
             CREATE FUNCTION fn_cast_4arg(c_src, integer, boolean, text) RETURNS c_dst LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).v)::c_dst';
             CREATE FUNCTION fn_cast_bad_arg1(c_other) RETURNS c_dst LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).v)::c_dst';
             CREATE FUNCTION fn_cast_bad_arg2(c_src, text) RETURNS c_dst LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).v)::c_dst';
             CREATE FUNCTION fn_cast_bad_arg3(c_src, integer, integer) RETURNS c_dst LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).v)::c_dst';
             CREATE FUNCTION fn_cast_bad_ret(c_src) RETURNS c_other LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).v)::c_other';
             CREATE FUNCTION fn_cast_setof(c_src) RETURNS SETOF c_dst LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).v)::c_dst';",
            &mut state,
        )
        .unwrap();
    assert!(!setup.iter().any(|f| f.rule_id == "chain-conflict"));
    assert_eq!(*state.confidence(), Confidence::Exact);

    for (sql, expected_substr) in [
        (
            "CREATE CAST (internal AS c_dst) WITH INOUT;",
            "source data type internal is a pseudo-type",
        ),
        (
            "CREATE CAST (c_src AS void) WITH INOUT;",
            "target data type void is a pseudo-type",
        ),
        (
            "CREATE CAST (c_src AS c_dst) WITHOUT FUNCTION;",
            "composite data types are not binary-compatible",
        ),
        (
            "CREATE CAST (integer[] AS text[]) WITHOUT FUNCTION;",
            "array data types are not binary-compatible",
        ),
        (
            "CREATE CAST (d_int AS text) WITHOUT FUNCTION;",
            "domain data types must not be marked binary-compatible",
        ),
        (
            "CREATE CAST (int4range AS text) WITHOUT FUNCTION;",
            "range data types are not binary-compatible",
        ),
        (
            "CREATE CAST (integer AS bigint) WITHOUT FUNCTION;",
            "source and target data types are not physically compatible",
        ),
        (
            "CREATE CAST (c_src AS c_dst) WITH FUNCTION fn_cast_4arg(c_src, integer, boolean, text);",
            "cast function must take one to three arguments",
        ),
        (
            "CREATE CAST (c_src AS c_dst) WITH FUNCTION fn_cast_bad_arg1(c_other);",
            "argument of cast function must match or be binary-coercible from source data type",
        ),
        (
            "CREATE CAST (c_src AS c_dst) WITH FUNCTION fn_cast_bad_arg2(c_src, text);",
            "second argument of cast function must be type integer",
        ),
        (
            "CREATE CAST (c_src AS c_dst) WITH FUNCTION fn_cast_bad_arg3(c_src, integer, integer);",
            "third argument of cast function must be type boolean",
        ),
        (
            "CREATE CAST (c_src AS c_dst) WITH FUNCTION fn_cast_bad_ret(c_src);",
            "return data type of cast function must match or be binary-coercible to target data type",
        ),
        (
            "CREATE CAST (c_src AS c_dst) WITH FUNCTION fn_cast_setof(c_src);",
            "cast function must not return a set",
        ),
        (
            "DROP CAST (c_src AS c_dst);",
            "cast from type public.c_src to type public.c_dst does not exist",
        ),
    ] {
        let mut probe = state.clone();
        let findings = engine.analyze(sql, &mut probe).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "chain-conflict" && f.reason.contains(expected_substr)),
            "expected '{expected_substr}' for `{sql}`, got: {findings:?}"
        );
    }

    // Explicit and assignment casts are tracked without tainting the chain!
    let findings = engine
        .analyze(
            "CREATE CAST (c_src AS c_dst) WITH FUNCTION fn_cast_ok(c_src) AS ASSIGNMENT;",
            &mut state,
        )
        .unwrap();
    assert!(!findings.iter().any(|f| f.rule_id == "chain-conflict"));
    assert_eq!(*state.confidence(), Confidence::Exact);

    // Duplicate cast (even with a different context) is rejected:
    let dup = engine
        .analyze(
            "CREATE CAST (c_src AS c_dst) WITH INOUT;",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        dup.iter()
            .any(|f| f.rule_id == "chain-conflict" && f.reason.contains("already exists")),
        "duplicate cast must conflict: {dup:?}"
    );

    // Dropping the cast function without CASCADE fails:
    let drop_fn = engine
        .analyze("DROP FUNCTION fn_cast_ok(c_src);", &mut state.clone())
        .unwrap();
    assert!(
        drop_fn
            .iter()
            .any(|f| f.rule_id == "chain-conflict" && f.reason.contains("cast from")),
        "dropping cast function without CASCADE must conflict: {drop_fn:?}"
    );

    // Dropping the source type without CASCADE fails:
    let drop_ty = engine
        .analyze("DROP TYPE c_src;", &mut state.clone())
        .unwrap();
    assert!(
        drop_ty
            .iter()
            .any(|f| f.rule_id == "chain-conflict" && f.reason.contains("has dependent objects")),
        "dropping cast source type without CASCADE must conflict: {drop_ty:?}"
    );

    // Dropping the cast function WITH CASCADE removes the cast so it can be recreated:
    let cascade_ok = engine
        .analyze(
            "DROP FUNCTION fn_cast_ok(c_src) CASCADE;
             CREATE CAST (c_src AS c_dst) WITH FUNCTION fn_cast_2arg(c_src, integer);",
            &mut state,
        )
        .unwrap();
    assert!(
        !cascade_ok.iter().any(|f| f.rule_id == "chain-conflict"),
        "DROP FUNCTION CASCADE must drop dependent cast: {cascade_ok:?}"
    );
    assert_eq!(*state.confidence(), Confidence::Exact);
}

#[test]
fn drop_function_on_baseline_cast_function_conflicts_without_cascade_and_drops_cast_with_cascade() {
    use safe_migrate::_internal::analysis::facts::CastContextFact;
    use safe_migrate::_internal::model::cast::{CastEntry, CastEntryMethod};

    let mut cache = synced_cache();
    let src_id = object_id("public", "base_cast_src");
    let dst_id = object_id("public", "base_cast_dst");
    cache.types.insert(
        src_id.clone(),
        TypeState {
            id: src_id.clone(),
            owner: object_id("", "postgres"),
            kind: TypeKind::Composite { fields: Vec::new() },
            generation: 1,
        },
    );
    cache.types.insert(
        dst_id.clone(),
        TypeState {
            id: dst_id.clone(),
            owner: object_id("", "postgres"),
            kind: TypeKind::Composite { fields: Vec::new() },
            generation: 1,
        },
    );
    let func_id = object_id("public", "fn_base_cast(public.base_cast_src)");
    let mut fn_state = FunctionState::with_inputs(
        func_id.clone(),
        RoutineKind::Function,
        vec!["public.base_cast_src".to_string()],
    );
    fn_state.return_type = "public.base_cast_dst".to_string();
    cache.functions.insert(func_id.clone(), fn_state);

    let mut casts = safe_migrate::_internal::model::cast::CastCatalogue::fallback();
    casts.insert_cast(CastEntry {
        source: "public.base_cast_src".to_string(),
        target: "public.base_cast_dst".to_string(),
        context: CastContextFact::Explicit,
        method: CastEntryMethod::WithFunction(Some(func_id.clone())),
    });
    cache.casts = Some(casts);

    let engine = setup_engine();
    let state = AnalysisState::new(cache);

    let findings = engine
        .analyze(
            "DROP FUNCTION fn_base_cast(base_cast_src);",
            &mut state.clone(),
        )
        .unwrap();
    assert!(
        findings.iter().any(|f| f.rule_id == "chain-conflict"
            && f.reason
                .contains("cast from public.base_cast_src to public.base_cast_dst requires it")),
        "dropping a baseline cast's function without CASCADE must conflict: {findings:?}"
    );

    let mut cascade_state = state;
    let ok = engine
        .analyze(
            "DROP FUNCTION fn_base_cast(base_cast_src) CASCADE;",
            &mut cascade_state,
        )
        .unwrap();
    assert!(
        !ok.iter().any(|f| f.rule_id == "chain-conflict"),
        "dropping a baseline cast's function with CASCADE must succeed: {ok:?}"
    );
    assert!(
        !cascade_state
            .casts()
            .has_cast("public.base_cast_src", "public.base_cast_dst"),
        "DROP FUNCTION CASCADE must remove the baseline cast from CastCatalogue"
    );
}

#[test]
fn v12_0_cache_with_partial_cast_coverage_stays_honest_on_drop_cast() {
    let mut cache = synced_cache();
    let src_id = object_id("public", "v12_0_src");
    let dst_id = object_id("public", "v12_0_dst");
    cache.casts = Some(safe_migrate::_internal::model::cast::CastCatalogue::fallback());
    for id in [&src_id, &dst_id] {
        cache.types.insert(
            id.clone(),
            TypeState {
                id: id.clone(),
                owner: object_id("", "postgres"),
                kind: TypeKind::Composite { fields: Vec::new() },
                generation: 1,
            },
        );
    }
    // Simulate a cache whose cast catalogue only recorded implicit casts (partial coverage).
    if let Some(casts) = cache.casts.as_mut() {
        casts.clear_full_cast_coverage();
    }
    let config = bincode::config::standard().with_variable_int_encoding();
    let versioned = safe_migrate::_internal::db::cache::DbCacheVersioned::current(cache);
    let bytes = bincode::serde::encode_to_vec(&versioned, config).unwrap();
    let decoded: safe_migrate::_internal::db::cache::DbCacheVersioned =
        bincode::serde::decode_from_slice(&bytes, config).unwrap().0;
    let hydrated_cache = decoded.into_cache().unwrap();

    let engine = setup_engine();
    let mut state = AnalysisState::new(hydrated_cache);
    let findings = engine
        .analyze("DROP CAST (v12_0_src AS v12_0_dst);", &mut state)
        .unwrap();
    assert!(
        !findings.iter().any(|f| f.rule_id == "chain-conflict"),
        "a V12.0 cache only recorded implicit casts, so DROP CAST on an unrecorded cast must taint rather than falsely claim conflict: {findings:?}"
    );
    assert_eq!(*state.confidence(), Confidence::Tainted);
}

#[test]
fn extension_owned_casts_statistics_expressions_and_support_functions() {
    use safe_migrate::_internal::analysis::facts::CastContextFact;
    use safe_migrate::_internal::model::cast::{CastCatalogue, CastEntry, CastEntryMethod};
    use safe_migrate::_internal::model::extension::{
        ExtensionMember, ExtensionMemberKind, ExtensionState,
    };
    use safe_migrate::_internal::model::relation::{ColumnAction, ExtendedStatisticsState};
    use safe_migrate::_internal::model::types::{BaseTypeOptions, TypeKind, TypeState};

    let mut base_cache = synced_cache();
    base_cache.pg_version_num = Some(180_000);

    // C2: DROP EXTENSION owning both a type and a cast on that type
    let mut ext_cache = base_cache.clone();
    let hstore_id = object_id("public", "hstore");
    ext_cache.types.insert(
        hstore_id.clone(),
        TypeState {
            id: hstore_id.clone(),
            kind: TypeKind::Base {
                shell: false,
                options: BaseTypeOptions::default(),
            },
            owner: object_id("", "postgres"),
            generation: 0,
        },
    );
    let mut casts = CastCatalogue::fallback();
    casts.insert_cast(CastEntry {
        source: "public.hstore".into(),
        target: "json".into(),
        context: CastContextFact::Assignment,
        method: CastEntryMethod::WithFunction(Some(object_id(
            "public",
            "hstore_to_json(public.hstore)",
        ))),
    });
    ext_cache.casts = Some(casts);
    ext_cache.extensions.insert(
        "hstore".into(),
        ExtensionState {
            name: "hstore".into(),
            schema: Some("public".into()),
            version: Some("1.8".into()),
            relocatable: Some(true),
            owner: object_id("", "postgres"),
            members_complete: true,
            config_tables: Vec::new(),
            members: [
                ExtensionMember {
                    kind: ExtensionMemberKind::Type,
                    id: hstore_id.clone(),
                },
                ExtensionMember {
                    kind: ExtensionMemberKind::Cast,
                    id: object_id("pg_catalog", "public.hstore->json"),
                },
            ]
            .into_iter()
            .collect(),
            generation: 0,
        },
    );
    let engine = setup_engine();
    let mut s_ext = AnalysisState::new(ext_cache);
    let f_ext = engine
        .analyze("DROP EXTENSION hstore;", &mut s_ext)
        .unwrap();
    assert!(
        !f_ext.iter().any(|v| v.rule_id == "chain-conflict"),
        "C2: DROP EXTENSION owning type + cast must not self-conflict: {f_ext:?}"
    );
    assert_eq!(s_ext.local.confidence, Confidence::Exact);
    assert!(!s_ext.local.casts.has_casts_for_type("public.hstore"));

    // C3: EXISTS (SELECT 1, 2 ...) subquery inside scalar SQL function + MultiColumn composite return
    let mut s_c3 = AnalysisState::new(base_cache.clone());
    let f_c3 = engine
        .analyze(
            "CREATE TABLE public.t (a int, b text);
             CREATE FUNCTION public.scalar_with_exists() RETURNS boolean
                 LANGUAGE sql AS $$ SELECT EXISTS (SELECT 1, 2 FROM public.t WHERE t.a > 0) $$;
             CREATE TYPE public.pair_t AS (x int, y text);
             CREATE FUNCTION public.make_pair() RETURNS public.pair_t
                 LANGUAGE sql BEGIN ATOMIC SELECT a, b FROM public.t; END;",
            &mut s_c3,
        )
        .unwrap();
    assert!(
        !f_c3.iter().any(|v| v.rule_id == "chain-conflict"),
        "C3: EXISTS multi-col subquery and composite return must be accepted: {f_c3:?}"
    );

    // C4: Transitive cascade through BEGIN ATOMIC routine to dependent view
    let mut s_c4 = AnalysisState::new(base_cache.clone());
    let f_c4_setup = engine
        .analyze(
            "CREATE TABLE public.base_t (id int);
             CREATE FUNCTION public.read_base() RETURNS int
                 LANGUAGE sql BEGIN ATOMIC SELECT id FROM public.base_t; END;
             CREATE VIEW public.v_on_fn AS SELECT public.read_base() AS v;",
            &mut s_c4,
        )
        .unwrap();
    assert!(!f_c4_setup.iter().any(|v| v.rule_id == "chain-conflict"));
    assert!(matches!(
        s_c4.get_relation(&object_id("public", "v_on_fn")),
        Some(RelationOverlay::Present(_))
    ));
    let f_c4 = engine
        .analyze("DROP TABLE public.base_t CASCADE;", &mut s_c4)
        .unwrap();
    assert!(
        !f_c4.iter().any(|v| v.rule_id == "chain-conflict"),
        "C4: DROP TABLE CASCADE must transitively drop view depending on cascaded routine: {f_c4:?}"
    );
    assert!(
        matches!(
            s_c4.get_relation(&object_id("public", "v_on_fn")),
            Some(RelationOverlay::Dropped) | None
        ),
        "C4: dependent view v_on_fn must be dropped"
    );

    // C5: DROP CAST on built-in system cast must conflict
    let mut s_c5 = AnalysisState::new(base_cache.clone());
    let f_c5 = engine
        .analyze("DROP CAST IF EXISTS (integer AS bigint);", &mut s_c5)
        .unwrap();
    assert!(
        f_c5.iter().any(|v| v.rule_id == "chain-conflict"),
        "C5: DROP CAST IF EXISTS on built-in system cast must be rejected: {f_c5:?}"
    );

    // C6: Synced extended statistics expression dependencies on quoted identifier + unparenthesized cast
    let mut stats_cache = cache_with_table("public", "items", None);
    let items_id = object_id("public", "items");
    if let Some(rel) = stats_cache.relations.get_mut(&items_id) {
        rel.apply_column_action(&ColumnAction::Add {
            name: "MixedCol".into(),
            data_type: Some("integer".into()),
            not_null: false,
            default: None,
        });
        rel.extended_statistics.insert(
            object_id("public", "items_expr_stat"),
            ExtendedStatisticsState {
                id: object_id("public", "items_expr_stat"),
                kinds: vec!["d".into()],
                columns: Vec::new(),
                expressions: Some(
                    "public.\"MixedFn\"(\"MixedCol\"), \"MixedCol\"::public.custom_dom".into(),
                ),
                target: None,
                owner: Some(object_id("", "postgres")),
            },
        );
    }
    stats_cache.functions.insert(
        object_id("public", "MixedFn(integer)"),
        FunctionState::with_inputs(
            object_id("public", "MixedFn(integer)"),
            RoutineKind::Function,
            vec!["integer".into()],
        ),
    );
    stats_cache.types.insert(
        object_id("public", "custom_dom"),
        TypeState {
            id: object_id("public", "custom_dom"),
            kind: TypeKind::Domain {
                base_type: "integer".into(),
                base_type_id: None,
                collation: None,
                collation_id: None,
                default: None,
                default_text: None,
                not_null: false,
                not_null_constraint: None,
                constraints: Default::default(),
            },
            owner: object_id("", "postgres"),
            generation: 0,
        },
    );
    let s_c6 = AnalysisState::new(stats_cache);
    let mut s_c6_fn = s_c6.clone();
    let f_c6_fn = engine
        .analyze("DROP FUNCTION public.\"MixedFn\"(integer);", &mut s_c6_fn)
        .unwrap();
    assert!(
        f_c6_fn.iter().any(|v| v.rule_id == "chain-conflict"),
        "C6: DROP FUNCTION on quoted routine referenced by synced statistics expression must conflict: {f_c6_fn:?}"
    );
    let mut s_c6_ty = s_c6;
    let f_c6_ty = engine
        .analyze("DROP DOMAIN public.custom_dom;", &mut s_c6_ty)
        .unwrap();
    assert!(
        f_c6_ty.iter().any(|v| v.rule_id == "chain-conflict"),
        "C6: DROP DOMAIN on type referenced by unparenthesized cast in synced statistics expression must conflict: {f_c6_ty:?}"
    );

    // H1: Multi-target DROP FUNCTION excluding co-dropped sibling
    let mut s_h1 = AnalysisState::new(base_cache.clone());
    let f_h1 = engine
        .analyze(
            "CREATE FUNCTION public.helper() RETURNS int LANGUAGE sql BEGIN ATOMIC RETURN 1; END;
             CREATE FUNCTION public.caller() RETURNS int LANGUAGE sql BEGIN ATOMIC RETURN public.helper(); END;
             DROP FUNCTION public.helper(), public.caller();",
            &mut s_h1,
        )
        .unwrap();
    assert!(
        !f_h1.iter().any(|v| v.rule_id == "chain-conflict"),
        "H1: multi-target DROP FUNCTION of helper and caller together must succeed: {f_h1:?}"
    );

    // H2: Schema-qualified missing routine call must not match different schema in search_path
    let mut s_h2 = AnalysisState::new(base_cache.clone());
    let f_h2 = engine
        .analyze(
            "CREATE SCHEMA other_s;
             CREATE FUNCTION public.only_in_public(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             CREATE FUNCTION public.bad_caller() RETURNS int LANGUAGE sql
                 BEGIN ATOMIC SELECT other_s.only_in_public(1); END;",
            &mut s_h2,
        )
        .unwrap();
    assert!(
        f_h2.iter().any(|v| v.rule_id == "chain-conflict"),
        "H2: schema-qualified call to other_s.only_in_public(1) must conflict when function is in public: {f_h2:?}"
    );

    // H5: ALTER FUNCTION ... SUPPORT replaces previous support edge
    let mut s_h5 = AnalysisState::new(base_cache.clone());
    engine
        .analyze(
            "CREATE FUNCTION public.sup1(internal) RETURNS internal LANGUAGE internal AS ' int4recv ';
             CREATE FUNCTION public.sup2(internal) RETURNS internal LANGUAGE internal AS ' int4send ';
             CREATE FUNCTION public.fn_with_sup() RETURNS int LANGUAGE sql AS 'SELECT 1';
             ALTER FUNCTION public.fn_with_sup() SUPPORT public.sup1;",
            &mut s_h5,
        )
        .unwrap();
    let f_h5_blocked = engine
        .analyze("DROP FUNCTION public.sup1(internal);", &mut s_h5.clone())
        .unwrap();
    assert!(
        f_h5_blocked.iter().any(|v| v.rule_id == "chain-conflict"),
        "H5: active support function sup1 must block DROP FUNCTION before replacement"
    );
    let f_h5 = engine
        .analyze(
            "ALTER FUNCTION public.fn_with_sup() SUPPORT public.sup2;
             DROP FUNCTION public.sup1(internal);",
            &mut s_h5,
        )
        .unwrap();
    assert!(
        !f_h5.iter().any(|v| v.rule_id == "chain-conflict"),
        "H5: dropping replaced support function sup1 must not conflict: {f_h5:?}"
    );
    let f_h5_sup2 = engine
        .analyze("DROP FUNCTION public.sup2(internal);", &mut s_h5)
        .unwrap();
    assert!(
        f_h5_sup2.iter().any(|v| v.rule_id == "chain-conflict"),
        "H5: newly installed support function sup2 must block DROP FUNCTION"
    );

    // H6: CREATE CAST ... WITH FUNCTION using single OUT parameter
    let mut s_h6 = AnalysisState::new(base_cache.clone());
    let f_h6 = engine
        .analyze(
            "CREATE TYPE public.out_src AS (v int);
             CREATE TYPE public.out_dst AS (v int);
             CREATE FUNCTION public.cast_via_out(src public.out_src, OUT res public.out_dst)
                 LANGUAGE sql IMMUTABLE AS 'SELECT ROW((src).v)::public.out_dst';
             CREATE CAST (public.out_src AS public.out_dst) WITH FUNCTION public.cast_via_out(public.out_src);",
            &mut s_h6,
        )
        .unwrap();
    assert!(
        !f_h6.iter().any(|v| v.rule_id == "chain-conflict"),
        "H6: CREATE CAST WITH FUNCTION having single OUT parameter must succeed: {f_h6:?}"
    );

    // H7: Subscriptable base type with ELEMENT and raw_array_subscript_handler in CREATE CAST WITHOUT FUNCTION
    let mut s_h7 = AnalysisState::new(base_cache.clone());
    let f_h7 = engine
        .analyze(
            "CREATE TYPE public.myvec;
             CREATE FUNCTION public.myvec_in(cstring) RETURNS public.myvec LANGUAGE internal IMMUTABLE STRICT AS 'int4in';
             CREATE FUNCTION public.myvec_out(public.myvec) RETURNS cstring LANGUAGE internal IMMUTABLE STRICT AS 'int4out';
             CREATE TYPE public.myvec (
                 INPUT = public.myvec_in,
                 OUTPUT = public.myvec_out,
                 INTERNALLENGTH = 16,
                 ELEMENT = float4,
                 SUBSCRIPT = raw_array_subscript_handler
             );
             CREATE TYPE public.myvec2;
             CREATE FUNCTION public.myvec2_in(cstring) RETURNS public.myvec2 LANGUAGE internal IMMUTABLE STRICT AS 'int4in';
             CREATE FUNCTION public.myvec2_out(public.myvec2) RETURNS cstring LANGUAGE internal IMMUTABLE STRICT AS 'int4out';
             CREATE TYPE public.myvec2 (
                 INPUT = public.myvec2_in,
                 OUTPUT = public.myvec2_out,
                 INTERNALLENGTH = 16,
                 ELEMENT = float4,
                 SUBSCRIPT = raw_array_subscript_handler
             );
             CREATE CAST (public.myvec AS public.myvec2) WITHOUT FUNCTION;",
            &mut s_h7,
        )
        .unwrap();
    assert!(
        !f_h7.iter().any(|v| v.rule_id == "chain-conflict"),
        "H7: CREATE CAST WITHOUT FUNCTION on base type with ELEMENT + raw_array_subscript_handler must succeed: {f_h7:?}"
    );

    // H8: CREATE STATISTICS expression cast to type lacking default B-tree opclass (json)
    let mut s_h8 = AnalysisState::new(base_cache.clone());
    let f_h8 = engine
        .analyze(
            "CREATE TABLE public.j_tbl (j text, id int);
             CREATE STATISTICS public.j_stats ON ((j::json)), id FROM public.j_tbl;",
            &mut s_h8,
        )
        .unwrap();
    assert!(
        f_h8.iter().any(|v| v.rule_id == "chain-conflict"),
        "H8: CREATE STATISTICS on expression returning json must conflict: {f_h8:?}"
    );

    // H9: ANALYZE pg_catalog.pg_class (relname) taints with CatalogCoverageIncomplete, and ALTER FUNCTION SET unknown_guc taints
    let mut s_h9_a = AnalysisState::new(base_cache.clone());
    engine
        .analyze("ANALYZE pg_catalog.pg_class (relname);", &mut s_h9_a)
        .unwrap();
    assert_eq!(
        s_h9_a.local.confidence,
        Confidence::Tainted,
        "H9: ANALYZE pg_catalog.pg_class with explicit columns must taint"
    );
    let mut s_h9_b = AnalysisState::new(base_cache.clone());
    engine
        .analyze(
            "CREATE FUNCTION public.guc_fn() RETURNS int LANGUAGE sql AS 'SELECT 1';
             ALTER FUNCTION public.guc_fn() SET custom.ext_param = 'val';",
            &mut s_h9_b,
        )
        .unwrap();
    assert_eq!(
        s_h9_b.local.confidence,
        Confidence::Tainted,
        "H9: ALTER FUNCTION SET unknown GUC must taint"
    );
}

#[test]
fn version_gated_analyze_statistics_and_partitioned_unlogged_guards() {
    use safe_migrate::_internal::db::cache::{RoutineDependencyCache, RoutineDependencyTarget};
    use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
    use safe_migrate::api::Config;
    let engine = setup_engine();
    let mut base_cache = synced_cache();
    base_cache.pg_version_num = Some(180_000);
    let mut cache_pg15 = base_cache.clone();
    cache_pg15.pg_version_num = Some(150_000);
    let engine_pg15 = SafeMigrateEngine::new(Config {
        assume_pg_version: Some(150_000),
        ..Config::default()
    });
    let mut s_v1_15 = AnalysisState::new(cache_pg15.clone());
    let f_v1_15 = engine_pg15
        .analyze(
            "CREATE TABLE public.t15 (id int);
             ANALYZE (BUFFER_USAGE_LIMIT '256kB') public.t15;",
            &mut s_v1_15,
        )
        .unwrap();
    assert!(
        f_v1_15.iter().any(|v| v.rule_id == "chain-conflict"
            && v.reason.to_ascii_lowercase().contains("buffer_usage_limit")),
        "V1: ANALYZE BUFFER_USAGE_LIMIT must conflict on PG 15: {f_v1_15:?}"
    );

    let mut cache_pg16 = base_cache.clone();
    cache_pg16.pg_version_num = Some(160_000);
    let engine_pg16 = SafeMigrateEngine::new(Config {
        assume_pg_version: Some(160_000),
        ..Config::default()
    });
    let mut s_v2_16 = AnalysisState::new(cache_pg16.clone());
    let f_v2_16 = engine_pg16
        .analyze(
            "CREATE TABLE public.t16 (a int, b int);
             CREATE STATISTICS public.s16 ON a, b FROM public.t16;
             ALTER STATISTICS public.s16 SET STATISTICS DEFAULT;",
            &mut s_v2_16,
        )
        .unwrap();
    assert!(
        f_v2_16.iter().any(|v| v.rule_id == "chain-conflict"
            && v.reason
                .contains("SET STATISTICS DEFAULT requires PostgreSQL 17")),
        "V2: ALTER STATISTICS SET STATISTICS DEFAULT must conflict on PG 16: {f_v2_16:?}"
    );

    let mut s_v3_16 = AnalysisState::new(cache_pg16.clone());
    let f_v3_16 = engine_pg16
        .analyze(
            "CREATE FUNCTION public.f16() RETURNS int LANGUAGE sql AS 'SELECT 1';
             ALTER FUNCTION public.f16() SET transaction_timeout = 1000;",
            &mut s_v3_16,
        )
        .unwrap();
    assert!(
        f_v3_16
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("transaction_timeout")),
        "V3: SET transaction_timeout must conflict on PG 16: {f_v3_16:?}"
    );

    // V6: Partitioned table SET UNLOGGED is accepted on PG 17, rejected on PG 18
    let mut cache_pg17 = base_cache.clone();
    cache_pg17.pg_version_num = Some(170_000);
    let engine_pg17 = SafeMigrateEngine::new(Config {
        assume_pg_version: Some(170_000),
        ..Config::default()
    });
    let mut s_v6_17 = AnalysisState::new(cache_pg17);
    let f_v6_17 = engine_pg17
        .analyze(
            "CREATE TABLE public.p17 (id int) PARTITION BY RANGE (id);
             ALTER TABLE public.p17 SET UNLOGGED;",
            &mut s_v6_17,
        )
        .unwrap();
    assert!(
        !f_v6_17.iter().any(|v| v.rule_id == "chain-conflict"),
        "V6: ALTER TABLE <partitioned> SET UNLOGGED must be accepted on PG 17: {f_v6_17:?}"
    );

    let mut s_v6_18 = AnalysisState::new(base_cache.clone());
    let f_v6_18 = engine
        .analyze(
            "CREATE TABLE public.p18 (id int) PARTITION BY RANGE (id);
             ALTER TABLE public.p18 SET UNLOGGED;",
            &mut s_v6_18,
        )
        .unwrap();
    assert!(
        f_v6_18.iter().any(|v| v.rule_id == "chain-conflict"
            && v.reason
                .contains("ALTER action cannot be performed on relation 'public.p18'")),
        "V6: ALTER TABLE <partitioned> SET UNLOGGED must conflict on PG 18: {f_v6_18:?}"
    );

    // V7: ALTER STATISTICS IF EXISTS on missing statistics object (SET STATISTICS is valid; OWNER TO with IF EXISTS conflicts)
    let mut s_v7 = AnalysisState::new(base_cache.clone());
    let f_v7 = engine
        .analyze(
            "ALTER STATISTICS IF EXISTS public.missing_stats SET STATISTICS 100;",
            &mut s_v7,
        )
        .unwrap();
    assert!(
        !f_v7.iter().any(|v| v.rule_id == "chain-conflict"),
        "V7: ALTER STATISTICS IF EXISTS ... SET STATISTICS on missing statistics object must not conflict: {f_v7:?}"
    );
    assert_eq!(s_v7.local.confidence, Confidence::Exact);
    let mut s_v7_bad = AnalysisState::new(base_cache.clone());
    let f_v7_bad = engine
        .analyze(
            "ALTER STATISTICS IF EXISTS public.missing_stats OWNER TO postgres;",
            &mut s_v7_bad,
        )
        .unwrap();
    assert!(
        f_v7_bad.iter().any(|v| v.rule_id == "chain-conflict"),
        "V7: ALTER STATISTICS IF EXISTS ... OWNER TO must conflict as in PostgreSQL grammar: {f_v7_bad:?}"
    );

    // Cache semantic validation rejects dangling routine_dependencies
    let mut bad_cache = base_cache.clone();
    bad_cache.routine_dependencies.push(RoutineDependencyCache {
        dependent: object_id("public", "nonexistent_fn()"),
        target: RoutineDependencyTarget::Relation {
            relation: object_id("public", "nonexistent_tbl"),
            column: None,
        },
    });
    assert!(
        bad_cache.validate_semantics().is_err(),
        "validate_semantics must reject routine_dependencies with missing routine"
    );
}

#[test]
fn view_subquery_positional_aliases_and_statistics_expression_types() {
    let engine = setup_engine();
    let base_cache = cache_with_table("public", "seed_tbl", None);

    // #01: Unqualified DROP/ALTER STATISTICS never searches pg_temp
    let mut state = AnalysisState::new(base_cache.clone());
    engine
        .analyze(
            "CREATE TEMP TABLE t_tmp (a int, b int);
             CREATE STATISTICS pg_temp.s_tmp (dependencies) ON a, b FROM t_tmp;
             SET search_path = pg_temp, public;
             DROP STATISTICS IF EXISTS s_tmp;",
            &mut state,
        )
        .unwrap();
    let tmp_rel = state
        .local
        .relations
        .get(&object_id("pg_temp", "t_tmp"))
        .unwrap();
    let RelationOverlay::Present(rel) = tmp_rel else {
        panic!("expected t_tmp to be Present");
    };
    assert!(
        rel.extended_statistics
            .contains_key(&object_id("pg_temp", "s_tmp")),
        "unqualified DROP STATISTICS must not resolve in pg_temp"
    );

    // #05, #06, #07, #17, #34, #35, #36: View column extraction & CTE/subquery/alias scoping
    let mut s_subq = AnalysisState::new(base_cache.clone());
    let v_subq_setup = engine
        .analyze(
            "CREATE TABLE public.t1 (a int, b int, \"current_user\" int, \"*\" int);
             CREATE TABLE public.t2 (x int, y int);
             CREATE VIEW public.v_subq AS
                 SELECT a + 1 AS a, \"current_user\", \"*\"
                 FROM public.t1
                 WHERE EXISTS (SELECT x FROM public.t2 WHERE t1.b = t2.y);",
            &mut s_subq,
        )
        .unwrap();
    assert!(
        !v_subq_setup.iter().any(|v| v.rule_id == "chain-conflict"),
        "CREATE VIEW setup must succeed without chain-conflict"
    );
    assert!(matches!(
        s_subq.local.relations.get(&object_id("public", "v_subq")),
        Some(RelationOverlay::Present(_))
    ));
    let v_subq = engine
        .analyze("ALTER TABLE public.t1 DROP COLUMN a;", &mut s_subq)
        .unwrap();
    assert!(
        v_subq.iter().any(|v| v.rule_id == "chain-conflict"),
        "dropping column a referenced via SELECT a + 1 AS a must conflict"
    );

    // #17 & #18: Column aliases in FROM t AS q(b, a) map to positional base columns
    let mut s_swap = AnalysisState::new(base_cache.clone());
    let v_swap_setup = engine
        .analyze(
            "CREATE TABLE public.t_swap (a int, b text);
             CREATE FUNCTION public.f_swap() RETURNS text LANGUAGE sql
             BEGIN ATOMIC SELECT a FROM public.t_swap AS q(b, a); END;",
            &mut s_swap,
        )
        .unwrap();
    assert!(
        !v_swap_setup.iter().any(|v| v.rule_id == "chain-conflict"),
        "CREATE FUNCTION setup must succeed"
    );
    assert!(matches!(
        s_swap.local.functions.get(&object_id("public", "f_swap()")),
        Some(FunctionOverlay::Present(_))
    ));
    let mut s_swap_b = s_swap.clone();
    let v_swap_b = engine
        .analyze("ALTER TABLE public.t_swap DROP COLUMN b;", &mut s_swap_b)
        .unwrap();
    assert!(
        v_swap_b.iter().any(|v| v.rule_id == "chain-conflict"),
        "q.a in FROM t_swap AS q(b, a) refers to column 2 (b), so dropping b must conflict"
    );
    let v_swap = engine
        .analyze("ALTER TABLE public.t_swap DROP COLUMN a;", &mut s_swap)
        .unwrap();
    assert!(
        !v_swap.iter().any(|v| v.rule_id == "chain-conflict"),
        "q.a in FROM t_swap AS q(b, a) refers to column 2 (b), so dropping column 1 (a) must succeed"
    );

    // Follow-up CodeRabbit batch: derived subquery FieldExpr, SET check_function_bodies,
    // routine memory GUCs, multi-table view unqualified column, GROUP BY input column vs alias,
    // 3-way UNION CTE scope, CREATE STATISTICS intermediate cast vs result type,
    // CREATE CAST WITH FUNCTION () zero-arg signature, and typed-table column preflight.
    let mut s_cr = AnalysisState::new(base_cache.clone());
    let v_cr_derived = engine
        .analyze(
            "CREATE TABLE public.t_der (a int, b text);
             CREATE FUNCTION public.f_der() RETURNS int LANGUAGE sql
             AS $$ SELECT s.x FROM (SELECT a AS x FROM public.t_der) AS s; $$;",
            &mut s_cr,
        )
        .unwrap();
    assert!(
        !v_cr_derived.iter().any(|v| v.rule_id == "chain-conflict"),
        "SELECT s.x from derived subquery must not resolve x against base table t_der"
    );
    let v_cr_cfb = engine
        .analyze(
            "SET check_function_bodies = off;
             CREATE FUNCTION public.f_deferred() RETURNS int LANGUAGE sql
             AS $$ SELECT a FROM public.not_created_yet; $$;
             RESET check_function_bodies;",
            &mut s_cr,
        )
        .unwrap();
    assert!(
        !v_cr_cfb.iter().any(|v| v.rule_id == "chain-conflict"),
        "SET check_function_bodies = off must skip string-literal SQL body validation"
    );
    let v_cr_join = engine
        .analyze(
            "CREATE TABLE public.t_j1 (a int, b int);
             CREATE TABLE public.t_j2 (c int);
             CREATE VIEW public.v_join_unq AS SELECT t_j1.a, b FROM public.t_j1 CROSS JOIN public.t_j2;
             ALTER TABLE public.t_j1 DROP COLUMN b;",
            &mut s_cr,
        )
        .unwrap();
    assert!(
        v_cr_join.iter().any(|v| v.rule_id == "chain-conflict"),
        "unqualified column b in multi-table join view must record dependency on t_j1.b"
    );
    let v_cr_grp = engine
        .analyze(
            "CREATE VIEW public.v_grp AS SELECT sum(a) AS b FROM public.t_j1 GROUP BY b;
             ALTER TABLE public.t_j1 DROP COLUMN b;",
            &mut s_cr,
        )
        .unwrap();
    assert!(
        v_cr_grp.iter().any(|v| v.rule_id == "chain-conflict"),
        "GROUP BY b must resolve input column t_j1.b before SELECT alias AS b"
    );
    let v_cr_stat = engine
        .analyze(
            "CREATE TYPE public.no_btree_t AS (x int, y int);
             CREATE FUNCTION public.fn_takes_comp(public.no_btree_t) RETURNS int
             LANGUAGE sql IMMUTABLE AS $$ SELECT 1; $$;
             CREATE STATISTICS public.s_inter ON (public.fn_takes_comp((1, 2)::public.no_btree_t)) FROM public.t_j1;",
            &mut s_cr,
        )
        .unwrap();
    assert!(
        !v_cr_stat.iter().any(|v| v.rule_id == "chain-conflict"),
        "intermediate cast inside function call in CREATE STATISTICS must not be rejected as expression result type"
    );

    // Deep-Dive H1: Unqualified pg_catalog built-ins in CREATE STATISTICS expressions
    let v_h1 = engine
        .analyze(
            "CREATE TABLE public.st_txt (id int, val text);
             CREATE STATISTICS public.stat_low ON (lower(val)), id FROM public.st_txt;
             CREATE STATISTICS public.stat_abs ON (abs(id)), val FROM public.st_txt;
             CREATE STATISTICS public.stat_rnd ON (id + random()), val FROM public.st_txt;",
            &mut s_cr,
        )
        .unwrap();
    assert!(
        !v_h1.iter().any(|v| v.rule_id == "chain-conflict"),
        "H1: unqualified pg_catalog built-in functions in CREATE STATISTICS must succeed"
    );

    // Deep-Dive H2: CREATE CAST ... WITH FUNCTION pg_catalog.<fn>(...)
    let v_h2 = engine
        .analyze(
            "CREATE DOMAIN public.my_dom AS text;
             CREATE CAST (public.my_dom AS int4) WITH FUNCTION pg_catalog.length(text);",
            &mut s_cr,
        )
        .unwrap();
    assert!(
        !v_h2.iter().any(|v| v.rule_id == "chain-conflict"),
        "H2: CREATE CAST WITH FUNCTION pg_catalog.length(text) must succeed"
    );
}

#[test]
fn omitted_routine_arg_lists_atomic_dml_dependencies_and_type_narrowing() {
    let engine = setup_engine();
    let base_cache = cache_with_table("public", "seed_tbl", None);
    let mut s_cr = AnalysisState::new(base_cache.clone());
    engine
        .analyze("CREATE TABLE public.st_txt (id int, val text);", &mut s_cr)
        .unwrap();
    let v_h4_ok = engine
        .analyze(
            "CREATE FUNCTION public.f_one(int) RETURNS int LANGUAGE sql AS $$ SELECT $1 $$;
             CREATE AGGREGATE public.my_sum(int) (SFUNC = int4pl, STYPE = int4);
             ALTER FUNCTION public.f_one IMMUTABLE;
             DROP ROUTINE public.my_sum;",
            &mut s_cr,
        )
        .unwrap();
    assert!(
        !v_h4_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "H4: omitted argument list on unique 1-arg routine/aggregate must succeed"
    );
    let mut s_h4_ov = AnalysisState::new(base_cache.clone());
    let v_h4_ov = engine
        .analyze(
            "CREATE FUNCTION public.ov() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
             CREATE FUNCTION public.ov(int) RETURNS int LANGUAGE sql AS $$ SELECT $1 $$;
             ALTER ROUTINE public.ov IMMUTABLE;",
            &mut s_h4_ov,
        )
        .unwrap();
    assert!(
        v_h4_ov.iter().any(|v| v.rule_id == "chain-conflict"),
        "H4: omitted argument list on overloaded routine must conflict even when 0-arg overload exists"
    );

    // Deep-Dive H5: BEGIN ATOMIC DML (UPDATE / DELETE / INSERT) column dependencies
    let mut s_h5_a = AnalysisState::new(base_cache.clone());
    let v_h5_a = engine
        .analyze(
            "CREATE TABLE public.items (id int, price int);
             CREATE PROCEDURE public.upd_p() LANGUAGE sql BEGIN ATOMIC UPDATE public.items SET price = price + 1; END;
             ALTER TABLE public.items ALTER COLUMN price TYPE bigint;",
            &mut s_h5_a,
        )
        .unwrap();
    assert!(
        v_h5_a.iter().any(|v| v.rule_id == "chain-conflict"),
        "H5: BEGIN ATOMIC UPDATE column dependency must block ALTER COLUMN TYPE"
    );
    let mut s_h5_b = AnalysisState::new(base_cache.clone());
    let v_h5_b = engine
        .analyze(
            "CREATE TABLE public.items (id int, price int);
             CREATE PROCEDURE public.del_p() LANGUAGE sql BEGIN ATOMIC DELETE FROM public.items WHERE price < 0; END;
             ALTER TABLE public.items DROP COLUMN price;",
            &mut s_h5_b,
        )
        .unwrap();
    assert!(
        v_h5_b.iter().any(|v| v.rule_id == "chain-conflict"),
        "H5: BEGIN ATOMIC DELETE column dependency must block DROP COLUMN"
    );
    let mut s_h5_c = AnalysisState::new(base_cache.clone());
    let v_h5_c = engine
        .analyze(
            "CREATE TABLE public.items (id int, price int);
             CREATE PROCEDURE public.ins_p() LANGUAGE sql BEGIN ATOMIC INSERT INTO public.items (price) VALUES (1); END;
             ALTER TABLE public.items DROP COLUMN price;",
            &mut s_h5_c,
        )
        .unwrap();
    assert!(
        v_h5_c.iter().any(|v| v.rule_id == "chain-conflict"),
        "H5: BEGIN ATOMIC INSERT column dependency must block DROP COLUMN"
    );

    // Routine GUCs and ANALYZE boolean options
    let mut s_h6 = AnalysisState::new(base_cache.clone());
    let v_h6_ok = engine
        .analyze(
            "CREATE FUNCTION public.f_guc() RETURNS int LANGUAGE sql
             SET work_mem = '64kB'
             SET maintenance_work_mem = '512kB'
             SET jit = 'yes'
             SET row_security = 't'
             AS $$ SELECT 1 $$;",
            &mut s_h6,
        )
        .unwrap();
    assert!(
        !v_h6_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "H6: valid work_mem=64kB, PG18 maintenance_work_mem=512kB, and boolean yes/t GUCs must succeed"
    );
    let v_m4_bad = engine
        .analyze(
            "ALTER FUNCTION public.f_guc() SET default_transaction_isolation = 'bogus';",
            &mut s_h6,
        )
        .unwrap();
    assert!(
        v_m4_bad.iter().any(|v| v.rule_id == "chain-conflict"),
        "invalid default_transaction_isolation must conflict"
    );
    let v_m3_bad = engine
        .analyze("ANALYZE (SKIP_LOCKED '1') public.st_txt;", &mut s_cr)
        .unwrap();
    assert!(
        v_m3_bad.iter().any(|v| v.rule_id == "chain-conflict"),
        "quoted '1' in ANALYZE boolean option must conflict"
    );

    // #09: SELECT t.* in BEGIN ATOMIC routine records dependencies on every column of t
    let mut s_star = AnalysisState::new(base_cache.clone());
    let v_star = engine
        .analyze(
            "CREATE TABLE public.t_star (a int, b int);
             CREATE FUNCTION public.f_star() RETURNS SETOF public.t_star LANGUAGE sql
             BEGIN ATOMIC SELECT t_star.* FROM public.t_star; END;
             ALTER TABLE public.t_star DROP COLUMN b;",
            &mut s_star,
        )
        .unwrap();
    assert!(
        v_star.iter().any(|v| v.rule_id == "chain-conflict"),
        "SELECT t_star.* in BEGIN ATOMIC routine must block dropping column b"
    );

    // #10: Implicit cast (smallint -> integer) is not binary-coercible for CREATE CAST WITH FUNCTION
    let mut s_cast_coercible = AnalysisState::new(base_cache.clone());
    let v_cast_coercible = engine
        .analyze(
            "CREATE FUNCTION public.f_int_uuid(integer) RETURNS uuid LANGUAGE sql AS $$ SELECT NULL::uuid $$;
             CREATE CAST (smallint AS uuid) WITH FUNCTION public.f_int_uuid(integer);",
            &mut s_cast_coercible,
        )
        .unwrap();
    assert!(
        v_cast_coercible
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("binary-coercible")),
        "smallint is not binary-coercible to integer in CREATE CAST WITH FUNCTION"
    );

    // #19 & #20: ALTER TYPE ... ALTER ATTRIBUTE TYPE checks routine dependents and updates inherited children
    let mut s_typed_inh = AnalysisState::new(base_cache.clone());
    let v_typed_inh = engine
        .analyze(
            "CREATE TYPE public.item_t AS (a int);
             CREATE TABLE public.p_typed OF public.item_t;
             CREATE TABLE public.c_typed () INHERITS (public.p_typed);
             CREATE VIEW public.v_child AS SELECT a FROM public.c_typed;
             ALTER TYPE public.item_t ALTER ATTRIBUTE a TYPE bigint CASCADE;",
            &mut s_typed_inh,
        )
        .unwrap();
    assert!(
        v_typed_inh.iter().any(|v| v.rule_id == "chain-conflict"
            && v.reason
                .contains("cannot alter type of a column used by a view or rule")),
        "view on child of typed table must block ALTER TYPE ... ALTER ATTRIBUTE TYPE"
    );

    // #21: Separate scalar type public.\"_x\" must not be confused with array public.x[]
    let mut s_ux = AnalysisState::new(base_cache.clone());
    let v_ux = engine
        .analyze(
            "CREATE TYPE public.x AS ENUM ('a');
             CREATE TYPE public.\"_x\" AS ENUM ('b');
             CREATE TABLE public.t_ux (c public.\"_x\");
             DROP TYPE public.x;",
            &mut s_ux,
        )
        .unwrap();
    assert!(
        !v_ux.iter().any(|v| v.rule_id == "chain-conflict"),
        "scalar type public.\"_x\" must not block DROP TYPE public.x"
    );

    // #38, #39, #40, #41, #42, #43, #46, #47, #57: Routine & statistics options and body checks
    let mut s_valid_pg = AnalysisState::new(base_cache.clone());
    let v_valid_pg = engine
        .analyze(
            "CREATE TABLE public.t_ret (a int, b boolean, j json);
             CREATE FUNCTION public.f_out_pos(OUT res bigint, IN n integer) RETURNS bigint
                 LANGUAGE sql AS $$ SELECT $1::bigint $$;
             CREATE FUNCTION public.f_multi_ret() RETURNS boolean
                 LANGUAGE sql AS $$ SELECT 1; INSERT INTO public.t_ret(b) VALUES (true) RETURNING b; $$;
             CREATE FUNCTION public.f_ret_name() RETURNS name
                 LANGUAGE sql AS $$ SELECT 123 $$;
             DROP FUNCTION IF EXISTS pg_catalog.abs();
             CREATE AGGREGATE public.agg_msspace0(int) (SFUNC = int4pl, STYPE = int, MSSPACE = 0);
             CREATE STATISTICS public.s_1d_json ON ((a::text::json)) FROM public.t_ret;
             ANALYZE (BUFFER_USAGE_LIMIT '0x100') public.t_ret;",
            &mut s_valid_pg,
        )
        .unwrap();
    assert!(
        !v_valid_pg.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected 0 chain-conflict violations on valid PG statements, got: {v_valid_pg:?}"
    );

    let mut s_dup_cost = AnalysisState::new(base_cache.clone());
    let err_dup_cost = engine
        .analyze(
            "CREATE FUNCTION public.f_dup_cost() RETURNS int LANGUAGE sql COST 10 COST 20 AS $$ SELECT 1 $$;",
            &mut s_dup_cost,
        )
        .unwrap_err();
    assert!(
        err_dup_cost
            .iter()
            .any(|e| e.contains("conflicting or redundant options"))
    );

    let mut s_bad_wm = AnalysisState::new(base_cache.clone());
    let v_bad_work_mem = engine
        .analyze(
            "CREATE FUNCTION public.f_wm() RETURNS int LANGUAGE sql SET work_mem = 'bogus' AS $$ SELECT 1 $$;",
            &mut s_bad_wm,
        )
        .unwrap();
    assert!(
        v_bad_work_mem
            .iter()
            .any(|v| v.rule_id == "chain-conflict"
                && v.reason.contains("invalid value for parameter")),
        "invalid work_mem in function SET must conflict"
    );
}

#[test]
fn alter_column_type_validates_generated_statistics_index_and_check_expressions() {
    use safe_migrate::_internal::analysis::state::Confidence;
    use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
    use safe_migrate::_internal::model::function::{FunctionState, RoutineKind};
    use safe_migrate::_internal::model::relation::{
        ColumnAction, ExtendedStatisticsState, Persistence, RelationKind, RelationState,
    };
    use safe_migrate::api::Config;

    let engine = setup_engine();
    let mut base_cache = synced_cache();
    base_cache.pg_version_num = Some(180_000);

    // 1a. ALTER COLUMN TYPE on a column used by a generated column
    let mut s_gen = AnalysisState::new(base_cache.clone());
    let v_gen = engine
        .analyze(
            "CREATE TABLE public.t_gen (a int, b int GENERATED ALWAYS AS (a + 1) STORED);
             ALTER TABLE public.t_gen ALTER COLUMN a TYPE bigint;",
            &mut s_gen,
        )
        .unwrap();
    assert_eq!(s_gen.local.confidence, Confidence::Exact);
    assert!(
        v_gen.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("cannot alter type of a column used by a generated column")
        }),
        "ALTER COLUMN TYPE on column used by generated column must conflict: {v_gen:?}"
    );

    // 1b. ALTER COLUMN TYPE with function in statistics expression (in-migration)
    let mut s_stat = AnalysisState::new(base_cache.clone());
    let v_stat = engine
        .analyze(
            "CREATE FUNCTION public.fz(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             CREATE TABLE public.t_stat (a int, b int);
             CREATE STATISTICS public.s_stat ON (public.fz(a)), b FROM public.t_stat;
             ALTER TABLE public.t_stat ALTER COLUMN a TYPE bigint;",
            &mut s_stat,
        )
        .unwrap();
    assert_eq!(s_stat.local.confidence, Confidence::Exact);
    assert!(
        v_stat.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("function public.fz(bigint) does not exist")
        }),
        "ALTER COLUMN TYPE breaking statistics expression function must conflict: {v_stat:?}"
    );

    // 1b (baseline). ALTER COLUMN TYPE with baseline synced statistics expression
    let mut baseline_stat_cache = base_cache.clone();
    baseline_stat_cache.functions.insert(
        object_id("public", "fz(integer)"),
        FunctionState::with_inputs(
            object_id("public", "fz(integer)"),
            RoutineKind::Function,
            vec!["integer".to_string()],
        ),
    );
    let mut t_bstat = RelationState::new(
        object_id("public", "t_bstat"),
        object_id("", "postgres"),
        0,
        Some(0),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    t_bstat.apply_column_action(&ColumnAction::Add {
        name: "a".into(),
        data_type: Some("integer".into()),
        not_null: false,
        default: None,
    });
    t_bstat.apply_column_action(&ColumnAction::Add {
        name: "b".into(),
        data_type: Some("integer".into()),
        not_null: false,
        default: None,
    });
    t_bstat.extended_statistics.insert(
        object_id("public", "s_bstat"),
        ExtendedStatisticsState {
            id: object_id("public", "s_bstat"),
            columns: vec!["b".to_string()],
            kinds: vec![],
            expressions: Some("fz(a)".to_string()),
            owner: Some(object_id("", "postgres")),
            target: None,
        },
    );
    baseline_stat_cache
        .relations
        .insert(object_id("public", "t_bstat"), t_bstat);
    let mut s_bstat = AnalysisState::new(baseline_stat_cache);
    let v_bstat = engine
        .analyze(
            "ALTER TABLE public.t_bstat ALTER COLUMN a TYPE bigint;",
            &mut s_bstat,
        )
        .unwrap();
    assert_eq!(s_bstat.local.confidence, Confidence::Exact);
    assert!(
        v_bstat.iter().any(|v| {
            v.rule_id == "chain-conflict" && v.reason.contains("function fz(bigint) does not exist")
        }),
        "ALTER COLUMN TYPE breaking baseline statistics expression function must conflict: {v_bstat:?}"
    );

    // 1c. ALTER COLUMN TYPE with function in index expression
    let mut s_idx = AnalysisState::new(base_cache.clone());
    let v_idx = engine
        .analyze(
            "CREATE FUNCTION public.fz(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             CREATE TABLE public.t_idx (a int);
             CREATE INDEX idx_fz ON public.t_idx (public.fz(a));
             ALTER TABLE public.t_idx ALTER COLUMN a TYPE bigint;",
            &mut s_idx,
        )
        .unwrap();
    assert_eq!(s_idx.local.confidence, Confidence::Exact);
    assert!(
        v_idx.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("function public.fz(bigint) does not exist")
        }),
        "ALTER COLUMN TYPE breaking index expression function must conflict: {v_idx:?}"
    );

    // 1d. ALTER COLUMN TYPE with function in partial-index predicate
    let mut s_pred = AnalysisState::new(base_cache.clone());
    let v_pred = engine
        .analyze(
            "CREATE FUNCTION public.fz(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             CREATE TABLE public.t_pred (a int);
             CREATE INDEX idx_pred ON public.t_pred (a) WHERE public.fz(a) > 0;
             ALTER TABLE public.t_pred ALTER COLUMN a TYPE bigint;",
            &mut s_pred,
        )
        .unwrap();
    assert_eq!(s_pred.local.confidence, Confidence::Exact);
    assert!(
        v_pred.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("function public.fz(bigint) does not exist")
        }),
        "ALTER COLUMN TYPE breaking partial-index predicate function must conflict: {v_pred:?}"
    );

    // 1e. ALTER COLUMN TYPE with function in CHECK constraint (conflict on bigint, allowed on smallint via implicit coercion)
    let mut s_chk = AnalysisState::new(base_cache.clone());
    let v_chk = engine
        .analyze(
            "CREATE FUNCTION public.fz(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             CREATE TABLE public.t_chk (a int CHECK (public.fz(a) > 0));
             ALTER TABLE public.t_chk ALTER COLUMN a TYPE bigint;",
            &mut s_chk,
        )
        .unwrap();
    assert_eq!(s_chk.local.confidence, Confidence::Exact);
    assert!(
        v_chk.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("function public.fz(bigint) does not exist")
        }),
        "ALTER COLUMN TYPE breaking CHECK constraint function must conflict: {v_chk:?}"
    );

    let mut s_chk_ok = AnalysisState::new(base_cache.clone());
    let v_chk_ok = engine
        .analyze(
            "CREATE FUNCTION public.fz(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             CREATE TABLE public.t_chk_ok (a int CHECK (public.fz(a) > 0));
             ALTER TABLE public.t_chk_ok ALTER COLUMN a TYPE smallint;",
            &mut s_chk_ok,
        )
        .unwrap();
    assert_eq!(s_chk_ok.local.confidence, Confidence::Exact);
    assert!(
        !v_chk_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER COLUMN TYPE to implicitly coercible smallint must succeed: {v_chk_ok:?}"
    );

    // 2. ANALYZE ONLY t rejected on PG 14/15/16/17, accepted on PG 18
    for pg_ver in [140_000, 150_000, 160_000, 170_000] {
        let mut c = base_cache.clone();
        c.pg_version_num = Some(pg_ver);
        let eng = SafeMigrateEngine::new(Config {
            assume_pg_version: Some(pg_ver),
            ..Config::default()
        });
        let mut s = AnalysisState::new(c);
        let v = eng
            .analyze(
                "CREATE TABLE public.t_an (a int);
                 ANALYZE ONLY public.t_an;",
                &mut s,
            )
            .unwrap();
        assert_eq!(s.local.confidence, Confidence::Exact);
        assert!(
            v.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.reason
                        .contains("ANALYZE ONLY requires PostgreSQL 18 or later")
            }),
            "ANALYZE ONLY must conflict on PG {pg_ver}: {v:?}"
        );
    }
    let mut s_an18 = AnalysisState::new(base_cache.clone());
    let v_an18 = engine
        .analyze(
            "CREATE TABLE public.t_an (a int);
             ANALYZE ONLY public.t_an;",
            &mut s_an18,
        )
        .unwrap();
    assert_eq!(s_an18.local.confidence, Confidence::Exact);
    assert!(
        !v_an18.iter().any(|v| v.rule_id == "chain-conflict"),
        "ANALYZE ONLY must succeed on PG 18: {v_an18:?}"
    );

    // 3. Unnamed CREATE STATISTICS ON a, b FROM t rejected on PG 14/15, accepted on PG 16/17/18
    for pg_ver in [140_000, 150_000] {
        let mut c = base_cache.clone();
        c.pg_version_num = Some(pg_ver);
        let eng = SafeMigrateEngine::new(Config {
            assume_pg_version: Some(pg_ver),
            ..Config::default()
        });
        let mut s = AnalysisState::new(c);
        let v = eng
            .analyze(
                "CREATE TABLE public.t_us (a int, b int);
                 CREATE STATISTICS ON a, b FROM public.t_us;",
                &mut s,
            )
            .unwrap();
        assert_eq!(s.local.confidence, Confidence::Exact);
        assert!(
            v.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.reason.contains(
                        "CREATE STATISTICS without a name requires PostgreSQL 16 or later",
                    )
            }),
            "Unnamed CREATE STATISTICS must conflict on PG {pg_ver}: {v:?}"
        );
    }
    for pg_ver in [160_000, 170_000, 180_000] {
        let mut c = base_cache.clone();
        c.pg_version_num = Some(pg_ver);
        let eng = SafeMigrateEngine::new(Config {
            assume_pg_version: Some(pg_ver),
            ..Config::default()
        });
        let mut s = AnalysisState::new(c);
        let v = eng
            .analyze(
                "CREATE TABLE public.t_us (a int, b int);
                 CREATE STATISTICS ON a, b FROM public.t_us;",
                &mut s,
            )
            .unwrap();
        assert_eq!(s.local.confidence, Confidence::Exact);
        assert!(
            !v.iter().any(|v| v.rule_id == "chain-conflict"),
            "Unnamed CREATE STATISTICS must succeed on PG {pg_ver}: {v:?}"
        );
    }
}

#[test]
fn routine_keyword_gucs_temp_buffers_rounding_and_atomic_dml_column_edges() {
    use safe_migrate::_internal::analysis::state::Confidence;
    use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
    use safe_migrate::api::Config;

    let engine = setup_engine();
    let mut base_cache = synced_cache();
    base_cache.pg_version_num = Some(180_000);
    base_cache.metadata.source_role = Some("postgres".to_string());
    let postgres_id = object_id("", "postgres");
    base_cache.roles.insert(
        postgres_id.clone(),
        RoleState {
            id: postgres_id,
            can_login: true,
            is_superuser: true,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    let state_18 = || AnalysisState::new(base_cache.clone());

    // NEW-H1: SQL keyword values in routine SET and SET search_path (off, serializable, data, role)
    let mut s_h1 = state_18();
    let v_h1 = engine
        .analyze(
            "CREATE FUNCTION public.f_kw_gucs() RETURNS int LANGUAGE sql
                 SET jit = off
                 SET row_security = off
                 SET check_function_bodies = off
                 SET default_transaction_isolation = serializable
                 AS 'SELECT 1';
             ALTER FUNCTION public.f_kw_gucs() SET jit = off;
             CREATE SCHEMA data;
             CREATE TABLE data.t (a int);
             SET search_path = data;
             ALTER TABLE t ADD COLUMN b int;
             CREATE SCHEMA role;
             CREATE TABLE role.r (a int);
             SET search_path = role;
             ALTER TABLE r ADD COLUMN b int;",
            &mut s_h1,
        )
        .unwrap();
    assert_eq!(s_h1.local.confidence, Confidence::Exact);
    assert!(
        !v_h1.iter().any(|v| v.rule_id == "chain-conflict"),
        "NEW-H1: keyword GUC values and keyword schema names in search_path must succeed: {v_h1:?}"
    );

    // NEW-H2: temp_buffers rounds to nearest 8kB block (796kB..804kB valid, 795kB invalid)
    let mut s_h2_ok = state_18();
    let v_h2_ok = engine
        .analyze(
            "CREATE FUNCTION public.f_tb1() RETURNS int LANGUAGE sql SET temp_buffers = '796kB' AS 'SELECT 1';
             CREATE FUNCTION public.f_tb2() RETURNS int LANGUAGE sql SET temp_buffers = '801kB' AS 'SELECT 1';
             CREATE FUNCTION public.f_tb3() RETURNS int LANGUAGE sql SET temp_buffers = '804kB' AS 'SELECT 1';",
            &mut s_h2_ok,
        )
        .unwrap();
    assert_eq!(s_h2_ok.local.confidence, Confidence::Exact);
    assert!(
        !v_h2_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "NEW-H2: temp_buffers values rounding to >= 100 8kB blocks must succeed: {v_h2_ok:?}"
    );
    let mut s_h2_bad = state_18();
    let v_h2_bad = engine
        .analyze(
            "CREATE FUNCTION public.f_tb_bad() RETURNS int LANGUAGE sql SET temp_buffers = '795kB' AS 'SELECT 1';",
            &mut s_h2_bad,
        )
        .unwrap();
    assert_eq!(s_h2_bad.local.confidence, Confidence::Exact);
    assert!(
        v_h2_bad.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("invalid value for parameter \"temp_buffers\"")
        }),
        "NEW-H2: temp_buffers = '795kB' (99 blocks) must conflict: {v_h2_bad:?}"
    );

    // NEW-H3: client_min_messages = 'info', log_min_messages, datestyle, timezone, and role
    let mut s_h3_ok = state_18();
    let v_h3_ok = engine
        .analyze(
            "CREATE FUNCTION public.f_h3_ok() RETURNS int LANGUAGE sql
                 SET client_min_messages = 'info'
                 SET datestyle = 'ISO, MDY'
                 SET timezone = 'UTC+5'
                 SET timezone = '+05:30'
                 SET timezone = 'Japan'
                 SET timezone = 'Zulu'
                 AS 'SELECT 1';",
            &mut s_h3_ok,
        )
        .unwrap();
    assert_eq!(s_h3_ok.local.confidence, Confidence::Exact);
    assert!(
        !v_h3_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "NEW-H3: valid client_min_messages, datestyle, and timezone values must succeed: {v_h3_ok:?}"
    );
    for (bad_sql, expected_sub) in [
        (
            "CREATE FUNCTION public.f_bad1() RETURNS int LANGUAGE sql SET log_min_messages = 'backend:warning' AS 'SELECT 1';",
            "invalid value for parameter \"log_min_messages\"",
        ),
        (
            "CREATE FUNCTION public.f_bad2() RETURNS int LANGUAGE sql SET log_min_messages = 'warning,error' AS 'SELECT 1';",
            "invalid value for parameter \"log_min_messages\"",
        ),
        (
            "CREATE FUNCTION public.f_bad3() RETURNS int LANGUAGE sql SET datestyle = 'ISO, German' AS 'SELECT 1';",
            "invalid value for parameter \"datestyle\"",
        ),
        (
            "CREATE FUNCTION public.f_bad4() RETURNS int LANGUAGE sql SET datestyle = 'ISO, MDY, DMY' AS 'SELECT 1';",
            "invalid value for parameter \"datestyle\"",
        ),
        (
            "CREATE FUNCTION public.f_bad5() RETURNS int LANGUAGE sql SET timezone = 'edt' AS 'SELECT 1';",
            "invalid value for parameter \"timezone\"",
        ),
        (
            "CREATE FUNCTION public.f_bad6() RETURNS int LANGUAGE sql SET timezone = 'ist' AS 'SELECT 1';",
            "invalid value for parameter \"timezone\"",
        ),
        (
            "CREATE FUNCTION public.f_bad7() RETURNS int LANGUAGE sql SET role = 'no_such_role_xyz' AS 'SELECT 1';",
            "role \"no_such_role_xyz\" does not exist",
        ),
    ] {
        let mut s = state_18();
        let v = engine.analyze(bad_sql, &mut s).unwrap();
        assert_eq!(s.local.confidence, Confidence::Exact);
        assert!(
            v.iter()
                .any(|v| v.rule_id == "chain-conflict" && v.reason.contains(expected_sub)),
            "NEW-H3: expected conflict '{expected_sub}' on `{bad_sql}`, got: {v:?}"
        );
    }

    // NEW-H4: CREATE CAST ... WITH FUNCTION pg_catalog.<fn> return-type, arg-type, and SRF validation
    for (bad_cast_sql, expected_sub) in [
        (
            "CREATE TYPE public.d1 AS (b int); CREATE CAST (integer AS public.d1) WITH FUNCTION pg_catalog.abs(integer);",
            "return data type of cast function must match or be binary-coercible to target data type",
        ),
        (
            "CREATE TYPE public.d1 AS (b int); CREATE CAST (integer AS public.d1) WITH FUNCTION pg_catalog.lower(integer);",
            "function 'pg_catalog.lower(integer)' does not exist",
        ),
        (
            "CREATE TYPE public.d1 AS (b int); CREATE CAST (text AS public.d1) WITH FUNCTION pg_catalog.lower(text);",
            "return data type of cast function must match or be binary-coercible to target data type",
        ),
        (
            "CREATE TYPE public.d1 AS (b int); CREATE CAST (integer AS public.d1) WITH FUNCTION pg_catalog.generate_series(integer, integer);",
            "cast function must not return a set",
        ),
    ] {
        let mut s = state_18();
        let v = engine.analyze(bad_cast_sql, &mut s).unwrap();
        assert_eq!(s.local.confidence, Confidence::Exact);
        assert!(
            v.iter()
                .any(|v| v.rule_id == "chain-conflict" && v.reason.contains(expected_sub)),
            "NEW-H4: expected conflict '{expected_sub}' on `{bad_cast_sql}`, got: {v:?}"
        );
    }

    // BEGIN ATOMIC DML column dependencies
    for dml_conflict_sql in [
        "CREATE TABLE public.t (id int, a int); CREATE TABLE public.u (id int, x int); CREATE FUNCTION public.f() RETURNS void LANGUAGE sql BEGIN ATOMIC UPDATE public.t SET a = x FROM public.u WHERE t.id = u.id; END; ALTER TABLE public.u DROP COLUMN x;",
        "CREATE TABLE public.t (id int); CREATE TABLE public.u (id int, flag boolean); CREATE FUNCTION public.f() RETURNS void LANGUAGE sql BEGIN ATOMIC DELETE FROM public.t USING public.u WHERE t.id = u.id AND flag; END; ALTER TABLE public.u DROP COLUMN flag;",
        "CREATE TABLE public.t (a int, b int); CREATE FUNCTION public.f() RETURNS int LANGUAGE sql BEGIN ATOMIC INSERT INTO public.t (a) VALUES (1) RETURNING b; END; ALTER TABLE public.t DROP COLUMN b;",
        "CREATE TABLE public.t (a int UNIQUE, c int, d int, e int); CREATE FUNCTION public.f() RETURNS void LANGUAGE sql BEGIN ATOMIC INSERT INTO public.t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET c = EXCLUDED.a + t.d WHERE t.e > 0; END; ALTER TABLE public.t DROP COLUMN d;",
        "CREATE TABLE public.t (id int, a int); CREATE TABLE public.u (id int, x int); CREATE FUNCTION public.f() RETURNS void LANGUAGE sql BEGIN ATOMIC MERGE INTO public.t USING public.u ON t.id = u.id WHEN MATCHED THEN UPDATE SET a = u.x; END; ALTER TABLE public.u DROP COLUMN x;",
    ] {
        let mut s = state_18();
        let v = engine.analyze(dml_conflict_sql, &mut s).unwrap();
        assert_eq!(s.local.confidence, Confidence::Exact);
        assert!(
            v.iter().any(
                |v| v.rule_id == "chain-conflict" && v.reason.contains("has dependent objects")
            ),
            "NEW-H5: expected dependent column conflict on `{dml_conflict_sql}`, got: {v:?}"
        );
    }
    let mut s_m3 = state_18();
    let v_m3 = engine
        .analyze(
            "CREATE TABLE public.t (a int, b int);
             CREATE FUNCTION public.f() RETURNS void LANGUAGE sql BEGIN ATOMIC INSERT INTO public.t VALUES (1); END;
             ALTER TABLE public.t DROP COLUMN b;",
            &mut s_m3,
        )
        .unwrap();
    assert_eq!(s_m3.local.confidence, Confidence::Exact);
    assert!(
        !v_m3.iter().any(|v| v.rule_id == "chain-conflict"),
        "INSERT INTO t VALUES (1) must not record dependency on unassigned column b: {v_m3:?}"
    );

    // Routine-level SET check_function_bodies = 'off'
    let mut s_m1 = state_18();
    let v_m1 = engine
        .analyze(
            "CREATE FUNCTION public.f_cfb_off() RETURNS int LANGUAGE sql
                 SET check_function_bodies = 'off'
                 AS 'SELECT * FROM public.missing_tbl';",
            &mut s_m1,
        )
        .unwrap();
    assert_eq!(s_m1.local.confidence, Confidence::Exact);
    assert!(
        !v_m1.iter().any(|v| v.rule_id == "chain-conflict"),
        "routine-level SET check_function_bodies = 'off' must suppress body validation: {v_m1:?}"
    );

    // Memory GUC quoted underscores, 0o/0b radices, and PG 14-15 unquoted numeric underscores
    for bad_mem_sql in [
        "CREATE FUNCTION public.f1() RETURNS int LANGUAGE sql SET work_mem = '1_024kB' AS 'SELECT 1';",
        "CREATE FUNCTION public.f2() RETURNS int LANGUAGE sql SET work_mem = '0o1000' AS 'SELECT 1';",
        "CREATE FUNCTION public.f3() RETURNS int LANGUAGE sql SET work_mem = '0b1000000' AS 'SELECT 1';",
    ] {
        let mut s = state_18();
        let v = engine.analyze(bad_mem_sql, &mut s).unwrap();
        assert_eq!(s.local.confidence, Confidence::Exact);
        assert!(
            v.iter().any(|v| {
                v.rule_id == "chain-conflict"
                    && v.reason
                        .contains("invalid value for parameter \"work_mem\"")
            }),
            "expected conflict on `{bad_mem_sql}`, got: {v:?}"
        );
    }
    let mut cache_pg15 = base_cache.clone();
    cache_pg15.pg_version_num = Some(150_000);
    let eng_pg15 = SafeMigrateEngine::new(Config {
        assume_pg_version: Some(150_000),
        ..Config::default()
    });
    let mut s_m2_15 = AnalysisState::with_baseline(cache_pg15, true);
    let v_m2_15 = eng_pg15
        .analyze(
            "CREATE FUNCTION public.f_us15() RETURNS int LANGUAGE sql SET work_mem = 1_024 AS 'SELECT 1';",
            &mut s_m2_15,
        )
        .unwrap();
    assert_eq!(s_m2_15.local.confidence, Confidence::Exact);
    assert!(
        v_m2_15.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("invalid value for parameter \"work_mem\"")
        }),
        "unquoted 1_024 must conflict on PG 15: {v_m2_15:?}"
    );

    // No "\0ambiguous" leak in missing-idempotency
    let mut s_m4 = state_18();
    let v_m4 = engine
        .analyze(
            "CREATE FUNCTION public.ov() RETURNS int LANGUAGE sql AS 'SELECT 1';
             CREATE FUNCTION public.ov(int) RETURNS int LANGUAGE sql AS 'SELECT $1';
             DROP ROUTINE public.ov;",
            &mut s_m4,
        )
        .unwrap();
    let idem = v_m4
        .iter()
        .find(|v| v.rule_id == "missing-idempotency" && v.reason.contains("DROP ROUTINE"))
        .expect("missing-idempotency violation");
    assert_eq!(idem.object_name, "public.ov");
    assert_eq!(idem.reason, "DROP ROUTINE public.ov without IF EXISTS");
}
