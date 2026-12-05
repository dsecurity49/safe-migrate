use super::*;

#[test]
fn view_reloptions_are_modelled_rather_than_ignored() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    let v = engine
        .analyze(
            "CREATE TABLE base_v (id int);
                 CREATE VIEW v AS SELECT id FROM base_v;
                 ALTER VIEW v SET (security_barrier = true);",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "a recognised option must apply cleanly: {v:?}"
    );
    assert_eq!(
        state.local.confidence,
        safe_migrate::_internal::analysis::state::Confidence::Exact
    );

    let relation = state
        .get_relation(&object_id("public", "v"))
        .expect("view must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.table_options.get("security_barrier") == Some(&"true".to_string())),
        "the option must be stored: {relation:?}"
    );
}

#[test]
fn view_reloption_rejected_by_version_is_a_conflict() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(140_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    // security_invoker arrived in PostgreSQL 15.
    let v = engine
        .analyze(
            "CREATE TABLE base_v (id int);
                 CREATE VIEW v AS SELECT id FROM base_v;
                 ALTER VIEW v SET (security_invoker = true);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.reason.contains("unrecognized parameter")),
        "PG14 must reject security_invoker: {v:?}"
    );
}

#[test]
fn unknown_view_reloption_taints_without_claiming_an_error() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    let v = engine
        .analyze(
            "CREATE TABLE base_v (id int);
                 CREATE VIEW v AS SELECT id FROM base_v;
                 ALTER VIEW v SET (some_future_option = 1);",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "an unplaceable name must not be reported as an error: {v:?}"
    );
    assert_eq!(
        state.local.confidence,
        safe_migrate::_internal::analysis::state::Confidence::Tainted
    );
}

#[test]
fn view_check_option_requires_an_auto_updatable_query() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_co (id int);
                 CREATE VIEW updatable AS SELECT id FROM base_co WITH CHECK OPTION;
                 CREATE VIEW aggregated AS SELECT count(*) FROM base_co WITH CHECK OPTION;
                 CREATE VIEW filtered AS SELECT DISTINCT id FROM base_co WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(
        reasons.len(),
        2,
        "only the aggregate and distinct views conflict: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| reason.contains("automatically updatable views")),
        "the refusal names the check option: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("aggregate functions")),
        "the aggregate view reports its reason: {reasons:?}"
    );

    let relation = state
        .get_relation(&object_id("public", "updatable"))
        .expect("view must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
        "an updatable view records its verdict: {relation:?}"
    );
}

#[test]
fn aggregate_only_call_forms_reject_a_scalar_shadow() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_forms (a int, b int);
             CREATE FUNCTION public.sum(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1';
             CREATE FUNCTION public.count() RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1';
             SET search_path = public, pg_catalog;
             CREATE VIEW distinct_form AS SELECT a, sum(DISTINCT b) AS s FROM base_forms WITH CHECK OPTION;
             CREATE VIEW filter_form AS SELECT a, sum(b) FILTER (WHERE b > 0) AS s FROM base_forms WITH CHECK OPTION;
             CREATE VIEW order_form AS SELECT a, sum(b ORDER BY b) AS s FROM base_forms WITH CHECK OPTION;
             CREATE VIEW within_form AS SELECT a, sum(b) WITHIN GROUP (ORDER BY b) AS s FROM base_forms WITH CHECK OPTION;
             CREATE VIEW star_form AS SELECT a, count(*) AS n FROM base_forms;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 5, "{reasons:?}");
    assert_eq!(
        reasons
            .iter()
            .filter(|reason| reason.contains("is not an aggregate function"))
            .count(),
        4,
        "the non-WITHIN forms reject the scalar shadow: {reasons:?}"
    );
    assert!(
        reasons.iter().any(|reason| reason
            == &"Migration chain conflict: function sum(int) WITHIN GROUP (ORDER BY int) does not exist"),
        "WITHIN GROUP has no matching sum overload: {reasons:?}"
    );
    for name in [
        "distinct_form",
        "filter_form",
        "order_form",
        "within_form",
        "star_form",
    ] {
        assert!(
            state.get_relation(&object_id("public", name)).is_none(),
            "{name} must not be created"
        );
    }
}

#[test]
fn ordered_set_aggregates_use_their_within_group_signatures() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_ordered (a int, b int);
             SET search_path = public, pg_catalog;
             CREATE VIEW ordered_cont AS SELECT a, percentile_cont(0.5::float8) WITHIN GROUP (ORDER BY b) AS p FROM base_ordered WITH CHECK OPTION;
             CREATE VIEW ordered_mode AS SELECT a, mode() WITHIN GROUP (ORDER BY b) AS m FROM base_ordered WITH CHECK OPTION;
             CREATE VIEW ordered_rank AS SELECT a, rank(1::int) WITHIN GROUP (ORDER BY b) AS r FROM base_ordered WITH CHECK OPTION;
             CREATE VIEW ordered_wrong AS SELECT a, percentile_cont(0.5::double precision) WITHIN GROUP (ORDER BY b::text) AS p FROM base_ordered WITH CHECK OPTION;
             CREATE VIEW ordered_missing AS SELECT a, percentile_cont(0.5::double precision) AS p FROM base_ordered WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 5, "{reasons:?}");
    assert_eq!(
        reasons
            .iter()
            .filter(|reason| reason.contains("aggregate functions"))
            .count(),
        3,
        "the three valid ordered-set calls stay aggregates: {reasons:?}"
    );
    assert!(
        reasons.iter().any(|reason| reason.contains(
            "function percentile_cont(double precision) WITHIN GROUP (ORDER BY text) does not exist"
        )),
        "the ordered argument type is checked: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason
                .contains("function percentile_cont(double precision) does not exist")),
        "an ordered-set aggregate needs WITHIN GROUP: {reasons:?}"
    );
    for name in [
        "ordered_cont",
        "ordered_mode",
        "ordered_rank",
        "ordered_wrong",
        "ordered_missing",
    ] {
        assert!(
            state.get_relation(&object_id("public", name)).is_none(),
            "{name} must not be created"
        );
    }
}

#[test]
fn a_local_ordered_set_aggregate_resolves_within_group() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_local_ordered (a int, b double precision);
             CREATE FUNCTION public.local_transition(double precision, double precision)
                 RETURNS double precision LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             CREATE AGGREGATE public.percentile_cont(double precision ORDER BY double precision) (
                 SFUNC = local_transition,
                 STYPE = double precision,
                 FINALFUNC = local_transition
             );
             SET search_path = public, pg_catalog;
             CREATE VIEW local_ordered AS
                 SELECT a, percentile_cont(0.5::double precision) WITHIN GROUP (ORDER BY b) AS p
                 FROM base_local_ordered WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(
        reasons[0].contains("aggregate functions"),
        "the local ordered-set aggregate resolves the WITHIN GROUP call: {reasons:?}"
    );
    assert!(
        state
            .get_relation(&object_id("public", "local_ordered"))
            .is_none(),
        "the view must be refused for using an aggregate"
    );
}

#[test]
fn a_scalar_overload_cannot_take_a_within_group_call() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_ordered_shadow (a int, b int);
             CREATE FUNCTION public.percentile_cont(double precision) RETURNS double precision LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             SET search_path = public, pg_catalog;
             CREATE VIEW ordered_scalar_shadow AS SELECT a, percentile_cont(0.5::double precision) WITHIN GROUP (ORDER BY b) AS p FROM base_ordered_shadow WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(
        reasons[0].contains("aggregate functions"),
        "the ordered-set aggregate still wins: {reasons:?}"
    );
    assert!(
        state
            .get_relation(&object_id("public", "ordered_scalar_shadow"))
            .is_none(),
        "the view must be refused"
    );
}

#[test]
fn domain_arguments_use_their_base_type() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE DOMAIN d AS int;
             CREATE DOMAIN d2 AS d;
             CREATE TABLE base_domain (a int, b d2);
             CREATE FUNCTION public.sum(text) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             SET search_path = public, pg_catalog;
             CREATE VIEW domain_aggregate AS SELECT a, sum(b) AS s FROM base_domain WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(
        reasons[0].contains("aggregate functions"),
        "the domain resolves to int, so the built-in aggregate wins: {reasons:?}"
    );
}

#[test]
fn an_exact_domain_overload_shadows_the_built_in_aggregate() {
    let engine = setup_engine();
    let mut state = setup_state();

    // PostgreSQL checks exact input identities before reducing domains, so the
    // domain overload wins even though `sum(integer)` is an exact base match.
    let v = engine
        .analyze(
            "CREATE DOMAIN public.amount AS int;
             CREATE TABLE base_domain_exact (a int, b public.amount);
             CREATE FUNCTION public.sum(public.amount) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1';
             SET search_path = public, pg_catalog;
             CREATE VIEW domain_exact AS SELECT a, sum(b) AS s FROM base_domain_exact WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the exact domain overload is scalar: {v:?}"
    );
    let relation = state
        .get_relation(&object_id("public", "domain_exact"))
        .expect("view must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
        "the scalar call leaves the view updatable: {relation:?}"
    );
}

#[test]
fn local_container_types_leave_unmatched_aggregates_uncertain() {
    let engine = setup_engine();
    let mut state = setup_state();

    // A user-defined implicit cast can make these calls valid, and the synced
    // cast catalogue does not include casts outside pg_catalog.
    let v = engine
        .analyze(
            "CREATE TYPE public.mood AS ENUM ('low', 'high');
             CREATE TYPE public.pair AS (x int);
             CREATE TYPE public.floatrange AS RANGE (subtype = float8);
             CREATE TABLE base_container (a int, e public.mood, c public.pair, r public.floatrange);
             SET search_path = public, pg_catalog;
             CREATE VIEW enum_sum AS SELECT a, sum(e) AS s FROM base_container WITH CHECK OPTION;
             CREATE VIEW composite_sum AS SELECT a, sum(c) AS s FROM base_container WITH CHECK OPTION;
             CREATE VIEW range_sum AS SELECT a, sum(r) AS s FROM base_container WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the local container types leave the calls uncertain: {v:?}"
    );
    for name in ["enum_sum", "composite_sum", "range_sum"] {
        let relation = state
            .get_relation(&object_id("public", name))
            .unwrap_or_else(|| panic!("{name} must exist"));
        assert!(
            matches!(relation, RelationOverlay::Present(r)
                    if r.view_updatability == ViewUpdatability::Unknown),
            "{name} leaves updatability unknown: {relation:?}"
        );
    }
}

#[test]
fn a_user_base_type_argument_leaves_the_aggregate_uncertain() {
    let engine = setup_engine();
    let mut state = setup_state();

    // User-defined casts are not in the synced pg_catalog cast catalogue, so
    // an unmatched user base type cannot be rejected as a missing function.
    let v = engine
        .analyze(
            "CREATE TYPE public.custom (INPUT = int4in, OUTPUT = int4out);
             CREATE TABLE base_custom (a int, b public.custom);
             SET search_path = public, pg_catalog;
             CREATE VIEW custom_sum AS SELECT a, sum(b) AS s FROM base_custom WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the user base type leaves the call uncertain: {v:?}"
    );
    let relation = state
        .get_relation(&object_id("public", "custom_sum"))
        .expect("view must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Unknown),
        "the unresolved aggregate leaves updatability unknown: {relation:?}"
    );
}

#[test]
fn a_preferred_coercion_wins_a_tied_aggregate_candidate() {
    let engine = setup_engine();
    let mut state = setup_state();

    // Both candidates accept `int` by implicit cast. `float8` is the preferred
    // numeric type, so the scalar overload wins over the numeric aggregate.
    let v = engine
        .analyze(
            "CREATE TABLE base_preferred (a int, b int);
             CREATE FUNCTION public.bool_and(float8) RETURNS float8 LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             CREATE AGGREGATE public.bool_and(numeric) (SFUNC = numeric_add, STYPE = numeric);
             SET search_path = public, pg_catalog;
             CREATE VIEW preferred_scalar AS SELECT a, bool_and(b) AS s FROM base_preferred WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the preferred scalar overload is not an aggregate: {v:?}"
    );
    let relation = state
        .get_relation(&object_id("public", "preferred_scalar"))
        .expect("view must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
        "the scalar call leaves the view updatable: {relation:?}"
    );
}

#[test]
fn the_candidate_with_more_exact_arguments_wins() {
    let engine = setup_engine();
    let mut state = setup_state();

    // After reducing the domain to `int`, the scalar candidate has one exact
    // argument and the aggregate candidate has none. PostgreSQL keeps the
    // scalar, so the check option is accepted.
    let v = engine
        .analyze(
            "CREATE DOMAIN public.amount_exact AS int;
             CREATE TABLE base_exact_count (a int, b public.amount_exact, c int);
             CREATE FUNCTION public.add3(bigint, bigint, bigint) RETURNS bigint LANGUAGE sql IMMUTABLE AS 'SELECT $1 + $2 + $3';
             CREATE FUNCTION public.string_agg(int, bigint) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT ''x''';
             CREATE AGGREGATE public.string_agg(bigint, bigint) (SFUNC = public.add3, STYPE = bigint);
             SET search_path = public, pg_catalog;
             CREATE VIEW exact_count AS SELECT a, string_agg(b, c) AS s FROM base_exact_count WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the scalar candidate has more exact arguments: {v:?}"
    );
    let relation = state
        .get_relation(&object_id("public", "exact_count"))
        .expect("view must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
        "the scalar call leaves the view updatable: {relation:?}"
    );
}

#[test]
fn composite_field_types_come_from_the_composite_column() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TYPE pair_text AS (x int, y text);
             CREATE TABLE base_composite (a int, y int, p pair_text);
             CREATE FUNCTION public.sum(text) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             SET search_path = public, pg_catalog;
             CREATE VIEW composite_text AS SELECT a, sum((p).y) AS s FROM base_composite WITH CHECK OPTION;
             CREATE TYPE pair_int AS (x int, y int);
             CREATE TABLE base_composite_int (a int, y text, p pair_int);
             CREATE VIEW composite_int AS SELECT a, sum((p).y) AS s FROM base_composite_int WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(
        reasons.len(),
        1,
        "only the integer field is an aggregate: {reasons:?}"
    );
    assert!(
        reasons[0].contains("aggregate functions"),
        "the integer composite field selects the built-in sum: {reasons:?}"
    );
}

#[test]
fn a_composite_field_of_an_inner_column_stays_local() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TYPE pair_inner AS (x int, y int);
             CREATE TABLE base_inner_field (a int, y int);
             CREATE TABLE other_inner_field (id int, p pair_inner);
             CREATE VIEW inner_field AS SELECT a, (SELECT sum(((o.p).y)::int) FROM other_inner_field AS o WHERE o.id = base_inner_field.a) AS s FROM base_inner_field WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the inner composite field is not an outer column: {v:?}"
    );
    let relation = state
        .get_relation(&object_id("public", "inner_field"))
        .expect("view must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
        "the local nested aggregate leaves the view updatable: {relation:?}"
    );
}

#[test]
fn correlated_outer_aggregates_conflict_but_local_nested_aggregates_do_not() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_correlated (a int, b int);
             CREATE TABLE other_correlated (id int, amount int);
             CREATE VIEW outer_aggregate AS SELECT a, (SELECT sum(t.b)) AS s FROM base_correlated AS t WITH CHECK OPTION;
             CREATE VIEW local_aggregate AS SELECT a, (SELECT sum(o.amount) FROM other_correlated AS o WHERE o.id = t.a) AS s FROM base_correlated AS t WITH CHECK OPTION;
             CREATE VIEW correlated_where AS SELECT a, (SELECT sum(t.b) FROM other_correlated AS o WHERE o.id = t.a) AS s FROM base_correlated AS t WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert!(
        reasons
            .iter()
            .all(|reason| reason.contains("aggregate functions")),
        "the two outer-column aggregates refuse the check option: {reasons:?}"
    );
    assert!(
        state
            .get_relation(&object_id("public", "local_aggregate"))
            .is_some(),
        "the local subquery aggregate leaves the view updatable"
    );
}

#[test]
fn correlated_aggregate_arguments_are_found_through_expressions_and_scopes() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_outer_expr (a int, b int);
             CREATE TABLE other_outer_expr (id int, amount int);
             CREATE VIEW unqualified_no_from AS SELECT a, (SELECT sum(b)) AS s FROM base_outer_expr WITH CHECK OPTION;
             CREATE VIEW unqualified_inner_from AS SELECT a, (SELECT sum(b) FROM other_outer_expr WHERE other_outer_expr.id = base_outer_expr.a) AS s FROM base_outer_expr WITH CHECK OPTION;
             CREATE VIEW qualified_expression AS SELECT a, (SELECT sum(base_outer_expr.b + 1)) AS s FROM base_outer_expr WITH CHECK OPTION;
             CREATE VIEW qualified_cast AS SELECT a, (SELECT sum(base_outer_expr.b::int)) AS s FROM base_outer_expr WITH CHECK OPTION;
             CREATE VIEW explicit_expression AS SELECT a, (SELECT pg_catalog.sum(base_outer_expr.b + 1)) AS s FROM base_outer_expr WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 5, "{reasons:?}");
    assert!(
        reasons
            .iter()
            .all(|reason| reason.contains("aggregate functions")),
        "every outer reference is an aggregate at the view level: {reasons:?}"
    );
}

#[test]
fn an_unqualified_inner_column_keeps_a_nested_aggregate_local() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_inner_scope (a int, b int);
             CREATE TABLE other_inner_scope (id int, b int);
             CREATE VIEW local_unqualified AS SELECT a, (SELECT sum(b) FROM other_inner_scope WHERE other_inner_scope.id = base_inner_scope.a) AS s FROM base_inner_scope WITH CHECK OPTION;
             CREATE VIEW local_explicit AS SELECT a, (SELECT pg_catalog.sum(b) FROM other_inner_scope WHERE other_inner_scope.id = base_inner_scope.a) AS s FROM base_inner_scope WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the inner column resolves locally: {v:?}"
    );
    for name in ["local_unqualified", "local_explicit"] {
        let relation = state
            .get_relation(&object_id("public", name))
            .unwrap_or_else(|| panic!("{name} must exist"));
        assert!(
            matches!(relation, RelationOverlay::Present(r)
                    if r.view_updatability == ViewUpdatability::Updatable),
            "the local nested aggregate leaves {name} updatable: {relation:?}"
        );
    }
}

#[test]
fn definite_refusal_survives_aggregate_uncertainty() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE public.base_uncertain (b int);
             CREATE FUNCTION public.sum(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1';
             SET search_path = \"$user\", public, pg_catalog;
             CREATE VIEW public.view_uncertain AS SELECT sum(b) AS s FROM public.base_uncertain WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(
        reasons[0].contains("no updatable columns"),
        "the refusal survives the unresolved search path: {reasons:?}"
    );
}

#[test]
fn a_shadowing_routine_decides_whether_an_aggregate_name_conflicts() {
    let engine = setup_engine();
    let mut state = setup_state();

    // Before the shadowing routine exists, `sum(b)` is the built-in
    // aggregate. After `SET search_path = public, pg_catalog`, `public.sum`
    // precedes `pg_catalog`, so the same call is scalar and PostgreSQL
    // accepts the check option.
    let v = engine
        .analyze(
            "CREATE TABLE base_shadow (a int, b int);
                 CREATE VIEW aggregated AS SELECT a, sum(b) AS s FROM base_shadow WITH CHECK OPTION;
                 CREATE FUNCTION public.sum(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1';
                 SET search_path = public, pg_catalog;
                 CREATE VIEW shadowed AS SELECT a, sum(b) AS s FROM base_shadow WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(
        reasons.len(),
        1,
        "only the unshadowed aggregate view conflicts: {reasons:?}"
    );
    assert!(
        reasons[0].contains("aggregate functions"),
        "the conflict is the aggregate refusal: {reasons:?}"
    );

    let shadowed = state
        .get_relation(&object_id("public", "shadowed"))
        .expect("view must exist");
    assert!(
        matches!(shadowed, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
        "the shadowed call is scalar, so the view is updatable: {shadowed:?}"
    );
}

#[test]
fn variadic_scalar_overloads_shadow_built_in_aggregates() {
    let engine = setup_engine();
    let mut state = setup_state();

    // `public.sum(VARIADIC int[])` takes either scalar elements or an explicit
    // `VARIADIC` array. Both calls are scalar, so PostgreSQL accepts the check
    // option instead of refusing the view as an aggregate.
    let v = engine
        .analyze(
            "CREATE TABLE base_variadic (a int, b int);
             CREATE FUNCTION public.sum(VARIADIC int[]) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1';
             SET search_path = public, pg_catalog;
             CREATE VIEW variadic_scalar AS SELECT a, sum(b) AS s FROM base_variadic WITH CHECK OPTION;
             CREATE VIEW variadic_array AS SELECT a, sum(VARIADIC NULL::int[]) AS s FROM base_variadic WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the variadic scalar overload is not an aggregate: {v:?}"
    );
    for name in ["variadic_scalar", "variadic_array"] {
        let relation = state
            .get_relation(&object_id("public", name))
            .unwrap_or_else(|| panic!("{name} must exist"));
        assert!(
            matches!(relation, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
            "{name} is scalar and updatable: {relation:?}"
        );
    }
}

#[test]
fn the_built_in_aggregate_beats_a_same_signature_routine_searched_after_it() {
    let engine = setup_engine();
    let mut state = setup_state();

    // The default path searches `pg_catalog` first, so `public.sum(bigint)`
    // does not shadow the built-in aggregate: `sum(b)` is an aggregate and
    // the check option is refused. Naming `public` first reverses it.
    let v = engine
            .analyze(
                "CREATE TABLE base_builtin (a int, b bigint);
                 CREATE FUNCTION public.sum(bigint) RETURNS bigint LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 CREATE VIEW built_in AS SELECT a, sum(b) AS s FROM base_builtin WITH CHECK OPTION;
                 SET search_path = public, pg_catalog;
                 CREATE VIEW shadowed_builtin AS SELECT a, sum(b) AS s FROM base_builtin WITH CHECK OPTION;",
                &mut state,
            )
            .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(
        reasons.len(),
        1,
        "only the catalog-first call is the built-in aggregate: {reasons:?}"
    );
    assert!(
        reasons[0].contains("aggregate functions"),
        "the conflict is the aggregate refusal: {reasons:?}"
    );

    let shadowed = state
        .get_relation(&object_id("public", "shadowed_builtin"))
        .expect("the routine-first view must exist");
    assert!(
        matches!(shadowed, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
        "naming public first makes the call scalar: {shadowed:?}"
    );
}

#[test]
fn an_unresolved_path_entry_ahead_taints_a_shadowing_aggregate() {
    let engine = setup_engine();
    let mut state = setup_state();

    // `$user` names a schema the model cannot see, so it could hold a `sum`
    // that shadows the user aggregate in `public`; the call is unsettled.
    let v = engine
            .analyze(
                "CREATE TABLE base_unresolved (a int, b int);
                 CREATE AGGREGATE public.sum(integer) (SFUNC = int4pl, STYPE = integer, INITCOND = '0');
                 SET search_path = \"$user\", public, pg_catalog;
                 CREATE VIEW haunted AS SELECT a, sum(b) AS s FROM base_unresolved WITH CHECK OPTION;",
                &mut state,
            )
            .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "an unresolved schema ahead must not yield a definite conflict: {v:?}"
    );
    assert_eq!(
        state.local.confidence,
        Confidence::Tainted,
        "the shadowed call leaves the verdict unsettled"
    );
}

#[test]
fn an_unresolved_path_entry_ahead_taints_the_built_in_aggregate() {
    let engine = setup_engine();
    let mut state = setup_state();

    // `public.sum(text)` does not match `b`, so the built-in aggregate is the
    // fallback; an unresolved entry ahead of `pg_catalog` could shadow it.
    let v = engine
            .analyze(
                "CREATE TABLE base_unresolved_builtin (a int, b int);
                 CREATE FUNCTION public.sum(text) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 SET search_path = \"$user\", public, pg_catalog;
                 CREATE VIEW haunted_builtin AS SELECT a, sum(b) AS s FROM base_unresolved_builtin WITH CHECK OPTION;",
                &mut state,
            )
            .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "an unresolved schema ahead of the catalog taints the call: {v:?}"
    );
    assert_eq!(
        state.local.confidence,
        Confidence::Tainted,
        "the built-in aggregate cannot be claimed"
    );
}

#[test]
fn an_unresolved_path_entry_behind_the_shadow_keeps_the_verdict() {
    let engine = setup_engine();
    let mut state = setup_state();

    // The matching scalar is searched before the unresolved entry, so
    // nothing it cannot see can shadow the call and the verdict stays firm.
    let v = engine
        .analyze(
            "CREATE TABLE base_behind (a int, b int);
                 CREATE FUNCTION public.sum(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1';
                 SET search_path = public, \"$user\", pg_catalog;
                 CREATE VIEW settled AS SELECT a, sum(b) AS s FROM base_behind WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();

    let settled = state
        .get_relation(&object_id("public", "settled"))
        .expect("view must exist");
    assert!(
        matches!(settled, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
        "the scalar shadow precedes the unresolved entry: {settled:?}"
    );
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the settled scalar view conflicts with nothing: {v:?}"
    );
}

#[test]
fn a_narrowing_overload_is_not_an_implicit_cast() {
    let engine = setup_engine();
    let mut state = setup_state();

    // `int -> smallint` narrows and is not implicit, so `public.sum(smallint)`
    // cannot take `sum(b)` and the built-in aggregate is refused.
    let v = engine
            .analyze(
                "CREATE TABLE base_narrow (a int, b int);
                 CREATE FUNCTION public.sum(smallint) RETURNS smallint LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 SET search_path = public, pg_catalog;
                 CREATE VIEW narrowed AS SELECT a, sum(b) AS s FROM base_narrow WITH CHECK OPTION;",
                &mut state,
            )
            .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(
        reasons.len(),
        1,
        "the narrowing overload cannot shadow the aggregate: {reasons:?}"
    );
    assert!(
        reasons[0].contains("aggregate functions"),
        "the conflict is the aggregate refusal: {reasons:?}"
    );
}

#[test]
fn a_cross_category_implicit_cast_shadows_the_built_in_aggregate() {
    let engine = setup_engine();
    let mut state = setup_state();

    // `text -> regclass` is implicit even though the categories differ, so
    // `public.sum(regclass)` can take `sum(c)` and the call is not a
    // definite aggregate.
    let v = engine
            .analyze(
                "CREATE TABLE base_cross (a int, c text);
                 CREATE FUNCTION public.sum(regclass) RETURNS regclass LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 SET search_path = public, pg_catalog;
                 CREATE VIEW crossed AS SELECT a, sum(c) AS s FROM base_cross WITH CHECK OPTION;",
                &mut state,
            )
            .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "a cross-category implicit cast must not be refused: {v:?}"
    );
    assert_eq!(state.local.confidence, Confidence::Tainted);
}

#[test]
fn only_a_matching_overload_shadows_a_built_in_aggregate() {
    let engine = setup_engine();
    let mut state = setup_state();

    // `public.sum(text)` is searched before `pg_catalog`, but `b` is `int`,
    // so the overload does not match and `sum(b)` is still the built-in
    // aggregate. An identical-signature overload does match, so there the
    // call is scalar and PostgreSQL accepts the view.
    let v = engine
            .analyze(
                "CREATE TABLE base_overload (a int, b int);
                 CREATE FUNCTION public.sum(text) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 SET search_path = public, pg_catalog;
                 CREATE VIEW mismatched AS SELECT a, sum(b) AS s FROM base_overload WITH CHECK OPTION;
                 CREATE FUNCTION public.sum(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1';
                 CREATE VIEW matched AS SELECT a, sum(b) AS s FROM base_overload WITH CHECK OPTION;",
                &mut state,
            )
            .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(
        reasons.len(),
        1,
        "only the mismatched overload leaves the aggregate in place: {reasons:?}"
    );
    assert!(
        reasons[0].contains("aggregate functions"),
        "the conflict is the aggregate refusal: {reasons:?}"
    );

    let matched = state
        .get_relation(&object_id("public", "matched"))
        .expect("view must exist");
    assert!(
        matches!(matched, RelationOverlay::Present(r)
                if r.view_updatability == ViewUpdatability::Updatable),
        "the matching overload is scalar, so the view is updatable: {matched:?}"
    );
    let mismatched_view = object_id("public", "mismatched");
    assert!(
        state.get_relation(&mismatched_view).is_none(),
        "the rejected CREATE VIEW leaves no relation behind"
    );
}

#[test]
fn altering_a_view_check_option_requires_an_auto_updatable_query() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_ac (id int);
                 CREATE VIEW bad AS SELECT DISTINCT id FROM base_ac;
                 ALTER VIEW bad SET (security_barrier = true);
                 ALTER VIEW bad SET (check_option = cascaded);
                 CREATE VIEW good AS SELECT id FROM base_ac;
                 ALTER TABLE good SET (check_option = local);",
            &mut state,
        )
        .unwrap();

    let reasons: Vec<&str> = v
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(
        reasons.len(),
        1,
        "only the check_option SET conflicts: {reasons:?}"
    );
    assert!(
        reasons[0].contains("automatically updatable views"),
        "the refusal names the check option: {reasons:?}"
    );
}

#[test]
fn an_unplaced_view_call_taints_rather_than_conflicting() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE TABLE base_call (x int);
                 CREATE VIEW maybe AS SELECT upper('x') FROM base_call WITH CHECK OPTION;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "an unclassified call must not be claimed as a conflict: {v:?}"
    );
    assert_eq!(state.local.confidence, Confidence::Tainted);
}

#[test]
fn security_definer_is_not_a_view_reloption_on_any_version() {
    use crate::_internal::analysis::mutations::ReloptionTarget;
    use crate::_internal::analysis::state::PgVersion;
    use crate::_internal::model::reloption::{ReloptionNamespace, ReloptionOutcome, evaluate};

    // It is a routine attribute. PostgreSQL 15 added security_invoker
    // beside security_barrier rather than replacing anything.
    for version in [140_000, 150_000, 160_000, 170_000, 180_000] {
        assert_eq!(
            evaluate(
                "security_definer",
                ReloptionNamespace::Main,
                Some("true"),
                ReloptionTarget::View,
                PgVersion::Observed(version)
            ),
            ReloptionOutcome::Unrecognized {
                name: "security_definer".to_string()
            },
            "PG {version} must not accept security_definer"
        );
    }
}

#[test]
fn reloption_values_are_checked_against_their_domain() {
    use crate::_internal::analysis::mutations::ReloptionTarget;
    use crate::_internal::analysis::state::PgVersion;
    use crate::_internal::model::reloption::{
        ReloptionNamespace, ReloptionOutcome, evaluate, parses_as_bool,
    };

    let version = PgVersion::Observed(180_000);
    let view = ReloptionTarget::View;
    let bad = |name: &'static str, value: &str| {
        matches!(
            evaluate(name, ReloptionNamespace::Main, Some(value), view, version),
            ReloptionOutcome::BadValue { .. }
        )
    };
    // parse_bool takes a unique prefix, so these all hold.
    for value in ["true", "t", "tr", "yes", "y", "on", "1", "TRUE", "of"] {
        assert!(parses_as_bool(value), "{value} should parse as a bool");
    }
    // A bare `o` is ambiguous between on and off, which PostgreSQL
    // rejects, and a numeric spelling must be exactly `1` or `0`.
    for value in ["o", "maybe", "2", "01", "truex", ""] {
        assert!(!parses_as_bool(value), "{value} should not parse");
    }
    assert!(bad("security_barrier", "banana"));
    assert!(bad("security_barrier", "o"));
    // An enum is compared whole, never by prefix.
    assert!(bad("check_option", "casc"));
    assert!(bad("check_option", "banana"));
    assert!(!bad("check_option", "cascaded"));
    assert_eq!(
        evaluate(
            "check_option",
            ReloptionNamespace::Main,
            Some("LOCAL"),
            view,
            version
        ),
        ReloptionOutcome::Accepted
    );

    let heap = ReloptionTarget::MaterializedView;
    assert_eq!(
        evaluate(
            "fillfactor",
            ReloptionNamespace::Main,
            Some("100"),
            heap,
            version
        ),
        ReloptionOutcome::Accepted
    );
    assert!(matches!(
        evaluate(
            "fillfactor",
            ReloptionNamespace::Main,
            Some("5"),
            heap,
            version
        ),
        ReloptionOutcome::BadValue { .. }
    ));
    assert!(matches!(
        evaluate(
            "fillfactor",
            ReloptionNamespace::Main,
            Some("banana"),
            heap,
            version
        ),
        ReloptionOutcome::BadValue { .. }
    ));
}

#[test]
fn materialized_view_uses_the_heap_options_and_views_do_not() {
    use crate::_internal::analysis::mutations::ReloptionTarget;
    use crate::_internal::analysis::state::PgVersion;
    use crate::_internal::model::reloption::{ReloptionNamespace, ReloptionOutcome, evaluate};

    let version = PgVersion::Observed(180_000);
    assert_eq!(
        evaluate(
            "fillfactor",
            ReloptionNamespace::Main,
            Some("70"),
            ReloptionTarget::MaterializedView,
            version
        ),
        ReloptionOutcome::Accepted
    );
    assert_eq!(
        evaluate(
            "fillfactor",
            ReloptionNamespace::Main,
            Some("70"),
            ReloptionTarget::View,
            version
        ),
        ReloptionOutcome::Unrecognized {
            name: "fillfactor".to_string()
        },
        "a view has no storage, so it cannot set fillfactor"
    );
    for view_only in ["security_barrier", "check_option"] {
        assert_eq!(
            evaluate(
                view_only,
                ReloptionNamespace::Main,
                Some("true"),
                ReloptionTarget::MaterializedView,
                version
            ),
            ReloptionOutcome::Unrecognized {
                name: view_only.to_string()
            },
            "{view_only} is a view option and must not reach a materialized view"
        );
    }
}

#[test]
fn an_empty_option_value_is_not_an_absent_one() {
    let analyze = |sql: &str| {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        cache.pg_version_num = Some(180_000);
        let mut state = AnalysisState::new(cache);
        state.baseline_available = true;
        engine.analyze(sql, &mut state).unwrap()
    };

    // A bare option reads as `true` and is accepted; an explicitly empty
    // value is a value the boolean domain refuses, shown without its quotes.
    let bare = analyze(
        "CREATE TABLE base (id int);
             ALTER TABLE base SET (autovacuum_enabled);",
    );
    assert!(
        !bare.iter().any(|v| v.rule_id == "chain-conflict"),
        "a bare option reads as true: {bare:?}"
    );

    let empty = analyze(
        "CREATE TABLE base (id int);
             ALTER TABLE base SET (autovacuum_enabled = '');",
    );
    let reasons: Vec<&str> = empty
        .iter()
        .filter(|v| v.rule_id == "chain-conflict")
        .map(|v| v.reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 1, "the empty value is refused: {reasons:?}");
    assert!(
        reasons[0].contains("invalid value for parameter \"autovacuum_enabled\":")
            && !reasons[0].contains("''"),
        "the empty value is shown as empty, not as its quotes: {reasons:?}"
    );

    let reset = analyze(
        "CREATE TABLE base (id int);
             ALTER TABLE base RESET (fillfactor = '');",
    );
    assert!(
        reset
            .iter()
            .any(|v| v.reason.contains("RESET must not include values")),
        "a RESET carrying the empty value is refused: {reset:?}"
    );
}

#[test]
fn create_materialized_view_validates_the_toast_namespace() {
    let analyze = |sql: &str| {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        cache.pg_version_num = Some(180_000);
        let mut state = AnalysisState::new(cache);
        state.baseline_available = true;
        engine.analyze(sql, &mut state).unwrap()
    };

    // The matview itself takes `fillfactor`, but its TOAST table does not.
    let rejected = analyze(
        "CREATE TABLE base (id int);
             CREATE MATERIALIZED VIEW mv WITH (toast.fillfactor = 70) AS SELECT id FROM base;",
    );
    assert!(
        rejected
            .iter()
            .any(|v| v.reason.contains("unrecognized parameter")),
        "a TOAST name the toast table does not take must be rejected: {rejected:?}"
    );

    let accepted = analyze(
            "CREATE TABLE base (id int);
             CREATE MATERIALIZED VIEW mv WITH (toast.autovacuum_enabled = false) AS SELECT id FROM base;",
        );
    assert!(
        !accepted
            .iter()
            .any(|v| v.reason.contains("unrecognized parameter")),
        "a real TOAST option must be accepted: {accepted:?}"
    );
}

#[test]
fn a_toast_option_on_a_view_is_ignored_like_postgresql() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    // A view has no storage, so PostgreSQL drops `toast.` options instead
    // of validating them.
    let v = engine
        .analyze(
            "CREATE TABLE base (id int);
                 CREATE VIEW v AS SELECT id FROM base;
                 ALTER VIEW v SET (toast.fillfactor = 70);",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "a view silently ignores toast options: {v:?}"
    );
    assert_eq!(state.local.confidence, Confidence::Exact);
}

#[test]
fn alter_materialized_view_toast_option_depends_on_the_toast_table() {
    let analyze = |has_toast: bool| {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        cache.pg_version_num = Some(180_000);
        let mut mv = RelationState::new(
            object_id("public", "mv"),
            ObjectId::new("public", "postgres"),
            0,
            None,
            RelationKind::MaterializedView,
            Persistence::Permanent,
            0,
        );
        mv.has_toast_table = Some(has_toast);
        cache.insert_baseline(object_id("public", "mv"), mv);
        let mut state = AnalysisState::new(cache);
        state.baseline_available = true;
        engine
            .analyze(
                "ALTER MATERIALIZED VIEW mv SET (toast.fillfactor = 70);",
                &mut state,
            )
            .unwrap()
    };

    let with_toast = analyze(true);
    assert!(
        with_toast
            .iter()
            .any(|v| v.reason.contains("unrecognized parameter")),
        "a toast table rejects a name it does not take: {with_toast:?}"
    );
    let without_toast = analyze(false);
    assert!(
        !without_toast
            .iter()
            .any(|v| v.reason.contains("unrecognized parameter")),
        "no toast table means the option is dropped, not checked: {without_toast:?}"
    );
}

#[test]
fn a_set_option_without_a_value_means_true() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    // A boolean option takes the implied `true`; an integer option then
    // rejects it the way the server does.
    engine
        .analyze(
            "CREATE TABLE base_set (id int);
                 ALTER TABLE base_set SET (autovacuum_enabled);",
            &mut state,
        )
        .unwrap();
    let relation = state
        .get_relation(&object_id("public", "base_set"))
        .expect("table must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.table_options.get("autovacuum_enabled") == Some(&"true".to_string())),
        "a name alone means true: {relation:?}"
    );

    let v = engine
        .analyze("ALTER TABLE base_set SET (fillfactor);", &mut state)
        .unwrap();
    assert!(
        v.iter().any(|v| v
            .reason
            .contains("invalid value for parameter \"fillfactor\"")),
        "an implied true is not an integer: {v:?}"
    );
}

#[test]
fn a_reset_option_must_not_carry_a_value() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;
    engine
        .analyze(
            "CREATE TABLE base_reset (id int);
                 CREATE VIEW view_reset AS SELECT id FROM base_reset;",
            &mut state,
        )
        .unwrap();

    for sql in [
        "ALTER TABLE base_reset RESET (fillfactor = 70);",
        "ALTER TABLE base_reset ALTER COLUMN id RESET (n_distinct = 1);",
        "ALTER VIEW view_reset RESET (security_barrier = true);",
    ] {
        let v = engine.analyze(sql, &mut state).unwrap();
        assert!(
            v.iter()
                .any(|v| v.reason.contains("RESET must not include values")),
            "{sql} must be rejected: {v:?}"
        );
    }

    // A name alone, even one PostgreSQL does not know, is accepted.
    let v = engine
        .analyze("ALTER VIEW view_reset RESET (not_an_option);", &mut state)
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "RESET checks no name: {v:?}"
    );
}
