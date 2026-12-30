use super::*;

#[test]
fn replacing_a_view_replaces_its_dependency_edges() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE first (id int); CREATE TABLE second (id int); CREATE VIEW v AS SELECT * FROM first; CREATE OR REPLACE VIEW v AS SELECT * FROM second;",
                &mut state,
            )
            .unwrap();

    let dependencies: Vec<_> = state
        .local
        .graph
        .edges()
        .iter()
        .filter(|edge| {
            matches!(
                edge.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::ViewDependency { .. }
            ) && edge.dependent == object_id("public", "v")
        })
        .map(|edge| edge.referenced.clone())
        .collect();
    assert_eq!(dependencies, vec![object_id("public", "second")]);
}

#[test]
fn replacing_a_view_preserves_relation_metadata() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE base (id int); CREATE VIEW v AS SELECT * FROM base; CREATE FUNCTION notify_view() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$; CREATE TRIGGER v_insert INSTEAD OF INSERT ON v FOR EACH ROW EXECUTE FUNCTION notify_view(); GRANT SELECT ON v TO app_user; CREATE OR REPLACE VIEW v AS SELECT id FROM base;",
                &mut state,
            )
            .unwrap();

    let Some(RelationOverlay::Present(view)) = state.local.relations.get(&object_id("public", "v"))
    else {
        panic!("view should remain present");
    };
    assert!(view.triggers.contains("v_insert"));
    assert!(
        view.privileges
            .grants
            .contains_key(&ObjectId::new("", "app_user"))
    );
}

#[test]
fn dropping_a_view_honors_restrict_and_cascade_dependencies() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE source (id int); CREATE VIEW base_view AS SELECT * FROM source; CREATE VIEW dependent_view AS SELECT * FROM base_view;",
                &mut state,
            )
            .unwrap();
    let restricted = engine.analyze("DROP VIEW base_view;", &mut state).unwrap();
    assert!(
        restricted
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict")
    );
    assert!(state.relation_is_present(&object_id("public", "base_view")));
    assert!(state.relation_is_present(&object_id("public", "dependent_view")));

    engine
        .analyze("DROP VIEW base_view CASCADE;", &mut state)
        .unwrap();
    assert!(!state.relation_is_present(&object_id("public", "base_view")));
    assert!(!state.relation_is_present(&object_id("public", "dependent_view")));
}

#[test]
fn views_using_sequence_functions_do_not_treat_function_names_as_relations() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
            .analyze(
                "CREATE SEQUENCE source_seq; CREATE VIEW sequence_view AS SELECT nextval('source_seq'::regclass);",
                &mut state,
            )
            .unwrap();

    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict"),
        "sequence-backed view should be accepted: {violations:?}"
    );
}

#[test]
fn cached_view_rewrite_self_edge_is_ignored_but_real_dependency_is_kept() {
    let view_id = object_id("public", "v");
    let table_id = object_id("public", "t");
    let mut cache = synced_cache();

    for (id, kind) in [
        (view_id.clone(), RelationKind::View),
        (table_id.clone(), RelationKind::Table),
    ] {
        cache.insert_baseline(
            id.clone(),
            RelationState::new(
                id,
                object_id("public", "owner"),
                0,
                None,
                kind,
                Persistence::Permanent,
                0,
            ),
        );
    }

    let dependency = |referenced: &ObjectId| ViewDependencyCache {
        dependent: view_id.clone(),
        referenced: referenced.clone(),
        referenced_column: None,
    };
    cache.dependencies.push(dependency(&view_id));
    cache.dependencies.push(dependency(&table_id));

    let state = crate::_internal::analysis::state::AnalysisState::new(cache);
    assert!(!state.local.graph.edges().iter().any(|edge| {
        matches!(edge.kind, DependencyKind::ViewDependency { .. })
            && edge.dependent == view_id
            && edge.referenced == view_id
    }));
    assert!(state.local.graph.edges().iter().any(|edge| {
        matches!(edge.kind, DependencyKind::ViewDependency { .. })
            && edge.dependent == view_id
            && edge.referenced == table_id
    }));
}

#[test]
fn cached_view_column_dependencies_allow_dropping_an_unreferenced_column() {
    let table_id = object_id("public", "t");
    let view_id = object_id("public", "v");
    let mut cache = synced_cache();
    let mut table = RelationState::new(
        table_id.clone(),
        object_id("public", "owner"),
        0,
        None,
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    for name in ["id", "unused"] {
        table.apply_column_action(&ColumnAction::Add {
            name: name.to_string(),
            data_type: Some("integer".to_string()),
            not_null: false,
            default: None,
        });
    }
    cache.insert_baseline(table_id.clone(), table);
    cache.insert_baseline(
        view_id.clone(),
        RelationState::new(
            view_id.clone(),
            object_id("public", "owner"),
            0,
            None,
            RelationKind::View,
            Persistence::Permanent,
            0,
        ),
    );
    cache.dependencies.push(ViewDependencyCache {
        dependent: view_id.clone(),
        referenced: table_id.clone(),
        referenced_column: Some("id".to_string()),
    });

    let engine = setup_engine();
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache.clone());
    let findings = engine
        .analyze("ALTER TABLE t DROP COLUMN unused;", &mut state)
        .unwrap();

    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "unrelated column drop must not conflict: {findings:?}"
    );
    assert_eq!(
        state.local.confidence,
        Confidence::Exact,
        "unexpected evidence: {:?}",
        state.evidence()
    );
    assert!(
        state
            .get_relation(&table_id)
            .is_some_and(|relation| match relation {
                RelationOverlay::Present(table) => !table.has_column("unused"),
                RelationOverlay::Dropped => false,
            })
    );
    let mut blocked_state = crate::_internal::analysis::state::AnalysisState::new(cache.clone());
    let findings = engine
        .analyze("ALTER TABLE t DROP COLUMN id;", &mut blocked_state)
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict")
    );

    let mut cascade_state = crate::_internal::analysis::state::AnalysisState::new(cache);
    let findings = engine
        .analyze("ALTER TABLE t DROP COLUMN id CASCADE;", &mut cascade_state)
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict")
    );
    assert!(matches!(
        cascade_state.get_relation(&view_id),
        Some(RelationOverlay::Dropped)
    ));
}

fn view_column_dependency_cache() -> (
    safe_migrate::_internal::db::cache::DbCache,
    ObjectId,
    ObjectId,
) {
    let table_id = object_id("public", "orders");
    let view_id = object_id("public", "orders_view");
    let mut cache = synced_cache();
    let mut table = RelationState::new(
        table_id.clone(),
        object_id("public", "owner"),
        0,
        Some(10),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    for name in ["id", "customer_id"] {
        table.apply_column_action(&ColumnAction::Add {
            name: name.to_string(),
            data_type: Some("integer".to_string()),
            not_null: false,
            default: None,
        });
    }
    cache.insert_baseline(table_id.clone(), table);
    cache.insert_baseline(
        view_id.clone(),
        RelationState::new(
            view_id.clone(),
            object_id("public", "owner"),
            0,
            None,
            RelationKind::View,
            Persistence::Permanent,
            0,
        ),
    );
    cache.dependencies.push(ViewDependencyCache {
        dependent: view_id.clone(),
        referenced: table_id.clone(),
        referenced_column: Some("customer_id".to_string()),
    });
    (cache, table_id, view_id)
}

fn cached_view_column(
    state: &AnalysisState,
    view_id: &ObjectId,
    table_id: &ObjectId,
) -> Option<Option<String>> {
    state
        .local
        .graph
        .edges()
        .iter()
        .find_map(|edge| match &edge.kind {
            DependencyKind::ViewDependency {
                referenced_column, ..
            } if edge.dependent == *view_id && edge.referenced == *table_id => {
                Some(referenced_column.clone())
            }
            _ => None,
        })
}

#[test]
fn cached_view_column_dependency_follows_column_rename() {
    let (cache, table_id, view_id) = view_column_dependency_cache();
    let engine = setup_engine();

    let mut state = AnalysisState::new(cache.clone());
    engine
        .analyze(
            "ALTER TABLE orders RENAME COLUMN customer_id TO account_id;",
            &mut state,
        )
        .unwrap();
    assert_eq!(
        cached_view_column(&state, &view_id, &table_id),
        Some(Some("account_id".to_string()))
    );

    let findings = engine
        .analyze("ALTER TABLE orders DROP COLUMN account_id;", &mut state)
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "the renamed column is still referenced by the view: {findings:?}"
    );
    assert!(state.relation_is_present(&view_id));

    let mut cascade_state = AnalysisState::new(cache);
    engine
        .analyze(
            "ALTER TABLE orders RENAME COLUMN customer_id TO account_id;",
            &mut cascade_state,
        )
        .unwrap();
    let findings = engine
        .analyze(
            "ALTER TABLE orders DROP COLUMN account_id CASCADE;",
            &mut cascade_state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    assert!(matches!(
        cascade_state.get_relation(&view_id),
        Some(RelationOverlay::Dropped)
    ));
}

#[test]
fn cached_view_column_dependency_rename_rolls_back() {
    let (cache, table_id, view_id) = view_column_dependency_cache();
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);

    engine
        .analyze(
            "BEGIN; ALTER TABLE orders RENAME COLUMN customer_id TO account_id;",
            &mut state,
        )
        .unwrap();
    assert_eq!(
        cached_view_column(&state, &view_id, &table_id),
        Some(Some("account_id".to_string()))
    );

    engine.analyze("ROLLBACK;", &mut state).unwrap();
    assert_eq!(
        cached_view_column(&state, &view_id, &table_id),
        Some(Some("customer_id".to_string()))
    );
}

#[test]
fn column_rename_leaves_relation_level_view_dependency_unchanged() {
    let (mut cache, table_id, view_id) = view_column_dependency_cache();
    for dependency in &mut cache.dependencies {
        if dependency.dependent == view_id && dependency.referenced == table_id {
            dependency.referenced_column = None;
        }
    }
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);

    engine
        .analyze(
            "ALTER TABLE orders RENAME COLUMN customer_id TO account_id;",
            &mut state,
        )
        .unwrap();
    assert_eq!(cached_view_column(&state, &view_id, &table_id), Some(None));
}

#[test]
fn scoped_view_dependencies_keep_edges_to_omitted_schemas() {
    let view_id = object_id("app", "v");
    let external_table = object_id("tenant", "base");
    let mut cache = synced_cache();
    cache.metadata.schemas = Some(vec!["app".to_string()]);
    cache.insert_baseline(
        view_id.clone(),
        RelationState::new(
            view_id.clone(),
            object_id("public", "owner"),
            0,
            None,
            RelationKind::View,
            Persistence::Permanent,
            0,
        ),
    );
    cache.dependencies.push(ViewDependencyCache {
        dependent: view_id.clone(),
        referenced: external_table.clone(),
        referenced_column: None,
    });

    let state = crate::_internal::analysis::state::AnalysisState::new(cache);
    assert!(state.local.graph.edges().iter().any(|edge| {
        matches!(edge.kind, DependencyKind::ViewDependency { .. })
            && edge.dependent == view_id
            && edge.referenced == external_table
    }));
}

#[test]
fn scoped_view_dependencies_keep_omitted_dependents() {
    let in_scope_table = object_id("app", "base");
    let omitted_view = object_id("tenant", "v");
    let mut cache = synced_cache();
    cache.metadata.schemas = Some(vec!["app".to_string()]);
    cache.insert_baseline(
        in_scope_table.clone(),
        RelationState::new(
            in_scope_table.clone(),
            object_id("public", "owner"),
            0,
            None,
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    cache.dependencies.push(ViewDependencyCache {
        dependent: omitted_view.clone(),
        referenced: in_scope_table.clone(),
        referenced_column: None,
    });

    let state = crate::_internal::analysis::state::AnalysisState::new(cache);
    assert!(state.local.graph.edges().iter().any(|edge| {
        matches!(edge.kind, DependencyKind::ViewDependency { .. })
            && edge.dependent == omitted_view
            && edge.referenced == in_scope_table
    }));
}

#[test]
fn empty_typed_view_dependency_cache_does_not_create_graph_edges() {
    let view_id = object_id("public", "v");
    let table_id = object_id("public", "t");
    let mut cache = synced_cache();
    for (id, kind) in [
        (view_id.clone(), RelationKind::View),
        (table_id.clone(), RelationKind::Table),
    ] {
        cache.insert_baseline(
            id.clone(),
            RelationState::new(
                id,
                object_id("public", "owner"),
                0,
                None,
                kind,
                Persistence::Permanent,
                0,
            ),
        );
    }
    let state = crate::_internal::analysis::state::AnalysisState::new(cache);
    assert!(
        !state
            .local
            .graph
            .edges()
            .iter()
            .any(|edge| { edge.dependent == view_id && edge.referenced == table_id })
    );
}

#[test]
fn schema_cascade_cleans_cross_schema_view_and_foreign_key_state() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE SCHEMA base;
                 CREATE SCHEMA app;
                 CREATE TABLE base.parent (id integer PRIMARY KEY);
                 CREATE TABLE app.child (parent_id integer);
                 ALTER TABLE app.child ADD CONSTRAINT child_parent_fk
                    FOREIGN KEY (parent_id) REFERENCES base.parent(id);
                 CREATE VIEW app.parent_view AS SELECT * FROM base.parent;
                 DROP SCHEMA base CASCADE;",
            &mut state,
        )
        .unwrap();

    let child = object_id("app", "child");
    let view = object_id("app", "parent_view");
    assert!(state.relation_is_present(&child));
    assert!(!state.relation_is_present(&view));
    assert!(
        !state
            .local
            .constraints
            .contains_key(&(child, "child_parent_fk".to_string()))
    );
}

#[test]
fn view_projection_is_derived_from_the_source_relation() {
    // Column names and types verified against PostgreSQL 18.2.
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE vsrc (id int, label text, extra numeric);
                 CREATE VIEW vplain AS SELECT id, label FROM vsrc;
                 CREATE VIEW vstar AS SELECT * FROM vsrc;
                 CREATE VIEW valias AS SELECT id AS user_id, label FROM vsrc;",
            &mut state,
        )
        .unwrap();

    let columns = |name: &str| {
        state
            .get_relation(&object_id("public", name))
            .and_then(|overlay| match overlay {
                RelationOverlay::Present(relation) => Some(
                    relation
                        .columns
                        .iter()
                        .map(|c| (c.name.clone(), c.data_type.clone()))
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .unwrap_or_default()
    };

    assert_eq!(
        columns("vplain"),
        vec![
            ("id".to_string(), Some("integer".to_string())),
            ("label".to_string(), Some("text".to_string())),
        ]
    );
    assert_eq!(
        columns("vstar"),
        vec![
            ("id".to_string(), Some("integer".to_string())),
            ("label".to_string(), Some("text".to_string())),
            ("extra".to_string(), Some("numeric".to_string())),
        ]
    );
    assert_eq!(
        columns("valias"),
        vec![
            ("user_id".to_string(), Some("integer".to_string())),
            ("label".to_string(), Some("text".to_string())),
        ]
    );
}

#[test]
fn view_with_an_expression_projection_reports_unknown_columns() {
    // PostgreSQL types the output by analysing the query, so an expression
    // cannot be typed offline; the view still exists but taints.
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE vsrc (id int, label text);
                 CREATE VIEW vexpr AS SELECT id + 1 AS bumped FROM vsrc;",
            &mut state,
        )
        .unwrap();
    assert!(
        state.relation_is_present(&object_id("public", "vexpr")),
        "the view must still be created"
    );
    assert_eq!(
        state.local.confidence,
        safe_migrate::_internal::analysis::state::Confidence::Tainted
    );
}

#[test]
fn test_topology_view_graph() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE TABLE t(id int); CREATE VIEW v AS SELECT * FROM t;",
            &mut state,
        )
        .unwrap();

    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::ViewDependency { .. }
            ))
            .any(|v| v.dependent == object_id("public", "v")
                && v.referenced == object_id("public", "t"))
    );

    engine.analyze("DROP VIEW v;", &mut state).unwrap();
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::ViewDependency { .. }
            ))
            .count()
            == 0
    );
}

#[test]
fn test_topology_materialized_view_graph() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE TABLE t(id int); CREATE MATERIALIZED VIEW mv AS SELECT * FROM t;",
            &mut state,
        )
        .unwrap();

    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::ViewDependency { .. }
            ))
            .any(|v| v.dependent == object_id("public", "mv")
                && v.referenced == object_id("public", "t"))
    );
}

#[test]
fn a_name_only_view_reference_blocks_a_drop_only_when_one_overload_can_fill_it() {
    for (extra_overload, expect_conflict) in [(false, true), (true, false)] {
        let engine = setup_engine();
        let mut cache = synced_cache();
        let view = object_id("public", "v");
        cache.insert_baseline(
            view.clone(),
            RelationState::new(
                view.clone(),
                object_id("", "postgres"),
                0,
                Some(0),
                RelationKind::View,
                Persistence::Permanent,
                0,
            ),
        );
        let target = object_id("public", "f(integer)");
        cache.functions.insert(
            target.clone(),
            FunctionState {
                return_type: "integer".into(),
                ..FunctionState::with_inputs(
                    target.clone(),
                    RoutineKind::Function,
                    vec!["integer".into()],
                )
            },
        );
        if extra_overload {
            let other = object_id("public", "f(text)");
            cache.functions.insert(
                other.clone(),
                FunctionState {
                    return_type: "text".into(),
                    ..FunctionState::with_inputs(
                        other.clone(),
                        RoutineKind::Function,
                        vec!["text".into()],
                    )
                },
            );
        }
        let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);
        // A call the body could not pin to a signature names the routine
        // only, which is what `views_for_function` matches by name.
        let written = object_id("public", "f");
        state.local.graph.add_edge(DependencyEdge::new(
            view.clone(),
            written.clone(),
            DependencyKind::ViewUsesRoutine {
                unresolved_name: Some(written.clone()),
            },
        ));

        let violations = engine
            .analyze("DROP FUNCTION public.f(integer);", &mut state)
            .expect("the drop should analyze");
        let blocked = violations
            .iter()
            .any(|violation| violation.reason.contains("is required by view"));
        if expect_conflict {
            assert!(blocked, "one overload makes the view reference definite");
        } else {
            assert!(!blocked, "a second overload leaves the reference open");
            assert_eq!(state.local.confidence, Confidence::Tainted);
        }
    }
}

#[test]
fn create_materialized_view_if_not_exists_skips_an_existing_relation() {
    let conflicts = |sql: &str| {
        let engine = setup_engine();
        let mut state = setup_state();
        engine
            .analyze(sql, &mut state)
            .unwrap()
            .iter()
            .filter(|violation| violation.rule_id == "chain-conflict")
            .count()
    };
    assert_eq!(
        conflicts(
            "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS a;
                 CREATE MATERIALIZED VIEW IF NOT EXISTS mv AS SELECT 2 AS a;"
        ),
        0,
        "IF NOT EXISTS must skip the existing relation"
    );
    assert_eq!(
        conflicts(
            "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS a;
                 CREATE MATERIALIZED VIEW mv AS SELECT 2 AS a;"
        ),
        1,
        "an unguarded duplicate materialized view must conflict"
    );
}

#[test]
fn refresh_without_data_leaves_the_view_unpopulated() {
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

    // `WITH NO DATA` is a modeled state change, not an opaque statement.
    let unpopulated = conflicts(
        "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS a WITH NO DATA;
             REFRESH MATERIALIZED VIEW CONCURRENTLY mv;",
    );
    assert!(
        unpopulated
            .iter()
            .any(|message| message.contains("is not populated")),
        "a concurrent refresh of an unpopulated view must conflict: {unpopulated:?}"
    );

    // PostgreSQL rejects the option pair before looking for a unique index.
    let pair = conflicts(
        "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS a;
             REFRESH MATERIALIZED VIEW CONCURRENTLY mv WITH NO DATA;",
    );
    assert!(
        pair.iter()
            .any(|message| message.contains("cannot be used together")),
        "CONCURRENTLY with WITH NO DATA must conflict: {pair:?}"
    );

    // A plain refresh repopulates, so the populated-state conflict goes away.
    let repopulated = conflicts(
        "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS a WITH NO DATA;
             REFRESH MATERIALIZED VIEW mv;
             REFRESH MATERIALIZED VIEW CONCURRENTLY mv;",
    );
    assert!(
        !repopulated
            .iter()
            .any(|message| message.contains("is not populated")),
        "a populated view must not report the populated-state conflict: {repopulated:?}"
    );
}

#[test]
fn a_view_depends_on_the_types_its_body_casts_to() {
    let conflicts = |sql: &str| {
        let engine = setup_engine();
        let mut state = setup_state();
        engine
            .analyze(sql, &mut state)
            .unwrap()
            .iter()
            .filter(|violation| violation.rule_id == "chain-conflict")
            .count()
    };
    assert_eq!(
        conflicts(
            "CREATE TYPE ct AS (z int);
                 CREATE VIEW v AS SELECT 1::ct AS r;
                 DROP TYPE ct;"
        ),
        1,
        "a cast to a user type must block dropping it"
    );
    assert_eq!(
        conflicts(
            "CREATE TYPE ct AS (z int);
                 CREATE VIEW v AS SELECT 1::ct AS r;
                 DROP TYPE ct CASCADE;"
        ),
        0,
        "CASCADE applies the drop; the view fallout is reported as unmodeled"
    );
    assert_eq!(
        conflicts(
            "CREATE TYPE ct AS (z int);
                 CREATE VIEW v AS SELECT ARRAY[1]::ct[] AS r;
                 ALTER TYPE ct RENAME TO ct2;
                 DROP TYPE ct2;"
        ),
        1,
        "a cast to an array of a user type must track type renames and block dropping it"
    );
    assert_eq!(
        conflicts(
            "CREATE TYPE ct AS (z int);
                 CREATE VIEW v AS SELECT 1 AS r;
                 DROP TYPE ct;"
        ),
        0,
        "a view that never names the type must not block it"
    );
}

#[test]
fn a_view_depends_on_every_routine_its_query_calls() {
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
    let blocked = |sql: &str| {
        conflicts(sql)
            .iter()
            .any(|reason| reason.contains("is required by view"))
    };

    // The call is in the target list.
    assert!(
        blocked(
            "CREATE TABLE t (a int);
                 CREATE FUNCTION f(int) RETURNS int AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
                 CREATE VIEW v AS SELECT f(a) AS fa FROM t;
                 DROP FUNCTION f(integer);"
        ),
        "a view's target list is a routine dependency"
    );
    // The call is in the WHERE clause, which the old scan never reached.
    assert!(
        blocked(
            "CREATE TABLE t (a int);
                 CREATE FUNCTION f(int) RETURNS int AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
                 CREATE VIEW v AS SELECT a FROM t WHERE f(a) > 0;
                 DROP FUNCTION f(integer);"
        ),
        "a view's WHERE clause is a routine dependency"
    );
    // CASCADE clears the dependent view.
    assert!(
        !blocked(
            "CREATE TABLE t (a int);
                 CREATE FUNCTION f(int) RETURNS int AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
                 CREATE VIEW v AS SELECT a FROM t WHERE f(a) > 0;
                 DROP FUNCTION f(integer) CASCADE;
                 DROP VIEW v;"
        ),
        "CASCADE must drop the dependent view"
    );
    // An exact reference must not block a different overload.
    assert!(
        !blocked(
            "CREATE TABLE t (a int);
                 CREATE FUNCTION f(int) RETURNS int AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
                 CREATE FUNCTION f(text) RETURNS text AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
                 CREATE VIEW v AS SELECT f(a) AS fa FROM t;
                 DROP FUNCTION f(text);"
        ),
        "an exact signature must not block another overload"
    );
    // A call whose arguments do not resolve names no overload, so the
    // drop is reported unresolved rather than as a conflict.
    let undecided = conflicts(
        "CREATE TABLE t (a int);
             CREATE FUNCTION f(int) RETURNS int AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
             CREATE FUNCTION f(text) RETURNS text AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
             CREATE VIEW v AS SELECT f(a + 1) AS fa FROM t;
             DROP FUNCTION f(text);",
    );
    assert!(
        !undecided
            .iter()
            .any(|reason| reason.contains("is required by view")),
        "an unresolved reference must not report a conflict: {undecided:?}"
    );
}

#[test]
fn a_view_reference_follows_a_rename_of_its_target() {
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
    let blocked = |sql: &str| {
        conflicts(sql)
            .iter()
            .any(|reason| reason.contains("is required by view"))
    };

    assert!(
        blocked(
            "CREATE TABLE t (a int);
                 CREATE FUNCTION f(int) RETURNS int AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
                 CREATE VIEW v AS SELECT f(a) AS fa FROM t;
                 ALTER FUNCTION f(integer) RENAME TO g;
                 DROP FUNCTION g(integer);"
        ),
        "a resolved call must follow the renamed routine"
    );
    assert!(
        blocked(
            "CREATE SCHEMA other;
                 CREATE TABLE t (a int);
                 CREATE FUNCTION f(int) RETURNS int AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
                 CREATE VIEW v AS SELECT f(a) AS fa FROM t;
                 ALTER FUNCTION f(integer) SET SCHEMA other;
                 DROP FUNCTION other.f(integer);"
        ),
        "a resolved call must follow the moved routine"
    );
    assert!(
        blocked(
            "CREATE TABLE t (a int);
                 CREATE FUNCTION f(int) RETURNS int AS 'SELECT $1' LANGUAGE sql IMMUTABLE;
                 CREATE VIEW v AS SELECT f(a + 1) AS fa FROM t;
                 ALTER FUNCTION f(integer) RENAME TO g;
                 DROP FUNCTION g(integer);"
        ),
        "a name-only reference must follow a fully moved name"
    );
    assert!(
        conflicts(
            "CREATE TYPE ct AS (z int);
                 CREATE TABLE t (a int);
                 CREATE VIEW v AS SELECT a FROM t WHERE a::ct IS NOT NULL;
                 ALTER TYPE ct RENAME TO renamed_ct;
                 DROP TYPE renamed_ct;"
        )
        .iter()
        .any(|reason| reason.contains("dependent objects")),
        "a view cast must follow the renamed type"
    );
}

#[test]
fn cascading_a_type_drop_removes_a_dependent_view_and_frees_the_name() {
    let engine = setup_engine();
    let mut state = setup_state();
    let ct = object_id("public", "ct");
    let view = object_id("public", "v");
    engine
        .analyze(
            "CREATE TYPE ct AS (z int);
                 CREATE VIEW v AS SELECT 1::ct AS r;
                 DROP TYPE ct CASCADE;",
            &mut state,
        )
        .unwrap();
    assert!(
        matches!(state.local.types.get(&ct), Some(TypeOverlay::Dropped)),
        "the cascade must not refuse to mark the type dropped"
    );
    assert!(
        !state.relation_is_present(&view),
        "the view casting to the type goes with it"
    );
    let violations = engine
        .analyze(
            "CREATE TYPE ct AS (z int);
                 CREATE VIEW v AS SELECT 1 AS r;",
            &mut state,
        )
        .unwrap();
    assert_eq!(
        violations
            .iter()
            .filter(|violation| violation.rule_id == "chain-conflict")
            .count(),
        0,
        "both names must be free again: {violations:?}"
    );
}

#[test]
fn a_routine_cascade_drops_triggers_of_cascaded_views() {
    use safe_migrate::_internal::model::trigger::TriggerOverlay;
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE t (a int);
                 CREATE FUNCTION f() RETURNS trigger AS 'BEGIN RETURN NULL; END' LANGUAGE plpgsql;
                 CREATE FUNCTION g(int) RETURNS int AS 'SELECT $1' LANGUAGE sql;
                 CREATE VIEW v AS SELECT g(a) AS ga FROM t;
                 CREATE TRIGGER trg INSTEAD OF INSERT ON v FOR EACH ROW EXECUTE FUNCTION f();
                 DROP FUNCTION g(integer) CASCADE;",
            &mut state,
        )
        .unwrap();
    assert!(
        !state.relation_is_present(&object_id("public", "v")),
        "the view calling the routine goes with it"
    );
    assert!(
        !state.local.triggers.values().any(|overlay| matches!(
            overlay,
            TriggerOverlay::Present(trigger) if trigger.name == "trg"
        )),
        "the trigger on the cascaded view goes with it"
    );
}

#[test]
fn dropping_an_aggregate_a_view_calls_requires_cascade() {
    let engine = setup_engine();
    let setup = "CREATE TABLE t (a int);
                     CREATE FUNCTION af(int, int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1 + $2';
                     CREATE AGGREGATE ag(int) (SFUNC = af, STYPE = int);
                     CREATE VIEW v AS SELECT ag(a) AS x FROM t;";

    let mut state = setup_state();
    let violations = engine
        .analyze(&format!("{setup} DROP AGGREGATE ag(int);"), &mut state)
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict"
                && violation.reason.contains("required by view")),
        "a view call must block dropping the aggregate: {violations:?}"
    );

    let mut state = setup_state();
    engine
        .analyze(
            &format!("{setup} DROP AGGREGATE ag(int) CASCADE;"),
            &mut state,
        )
        .unwrap();
    assert!(!state.relation_is_present(&object_id("public", "v")));
    assert!(matches!(
        state
            .local
            .functions
            .get(&object_id("public", "ag(integer)")),
        Some(FunctionOverlay::Dropped)
    ));
}

#[test]
fn cascading_a_function_drop_removes_transitive_view_dependents() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE FUNCTION f() RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 1';
                 CREATE VIEW v AS SELECT f() AS x;
                 CREATE VIEW w AS SELECT * FROM v;
                 CREATE MATERIALIZED VIEW m AS SELECT * FROM v;
                 DROP FUNCTION f() CASCADE;",
            &mut state,
        )
        .unwrap();
    assert!(!state.relation_is_present(&object_id("public", "v")));
    assert!(!state.relation_is_present(&object_id("public", "w")));
    assert!(!state.relation_is_present(&object_id("public", "m")));
}

#[test]
fn view_column_lists_rename_the_projection_prefix() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE t (a int, b int);
                 CREATE VIEW v (x) AS SELECT a, b FROM t;
                 CREATE MATERIALIZED VIEW m (y) AS SELECT a, b FROM t;",
            &mut state,
        )
        .unwrap();
    assert_eq!(
        state
            .relation_column_types(&object_id("public", "v"))
            .unwrap(),
        vec![
            ("x".to_string(), Some("integer".to_string())),
            ("b".to_string(), Some("integer".to_string())),
        ]
    );
    assert_eq!(
        state
            .relation_column_types(&object_id("public", "m"))
            .unwrap(),
        vec![
            ("y".to_string(), Some("integer".to_string())),
            ("b".to_string(), Some("integer".to_string())),
        ]
    );
}

#[test]
fn concurrent_refresh_requires_a_usable_unique_index() {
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

    let missing = conflicts(
        "CREATE TABLE t (id int);
             CREATE MATERIALIZED VIEW m AS SELECT id FROM t;
             REFRESH MATERIALIZED VIEW CONCURRENTLY m;",
    );
    assert!(
        missing
            .iter()
            .any(|reason| reason.contains("cannot refresh materialized view 'public.m")),
        "a concurrent refresh without a unique index must conflict: {missing:?}"
    );

    let usable = conflicts(
        "CREATE TABLE t (id int);
             CREATE MATERIALIZED VIEW m AS SELECT id FROM t;
             CREATE UNIQUE INDEX m_id_idx ON m (id);
             REFRESH MATERIALIZED VIEW CONCURRENTLY m;",
    );
    assert!(
        usable.is_empty(),
        "a usable unique index must allow the concurrent refresh: {usable:?}"
    );

    for keys in ["(id) WHERE id > 0", "((id + 1))"] {
        let partial = conflicts(&format!(
            "CREATE TABLE t (id int);
                 CREATE MATERIALIZED VIEW m AS SELECT id FROM t;
                 CREATE UNIQUE INDEX m_id_idx ON m {keys};
                 REFRESH MATERIALIZED VIEW CONCURRENTLY m;"
        ));
        assert!(
            partial
                .iter()
                .any(|reason| reason.contains("cannot refresh materialized view 'public.m")),
            "a partial or expression index is not usable: {partial:?}"
        );
    }
}

#[test]
fn materialized_view_creation_validates_its_options() {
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

    let bad_value =
        conflicts("CREATE MATERIALIZED VIEW m WITH (fillfactor = 5) AS SELECT 1 AS id;");
    assert!(
        bad_value
            .iter()
            .any(|reason| reason.contains("invalid value for parameter \"fillfactor\"")),
        "a value outside the option's domain must conflict: {bad_value:?}"
    );

    let view_only =
        conflicts("CREATE MATERIALIZED VIEW m WITH (check_option = 'cascaded') AS SELECT 1 AS id;");
    assert!(
        view_only
            .iter()
            .any(|reason| reason.contains("unrecognized parameter \"check_option\"")),
        "a view-only option must not reach a materialized view: {view_only:?}"
    );

    let accepted =
        conflicts("CREATE MATERIALIZED VIEW m WITH (fillfactor = 70) AS SELECT 1 AS id;");
    assert!(
        accepted.is_empty(),
        "a valid option must not conflict: {accepted:?}"
    );
}

#[test]
fn rollback_restores_a_materialized_views_populated_state() {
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

    // The rollback must undo the refresh, or the concurrent refresh below
    // would reach the unique-index check instead of the populated one.
    let after_rollback = conflicts(
        "CREATE MATERIALIZED VIEW m AS SELECT 1 AS id WITH NO DATA;
             BEGIN;
             REFRESH MATERIALIZED VIEW m;
             ROLLBACK;
             REFRESH MATERIALIZED VIEW CONCURRENTLY m;",
    );
    assert!(
        after_rollback
            .iter()
            .any(|reason| reason.contains("is not populated")),
        "a rolled-back refresh must restore the unpopulated state: {after_rollback:?}"
    );
}

#[test]
fn create_or_replace_view_only_appends_columns() {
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

    assert!(
        conflicts(
            "CREATE TABLE t (a int, b int);
                 CREATE VIEW v AS SELECT a FROM t;
                 CREATE OR REPLACE VIEW v AS SELECT b AS renamed FROM t;"
        )
        .iter()
        .any(|reason| reason.contains("cannot change name of view column \"a\" to \"renamed\"")),
        "a leading column may not be renamed"
    );
    assert!(
        conflicts(
            "CREATE TABLE t (a int, b int);
                 CREATE VIEW v AS SELECT a, b FROM t;
                 CREATE OR REPLACE VIEW v AS SELECT a FROM t;"
        )
        .iter()
        .any(|reason| reason.contains("cannot drop columns from view")),
        "columns may not be dropped"
    );
    assert!(
        conflicts(
            "CREATE TABLE t (a int, c text);
                 CREATE VIEW v AS SELECT a FROM t;
                 CREATE OR REPLACE VIEW v AS SELECT c AS a FROM t;"
        )
        .iter()
        .any(|reason| reason
            .contains("cannot change data type of view column \"a\" from integer to text")),
        "a leading column may not change type"
    );
    assert!(
        conflicts(
            "CREATE TABLE t (a varchar(10), c varchar(20));
                 CREATE VIEW v AS SELECT a FROM t;
                 CREATE OR REPLACE VIEW v AS SELECT c AS a FROM t;"
        )
        .iter()
        .any(|reason| reason.contains("from character varying(10) to character varying(20)")),
        "a typmod change is a type change"
    );
    assert!(
        conflicts(
            "CREATE TABLE t (a int, b int);
                 CREATE VIEW v AS SELECT a FROM t;
                 CREATE OR REPLACE VIEW v AS SELECT a, b FROM t;
                 CREATE OR REPLACE VIEW v AS SELECT a, b, 1 AS c FROM t;"
        )
        .is_empty(),
        "appending columns is allowed"
    );
}

#[test]
fn a_materialized_view_carries_its_columns_and_storage() {
    let engine = setup_engine();
    let mut state = setup_state();

    // A view expanding `*` over a materialized view must see its columns,
    // and an explicit column list renames them.
    let violations = engine
        .analyze(
            "CREATE TABLE t (id int, nm text);
                 CREATE MATERIALIZED VIEW mv (xx, yy) USING heap AS SELECT id, nm FROM t;
                 CREATE VIEW v AS SELECT * FROM mv;
                 ALTER VIEW v ALTER COLUMN yy SET DEFAULT 1;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict"),
        "a materialized view must expose the renamed columns: {violations:?}"
    );
    assert_eq!(
        state.local.confidence,
        safe_migrate::_internal::analysis::state::Confidence::Exact,
        "modeled storage and column state must not taint"
    );
}

#[test]
fn a_view_call_resolves_in_the_routine_namespace_not_the_relation_one() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    for schema in ["public", "other"] {
        cache.schemas.insert(
            schema.to_string(),
            SchemaState {
                name: schema.to_string(),
                owner: object_id("", "postgres"),
                generation: 0,
            },
        );
    }
    let table = object_id("public", "f");
    cache.insert_baseline(
        table.clone(),
        RelationState::new(
            table.clone(),
            object_id("", "postgres"),
            0,
            Some(0),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let function = object_id("other", "f()");
    cache.functions.insert(
        function.clone(),
        FunctionState {
            return_type: "integer".into(),
            ..FunctionState::with_inputs(function.clone(), RoutineKind::Function, Vec::new())
        },
    );
    cache.metadata.source_search_path = Some(vec!["public".to_string(), "other".to_string()]);
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);

    engine
        .analyze("CREATE VIEW public.v AS SELECT f();", &mut state)
        .unwrap();

    assert!(
        state.local.graph.edges().iter().any(|edge| {
            edge.dependent == object_id("public", "v")
                && edge.referenced == function
                && matches!(edge.kind, DependencyKind::ViewUsesRoutine { .. })
        }),
        "the call must follow the routine namespace, not resolve to public.f the table"
    );
}

#[test]
fn instead_of_trigger_on_view_is_tracked() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
            .analyze(
                "CREATE TABLE base(id int); CREATE VIEW v AS SELECT * FROM base; CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$; CREATE TRIGGER tr INSTEAD OF INSERT ON v FOR EACH ROW EXECUTE FUNCTION f();",
                &mut state,
            )
            .unwrap();

    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict"),
        "view trigger target should be valid: {violations:?}"
    );
    let Some(RelationOverlay::Present(view)) = state.local.relations.get(&object_id("public", "v"))
    else {
        panic!("view should remain present");
    };
    assert!(view.triggers.contains("tr"));
}

#[test]
fn test_state_drop_view_cascade() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE TABLE t(id int); CREATE VIEW v AS SELECT * FROM t;",
            &mut state,
        )
        .unwrap();

    assert!(state.relation_is_present(&object_id("public", "v")));

    engine.analyze("DROP VIEW v;", &mut state).unwrap();
    assert!(!state.relation_is_present(&object_id("public", "v")));
    assert!(state.relation_is_present(&object_id("public", "t")));
}

#[test]
fn test_state_drop_materialized_view_cleanup() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE t(id int); CREATE MATERIALIZED VIEW mv AS SELECT * FROM t; CREATE INDEX i ON mv(id);",
                &mut state,
            )
            .unwrap();

    assert!(state.relation_is_present(&object_id("public", "mv")));
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
            ))
            .any(|i| i.referenced == object_id("public", "mv"))
    );

    engine
        .analyze("DROP MATERIALIZED VIEW mv;", &mut state)
        .unwrap();
    assert!(!state.relation_is_present(&object_id("public", "mv")));
    assert!(state.relation_is_present(&object_id("public", "t")));
}

#[test]
fn test_drop_materialized_view_removes_its_indexes() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS id; CREATE UNIQUE INDEX mv_id_idx ON mv(id); DROP MATERIALIZED VIEW mv;",
                &mut state,
            )
            .unwrap();

    assert!(!state.local.graph.edges().iter().any(|edge| {
        matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
            && edge.referenced == object_id("public", "mv")
    }));
}

#[test]
fn alter_view_owner_updates_relation_metadata() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let view = object_id("public", "owned_view");
    cache.insert_baseline(
        view.clone(),
        RelationState::new(
            view.clone(),
            object_id("", "old_owner"),
            0,
            None,
            RelationKind::View,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);

    engine
        .analyze(
            "ALTER VIEW public.owned_view OWNER TO new_owner;",
            &mut state,
        )
        .unwrap();

    let RelationOverlay::Present(relation) = state.get_relation(&view).unwrap() else {
        panic!("view missing");
    };
    assert_eq!(relation.owner, object_id("", "new_owner"));
}

#[test]
fn alter_column_type_is_rejected_when_used_by_synced_in_chain_or_materialized_view() {
    let (cache, _table_id, _view_id) = view_column_dependency_cache();
    let engine = setup_engine();

    // 1. Synced view column dependency: altering referenced column fails; altering unreferenced succeeds.
    let mut synced_state = AnalysisState::new(cache.clone());
    let blocked = engine
        .analyze(
            "ALTER TABLE orders ALTER COLUMN customer_id TYPE bigint;",
            &mut synced_state,
        )
        .unwrap();
    assert!(
        blocked.iter().any(|v| v.rule_id == "chain-conflict"
            && v.reason
                .contains("cannot alter type of a column used by a view or rule")),
        "expected chain-conflict on synced view column: {blocked:?}"
    );

    let mut synced_ok = AnalysisState::new(cache);
    let ok = engine
        .analyze(
            "ALTER TABLE orders ALTER COLUMN id TYPE bigint;",
            &mut synced_ok,
        )
        .unwrap();
    assert!(
        !ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "unreferenced column alter type should succeed: {ok:?}"
    );
    assert_eq!(synced_ok.local.confidence, Confidence::Exact);
    if let Some(RelationOverlay::Present(orders_rel)) =
        synced_ok.get_relation(&ObjectId::new("public", "orders"))
    {
        assert_eq!(
            orders_rel
                .get_column("id")
                .and_then(|c| c.data_type.as_deref()),
            Some("bigint")
        );
    } else {
        panic!("expected public.orders to be present");
    }

    // 2. In-chain view and materialized view
    for create_sql in [
        "CREATE TABLE t (a int, b int); CREATE VIEW v AS SELECT a FROM t;",
        "CREATE TABLE t (a int, b int); CREATE VIEW v AS SELECT * FROM t;",
        "CREATE TABLE t (a int, b int); CREATE MATERIALIZED VIEW mv AS SELECT a FROM t;",
        "CREATE TABLE t (a int, b int); CREATE MATERIALIZED VIEW mv AS SELECT * FROM t;",
    ] {
        let mut st = setup_state();
        engine.analyze(create_sql, &mut st).unwrap();
        let findings = engine
            .analyze("ALTER TABLE t ALTER COLUMN a TYPE bigint;", &mut st)
            .unwrap();
        assert!(
            findings.iter().any(|v| v.rule_id == "chain-conflict"
                && v.reason
                    .contains("cannot alter type of a column used by a view or rule")),
            "expected chain-conflict for `{create_sql}`, got: {findings:?}"
        );
    }

    // In-chain view referencing only `a` allows altering `b`
    let mut st_unused = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE t (a int, b int);
             CREATE VIEW v AS SELECT a FROM t;
             ALTER TABLE t ALTER COLUMN b TYPE bigint;",
            &mut st_unused,
        )
        .unwrap();
    assert!(
        !findings.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected no conflict altering unused column b: {findings:?}"
    );
    if let Some(RelationOverlay::Present(t_rel)) =
        st_unused.get_relation(&ObjectId::new("public", "t"))
    {
        assert_eq!(
            t_rel.get_column("b").and_then(|c| c.data_type.as_deref()),
            Some("bigint")
        );
    } else {
        panic!("expected public.t to be present");
    }
}

#[test]
fn partitioned_statistics_routine_gucs_and_cast_dependency_cascades() {
    let engine = setup_engine();

    // F-01 & F-02: CREATE STATISTICS on partitioned table and ANALYZE vs ANALYZE ONLY recursion
    {
        let mut state = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE public.p (a integer, b integer) PARTITION BY RANGE (a);
                 CREATE TABLE public.p1 PARTITION OF public.p FOR VALUES FROM (1) TO (10);
                 CREATE STATISTICS public.s ON a, b FROM public.p;
                 ANALYZE ONLY public.p;",
                &mut state,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"), "{v:?}");
        let p_rel = match state.get_relation(&ObjectId::new("public", "p")) {
            Some(RelationOverlay::Present(r)) => r,
            other => panic!("expected p: {other:?}"),
        };
        let p1_rel = match state.get_relation(&ObjectId::new("public", "p1")) {
            Some(RelationOverlay::Present(r)) => r,
            other => panic!("expected p1: {other:?}"),
        };
        assert_eq!(p_rel.last_analyze.as_deref(), Some("in-migration"));
        assert_eq!(p1_rel.last_analyze, None);

        let v2 = engine.analyze("ANALYZE public.p;", &mut state).unwrap();
        assert!(!v2.iter().any(|x| x.rule_id == "chain-conflict"), "{v2:?}");
        let p1_after = match state.get_relation(&ObjectId::new("public", "p1")) {
            Some(RelationOverlay::Present(r)) => r,
            other => panic!("expected p1: {other:?}"),
        };
        assert_eq!(p1_after.last_analyze.as_deref(), Some("in-migration"));
    }

    // F-03, F-04, F-05, F-06: DateStyle, POSIX TimeZone, strict boolean GUC, octal/rounded memory GUCs
    {
        for bad_sql in [
            "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql AS 'SELECT 1'; ALTER FUNCTION public.f() SET DateStyle TO 'ISO MDY';",
            "SET check_function_bodies TO ' off ';",
            "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql SET work_mem = '0077kB' AS 'SELECT 1';",
            "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql SET work_mem = '080kB' AS 'SELECT 1';",
            "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql SET temp_buffers = '795.5kB' AS 'SELECT 1';",
        ] {
            let mut st = setup_state();
            let v = engine.analyze(bad_sql, &mut st).unwrap();
            assert!(
                v.iter().any(|x| x.rule_id == "chain-conflict"),
                "expected conflict for `{bad_sql}`, got {v:?}"
            );
        }

        for good_sql in [
            "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql AS 'SELECT 1';
             ALTER FUNCTION public.f() SET DateStyle TO 'ISO, EURO';
             ALTER FUNCTION public.f() SET DateStyle TO 'ISO, NONEURO';
             ALTER FUNCTION public.f() SET TimeZone TO 'EST5EDT';
             ALTER FUNCTION public.f() SET TimeZone TO 'EST5EDT,M3.2.0/2,M11.1.0';
             ALTER FUNCTION public.f() SET TimeZone TO '<+05>-5';",
            "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql SET work_mem = '0100kB' AS 'SELECT 1';",
        ] {
            let mut st = setup_state();
            let v = engine.analyze(good_sql, &mut st).unwrap();
            assert!(
                !v.iter().any(|x| x.rule_id == "chain-conflict"),
                "expected no conflict for `{good_sql}`, got {v:?}"
            );
        }
    }

    // F-07 & F-08: Builtin cast functions and CREATE CAST dependency on underlying binary-coercible cast
    {
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE CAST (bytea AS text) WITH FUNCTION pg_catalog.md5(bytea);
                 CREATE CAST (path AS double precision) WITH FUNCTION pg_catalog.length(path);
                 CREATE CAST (lseg AS double precision) WITH FUNCTION pg_catalog.length(lseg);
                 CREATE CAST (tsvector AS integer) WITH FUNCTION pg_catalog.length(tsvector);",
                &mut st,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"), "{v:?}");

        let mut st_dep = setup_state();
        let v_setup = engine
            .analyze(
                "CREATE TYPE public.b1;
                 CREATE FUNCTION public.b1_in(cstring) RETURNS public.b1 LANGUAGE internal IMMUTABLE STRICT AS 'int4in';
                 CREATE FUNCTION public.b1_out(public.b1) RETURNS cstring LANGUAGE internal IMMUTABLE STRICT AS 'int4out';
                 CREATE TYPE public.b1 (INPUT = public.b1_in, OUTPUT = public.b1_out, INTERNALLENGTH = 4, PASSEDBYVALUE);
                 CREATE TYPE public.b2;
                 CREATE FUNCTION public.b2_in(cstring) RETURNS public.b2 LANGUAGE internal IMMUTABLE STRICT AS 'int4in';
                 CREATE FUNCTION public.b2_out(public.b2) RETURNS cstring LANGUAGE internal IMMUTABLE STRICT AS 'int4out';
                 CREATE TYPE public.b2 (INPUT = public.b2_in, OUTPUT = public.b2_out, INTERNALLENGTH = 4, PASSEDBYVALUE);
                 CREATE TYPE public.b3;
                 CREATE FUNCTION public.b3_in(cstring) RETURNS public.b3 LANGUAGE internal IMMUTABLE STRICT AS 'int4in';
                 CREATE FUNCTION public.b3_out(public.b3) RETURNS cstring LANGUAGE internal IMMUTABLE STRICT AS 'int4out';
                 CREATE TYPE public.b3 (INPUT = public.b3_in, OUTPUT = public.b3_out, INTERNALLENGTH = 4, PASSEDBYVALUE);
                 CREATE CAST (public.b1 AS public.b2) WITHOUT FUNCTION AS IMPLICIT;
                 CREATE FUNCTION public.f_b2_b3(public.b2) RETURNS public.b3 LANGUAGE sql IMMUTABLE AS 'SELECT NULL::public.b3';
                 CREATE CAST (public.b1 AS public.b3) WITH FUNCTION public.f_b2_b3(public.b2);",
                &mut st_dep,
            )
            .unwrap();
        assert!(
            !v_setup.iter().any(|x| x.rule_id == "chain-conflict"),
            "cast dependency fixture setup must succeed without chain conflict: {v_setup:?}"
        );
        let v_dep = engine
            .analyze("DROP CAST (public.b1 AS public.b2);", &mut st_dep)
            .unwrap();
        assert!(
            v_dep.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason.contains("depends on it; use CASCADE")),
            "expected cast dependency conflict: {v_dep:?}"
        );

        let v_casc = engine
            .analyze(
                "DROP CAST (public.b1 AS public.b2) CASCADE;
                 DROP CAST (public.b1 AS public.b3);",
                &mut st_dep,
            )
            .unwrap();
        assert!(
            v_casc.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason
                    .contains("cast from type public.b1 to type public.b3 does not exist")),
            "expected dependent cast to have been cascade-dropped: {v_casc:?}"
        );
    }

    // F-09 & F-14: ALTER COLUMN TYPE dependent expression search_path and CASE type inference
    {
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE FUNCTION public.abs(integer) RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 CREATE TABLE public.t (a integer);
                 CREATE INDEX idx_t_abs ON public.t ((abs(a)));
                 ALTER TABLE public.t ALTER COLUMN a TYPE bigint;",
                &mut st,
            )
            .unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "pg_catalog.abs(bigint) should resolve before public.abs(integer): {v:?}"
        );

        let mut st_case = setup_state();
        let v_case = engine
            .analyze(
                "CREATE FUNCTION public.f_only_int(integer) RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 CREATE TABLE public.t (a integer);
                 CREATE INDEX idx_t_case ON public.t ((public.f_only_int(CASE WHEN true THEN a ELSE a END)));
                 ALTER TABLE public.t ALTER COLUMN a TYPE text;",
                &mut st_case,
            )
            .unwrap();
        assert!(
            v_case.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason
                    .contains("function public.f_only_int(text) does not exist")),
            "expected CASE argument type inference to reject ALTER COLUMN TYPE: {v_case:?}"
        );
    }

    // F-11 & F-12: Session check_function_bodies=off and ALTER FUNCTION ROWS on builtin SRF
    {
        let mut st = setup_state();
        let v = engine
            .analyze(
                "SET check_function_bodies = off;
                 CREATE FUNCTION public.f() RETURNS int LANGUAGE sql SET check_function_bodies = on AS $$ SELECT missing FROM nowhere $$;
                 ALTER FUNCTION pg_catalog.generate_series(integer, integer) ROWS 10;",
                &mut st,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"), "{v:?}");
    }

    // F-13, F-22, F-23: Partial ExprIr statistics columns, ANALYZE keyword column, ALTER STATISTICS underscores/hex
    {
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE TABLE public.t (a integer, b integer, abort integer);
                 CREATE STATISTICS public.s ON ((CASE WHEN a > 0 THEN ARRAY[1] ELSE ARRAY[2] END)), b FROM public.t;
                 ANALYZE public.t (abort);
                 ALTER STATISTICS public.s SET STATISTICS 1_000;
                 ALTER STATISTICS public.s SET STATISTICS 0x10;
                 ALTER TABLE public.t DROP COLUMN a;
                 ALTER STATISTICS public.s RENAME TO s2;",
                &mut st,
            )
            .unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason
                    .contains("statistics object \"public.s\" does not exist")),
            "dropping column a referenced in partial ExprIr should auto-drop statistics s: {v:?}"
        );

        let mut st_bad_an = setup_state();
        let v_bad_an = engine
            .analyze(
                "CREATE TABLE public.t (a integer);
                 ANALYZE public.t (abort);",
                &mut st_bad_an,
            )
            .unwrap();
        assert!(
            v_bad_an.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason
                    .contains("column \"abort\" of relation \"public.t\" does not exist")),
            "expected missing keyword column abort to conflict: {v_bad_an:?}"
        );
    }
}

#[test]
fn atomic_routine_and_view_cte_order_by_and_merge_column_scoping() {
    let engine = setup_engine();
    {
        for (sql, should_conflict) in [
            (
                "CREATE TABLE public.t (a integer, b integer);
                 CREATE FUNCTION public.f(b integer) RETURNS void LANGUAGE sql BEGIN ATOMIC UPDATE public.t SET a = b; END;
                 ALTER TABLE public.t DROP COLUMN b;",
                true,
            ),
            (
                "CREATE TABLE public.t (id integer, v integer);
                 CREATE TABLE public.s (id integer, v integer);
                 CREATE FUNCTION public.f() RETURNS void LANGUAGE sql BEGIN ATOMIC
                   MERGE INTO public.t USING public.s ON t.id = s.id
                   WHEN NOT MATCHED THEN INSERT (id) VALUES (v);
                 END;
                 ALTER TABLE public.t DROP COLUMN v;",
                false,
            ),
            (
                "CREATE TABLE public.t (id integer, v integer);
                 CREATE TABLE public.s (id integer, v integer);
                 CREATE FUNCTION public.f() RETURNS void LANGUAGE sql BEGIN ATOMIC
                   MERGE INTO public.t USING public.s ON t.id = s.id
                   WHEN NOT MATCHED BY SOURCE THEN UPDATE SET id = v;
                 END;
                 ALTER TABLE public.t DROP COLUMN v;",
                true,
            ),
            (
                "CREATE VIEW public.v AS WITH RECURSIVE a AS (SELECT 1 FROM b), b AS (SELECT 1) SELECT * FROM a;",
                false,
            ),
            (
                "CREATE TABLE public.t (a integer, b integer);
                 CREATE VIEW public.v AS SELECT a AS b FROM public.t ORDER BY b;
                 ALTER TABLE public.t DROP COLUMN b;",
                false,
            ),
            (
                "CREATE TABLE public.t (a integer, b integer);
                 CREATE VIEW public.v AS SELECT a AS b FROM public.t ORDER BY b + 1;
                 ALTER TABLE public.t DROP COLUMN b;",
                true,
            ),
            (
                "CREATE TABLE public.t (a integer, b integer);
                 CREATE VIEW public.v AS SELECT a FROM public.t AS b WHERE b > 0;
                 ALTER TABLE public.t DROP COLUMN b;",
                true,
            ),
            (
                "CREATE TABLE public.t (a integer, b integer);
                 CREATE VIEW public.v AS SELECT a FROM public.t WHERE EXISTS (SELECT 1 WHERE b > 0);
                 ALTER TABLE public.t DROP COLUMN b;",
                true,
            ),
            (
                "CREATE TABLE public.t (a integer, b integer);
                 CREATE FUNCTION public.f() RETURNS void LANGUAGE sql BEGIN ATOMIC
                   INSERT INTO public.t SELECT 1;
                 END;
                 ALTER TABLE public.t DROP COLUMN b;",
                false,
            ),
            (
                "CREATE TABLE public.t (a integer, b integer);
                 CREATE FUNCTION public.f() RETURNS void LANGUAGE sql BEGIN ATOMIC
                   WITH t AS (SELECT 1 AS a, 2 AS b) UPDATE t SET a = b;
                 END;
                 ALTER TABLE public.t DROP COLUMN b;",
                true,
            ),
        ] {
            let mut st = setup_state();
            let v = engine.analyze(sql, &mut st).unwrap();
            let has_cc = v.iter().any(|x| x.rule_id == "chain-conflict");
            assert_eq!(
                has_cc, should_conflict,
                "unexpected result for `{sql}`: {v:?}"
            );
        }
    }
}

#[test]
fn quoted_type_signatures_procedure_out_args_and_builtin_cast_gates() {
    let engine = setup_engine();

    // Thread 1 & 2: Quoted type names containing '(' or '.' in routine signatures and cast endpoints
    {
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE TYPE public.\"x(y\" AS ENUM ('a');
                 CREATE FUNCTION public.f(public.\"x(y\") RETURNS int LANGUAGE sql AS 'SELECT 1';
                 DROP ROUTINE public.f;
                 CREATE TYPE public.\"a.b\" AS ENUM ('a');
                 CREATE CAST (public.\"a.b\" AS text) WITH INOUT;",
                &mut st,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"), "{v:?}");
    }

    // Thread 3 & 4: Omitted signature wrong-kind IF EXISTS vs non-IF EXISTS, and unmarked OUT procedure args
    {
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE FUNCTION public.p(integer) RETURNS integer LANGUAGE sql AS 'SELECT 1';
                 DROP PROCEDURE IF EXISTS public.p;
                 CREATE PROCEDURE public.pr(IN x integer, OUT y text) LANGUAGE sql AS 'SELECT $1::text';
                 ALTER PROCEDURE public.pr(integer, text) RENAME TO pr_renamed;",
                &mut st,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"), "{v:?}");

        let v_err = engine.analyze("DROP PROCEDURE public.p;", &mut st).unwrap();
        assert!(
            v_err.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason
                    .contains("could not find a procedure named \"public.p\"")),
            "{v_err:?}"
        );
    }

    // Thread 5, 6, 13, 16, 17: Empty DateStyle, POSIX TZ 60s, work_mem next-smaller-unit rounding, radix underscore, negative COST underscore
    {
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql SET work_mem = '63.4999kB' AS 'SELECT 1';
                 ALTER FUNCTION public.f() SET DateStyle TO '';
                 ALTER FUNCTION public.f() SET TimeZone TO 'ABC1:02:60';
                 CREATE TABLE public.t (a integer, b integer);
                 CREATE STATISTICS public.s ON a, b FROM public.t;
                 ALTER STATISTICS public.s SET STATISTICS 0x_10;",
                &mut st,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"), "{v:?}");

        let mut st_cost = setup_state();
        let v_cost = engine
            .analyze(
                "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql COST -1_000 AS 'SELECT 1';",
                &mut st_cost,
            )
            .unwrap();
        assert!(
            v_cost.iter().any(
                |x| x.rule_id == "chain-conflict" && x.reason.contains("COST must be positive")
            ),
            "{v_cost:?}"
        );
    }

    // Thread 7, 22, 23, 24, 25: UnknownSignature input cast dependency, pg_snapshot_xip SRF, reverse(bytea) PG 17 gate, cast dep rename & hydration
    {
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE TYPE public.raw_bytes;
                 CREATE FUNCTION public.raw_bytes_in(cstring) RETURNS public.raw_bytes LANGUAGE internal IMMUTABLE STRICT AS 'byteain';
                 CREATE FUNCTION public.raw_bytes_out(public.raw_bytes) RETURNS cstring LANGUAGE internal IMMUTABLE STRICT AS 'byteaout';
                 CREATE TYPE public.raw_bytes (INPUT = public.raw_bytes_in, OUTPUT = public.raw_bytes_out, INTERNALLENGTH = VARIABLE, STORAGE = EXTENDED);
                 CREATE CAST (public.raw_bytes AS bytea) WITHOUT FUNCTION AS IMPLICIT;
                 CREATE CAST (public.raw_bytes AS integer) WITH FUNCTION pg_catalog.get_byte(bytea, integer);
                 ALTER TYPE public.raw_bytes RENAME TO raw_bytes_v2;",
                &mut st,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"), "{v:?}");
        let v_drop = engine
            .analyze("DROP CAST (public.raw_bytes_v2 AS bytea);", &mut st)
            .unwrap();
        assert!(
            v_drop.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason.contains("depends on it; use CASCADE")),
            "{v_drop:?}"
        );

        let mut st_srf = setup_state();
        let v_srf = engine
            .analyze(
                "CREATE CAST (pg_snapshot AS xid8) WITH FUNCTION pg_catalog.pg_snapshot_xip(pg_snapshot);",
                &mut st_srf,
            )
            .unwrap();
        assert!(
            v_srf.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason.contains("cast function must not return a set")),
            "{v_srf:?}"
        );

        let mut cache_pg17 = synced_cache();
        cache_pg17.pg_version_num = Some(170_004);
        let mut st_pg17 = AnalysisState::new(cache_pg17);
        let v_pg17 = engine
            .analyze(
                "CREATE DOMAIN public.d_bytea AS bytea;
                 CREATE CAST (public.d_bytea AS bytea) WITH FUNCTION pg_catalog.reverse(bytea);",
                &mut st_pg17,
            )
            .unwrap();
        assert!(
            v_pg17.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason
                    .contains("function 'pg_catalog.reverse(bytea)' does not exist")),
            "{v_pg17:?}"
        );
    }

    // Thread 8, 9, 10, 11, 12, 14, 15, 18, 19, 20, 21: Statistics qualified exprs, anyenum, routine search_path, FINALFUNC, diamond drop attr, DML/MERGE/LATERAL
    {
        let mut st = setup_state();
        let v = engine
            .analyze(
                "CREATE SCHEMA app;
                 CREATE TABLE app.t (a integer);
                 CREATE FUNCTION public.f_sp() RETURNS integer LANGUAGE sql SET search_path TO app AS 'SELECT a FROM t';
                 CREATE FUNCTION public.length(integer) RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 CREATE FUNCTION public.sfunc_t(text, text) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 CREATE AGGREGATE public.agg_t(text) (SFUNC = public.sfunc_t, STYPE = text, FINALFUNC = length);
                 DROP FUNCTION public.length(integer);
                 CREATE FUNCTION public.abs(bigint) RETURNS bigint LANGUAGE sql IMMUTABLE AS 'SELECT $1';
                 CREATE TABLE public.t_stat (t_stat integer, b integer, c integer);
                 CREATE STATISTICS public.s_stat ON (pg_catalog.abs(t_stat.b)), c FROM public.t_stat;
                 DROP ROUTINE public.abs(bigint);
                 ALTER TABLE public.t_stat DROP COLUMN t_stat;
                 ALTER STATISTICS public.s_stat RENAME TO s_stat_kept;",
                &mut st,
            )
            .unwrap();
        assert!(!v.iter().any(|x| x.rule_id == "chain-conflict"), "{v:?}");

        let mut st_enum = setup_state();
        let v_enum = engine
            .analyze(
                "CREATE TYPE public.e AS ENUM ('a');
                 CREATE FUNCTION public.fe(anyenum) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT $1::text';
                 CREATE TABLE public.t (a public.e);
                 CREATE INDEX idx_t ON public.t ((public.fe(a)));
                 ALTER TABLE public.t ALTER COLUMN a TYPE text;",
                &mut st_enum,
            )
            .unwrap();
        assert!(
            v_enum.iter().any(|x| x.rule_id == "chain-conflict"
                && x.reason.contains("function public.fe(text) does not exist")),
            "{v_enum:?}"
        );

        let mut st_dml = setup_state();
        let v_dml = engine
            .analyze(
                "CREATE TABLE public.t (a integer, b integer);
                 CREATE TABLE public.u (b integer);
                 CREATE VIEW public.v AS SELECT t.a FROM public.t CROSS JOIN (SELECT b FROM public.u) s;
                 ALTER TABLE public.t ALTER COLUMN b TYPE bigint;
                 CREATE PROCEDURE public.p() LANGUAGE sql BEGIN ATOMIC UPDATE public.t SET a = (SELECT b); END;",
                &mut st_dml,
            )
            .unwrap();
        assert!(
            !v_dml.iter().any(|x| x.rule_id == "chain-conflict"),
            "{v_dml:?}"
        );
    }
}

#[test]
fn view_integer_literals_type_as_int_bigint_or_numeric_by_value() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
        CREATE VIEW v_int_types AS
            SELECT 0x7fffffff AS a, 0x80000000 AS b, 9223372036854775808 AS c;
        CREATE OR REPLACE VIEW v_int_types AS
            SELECT 1::integer AS a, 2::bigint AS b, 3::numeric AS c;
    ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "0x7fffffff -> integer, 0x80000000 -> bigint, 9223372036854775808 -> numeric must match on CREATE OR REPLACE VIEW, got: {v:#?}"
    );
}

#[test]
fn insert_on_conflict_rejects_tables_with_enabled_rules() {
    let engine = setup_engine();
    let mut state = setup_state();
    let setup_v = engine
        .analyze(
            "CREATE TABLE ruled_t (id int PRIMARY KEY, v text);
             CREATE RULE r_ins AS ON INSERT TO ruled_t DO INSTEAD NOTHING;",
            &mut state,
        )
        .unwrap();
    assert!(
        !setup_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "setup should succeed: {setup_v:#?}"
    );
    let v = engine
        .analyze(
            "INSERT INTO ruled_t (id, v) VALUES (1, 'a') ON CONFLICT (id) DO NOTHING;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("rules")),
        "INSERT ... ON CONFLICT on table with enabled rule must conflict: {v:#?}"
    );
}

#[test]
fn insert_select_where_checks_tx_added_enum_against_source_relation() {
    let engine = setup_engine();
    let mut state = setup_state();
    let setup_v = engine
        .analyze(
            "CREATE TYPE status_enum AS ENUM ('open');
             CREATE TABLE src_orders (id int, st status_enum);
             CREATE TABLE dst_archive (id int, label text);",
            &mut state,
        )
        .unwrap();
    assert!(
        !setup_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "setup should succeed: {setup_v:#?}"
    );
    let v = engine
        .analyze(
            "BEGIN;
             ALTER TYPE status_enum ADD VALUE 'archived';
             INSERT INTO dst_archive (id, label) SELECT id, 'done' FROM src_orders WHERE st = 'archived';
             COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "chain-conflict"),
        "INSERT ... SELECT ... WHERE using tx-added enum value on source table column must conflict: {v:#?}"
    );
}
