use super::*;

#[test]
fn renamed_check_dependencies_follow_rollback_and_drop() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE check_rename(id integer, CONSTRAINT old_check CHECK (id > 0));",
            &mut state,
        )
        .unwrap();
    let table = object_id("public", "check_rename");
    let edges_before = state.local.graph.edges().to_vec();
    engine
        .analyze(
            "BEGIN; ALTER TABLE check_rename RENAME CONSTRAINT old_check TO new_check; ROLLBACK;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.graph.edges(), edges_before.as_slice());
    assert!(
        state
            .local
            .constraints
            .contains_key(&(table.clone(), "old_check".into()))
    );
    engine
        .analyze(
            "ALTER TABLE check_rename RENAME CONSTRAINT old_check TO new_check;",
            &mut state,
        )
        .unwrap();
    assert!(state.local.graph.edges().iter().any(|edge| edge.dependent == table && matches!(&edge.kind, DependencyKind::ConstraintDependency { constraint_name, .. } if constraint_name == "new_check")));
    let findings = engine.analyze("ALTER TABLE check_rename DROP CONSTRAINT new_check; ALTER TABLE check_rename DROP COLUMN id;", &mut state).unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    assert!(
        !state
            .local
            .graph
            .edges()
            .iter()
            .any(|edge| edge.dependent == table
                && matches!(
                    edge.kind,
                    DependencyKind::ConstraintDependency { .. }
                        | DependencyKind::ConstraintOnRelation { .. }
                ))
    );
}

#[test]
fn unavailable_compression_method_stays_conservative_without_mutating_state() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze("CREATE TABLE compression_probe(value text);", &mut state)
        .unwrap();
    let findings = engine
        .analyze(
            "ALTER TABLE compression_probe ALTER COLUMN value SET COMPRESSION lz4;",
            &mut state,
        )
        .unwrap();

    assert!(findings.is_empty());
    let RelationOverlay::Present(relation) = state
        .get_relation(&object_id("public", "compression_probe"))
        .unwrap()
    else {
        panic!("missing relation")
    };
    assert_eq!(relation.get_column("value").unwrap().compression, None);
    assert_eq!(state.confidence(), &Confidence::Tainted);
    assert!(
        state
            .evidence()
            .iter()
            .any(|evidence| evidence.code == EvidenceCode::UnsupportedSemantics)
    );
}

#[test]
fn test_topology_table_basic() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
            .analyze(
                "CREATE TABLE t(id int); ALTER TABLE t ADD COLUMN name text; ALTER TABLE t RENAME COLUMN name TO full_name;",
                &mut state,
            )
            .unwrap();

    let rel = state.get_relation(&object_id("public", "t")).unwrap();
    if let RelationOverlay::Present(r) = rel {
        assert!(r.has_column("id"));
        assert!(r.has_column("full_name"));
        assert!(!r.has_column("name"));
    } else {
        panic!("relation should be present");
    }
}

#[test]
fn policies_require_existing_table_targets() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE VIEW protected_view AS SELECT 1 AS id;", &mut state)
        .unwrap();
    let violations = engine
        .analyze(
            "CREATE POLICY protected_policy ON protected_view USING (true);",
            &mut state,
        )
        .unwrap();

    assert!(violations.iter().any(|violation| {
        violation.rule_id == "chain-conflict" && violation.reason.contains("is not a table")
    }));
    let Some(RelationOverlay::Present(view)) = state
        .local
        .relations
        .get(&object_id("public", "protected_view"))
    else {
        panic!("view should remain present");
    };
    assert!(view.policies.is_empty());
}

#[test]
fn test_topology_drop_table() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE t(id int); DROP TABLE t;", &mut state)
        .unwrap();
    assert!(!state.relation_is_present(&object_id("public", "t")));
}

#[test]
fn cascade_drop_removes_constraints_on_cascade_dropped_relations() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE parent (id int) PARTITION BY LIST (id); CREATE TABLE child PARTITION OF parent FOR VALUES IN (1); ALTER TABLE child ADD CONSTRAINT child_check CHECK (id > 0); DROP TABLE parent CASCADE;",
                &mut state,
            )
            .unwrap();

    assert!(
        !state
            .local
            .constraints
            .contains_key(&(object_id("public", "child"), "child_check".to_string())),
        "constraints for cascade-dropped relations must not remain in state"
    );
}

#[test]
fn cascade_drop_removes_foreign_key_metadata_from_surviving_tables() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE TABLE parent (id integer PRIMARY KEY);
                 CREATE TABLE child (parent_id integer);
                 ALTER TABLE child ADD CONSTRAINT child_parent_fk
                    FOREIGN KEY (parent_id) REFERENCES parent(id);
                 DROP TABLE parent CASCADE;",
            &mut state,
        )
        .unwrap();

    let child = object_id("public", "child");
    assert!(state.relation_is_present(&child));
    assert!(
        !state
            .local
            .constraints
            .contains_key(&(child.clone(), "child_parent_fk".to_string())),
        "the surviving table must not retain a dropped foreign key"
    );
    assert!(!state.local.graph.edges().iter().any(|edge| {
        matches!(
            edge.kind,
            DependencyKind::ForeignKey {
                constraint_name: Some(ref name),
                ..
            } if name == "child_parent_fk"
        )
    }));
}

#[test]
fn failed_drop_table_keeps_owned_triggers_for_later_dependency_checks() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
            .analyze(
                "CREATE TABLE t(id int); CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$; CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f(); CREATE VIEW v AS SELECT * FROM t; DROP TABLE t; DROP FUNCTION f();",
                &mut state,
            )
            .unwrap();

    assert!(violations.iter().any(|violation| {
        violation.reason.contains("relation 'public.t")
            && violation.reason.contains("still has dependent objects")
    }));
    assert!(violations.iter().any(|violation| {
        violation
            .reason
            .contains("function 'public.f()' still has dependent triggers")
    }));
    assert!(state.relation_is_present(&object_id("public", "t")));
}

#[test]
fn test_topology_rename_table() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE TABLE a(id int); ALTER TABLE a RENAME TO b;",
            &mut state,
        )
        .unwrap();

    assert!(!state.relation_is_present(&object_id("public", "a")));
    assert!(state.relation_is_present(&object_id("public", "b")));
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::RenameTo
            ))
            .any(|e| e.dependent == object_id("public", "a")
                && e.referenced == object_id("public", "b"))
    );
}

#[test]
fn rename_back_to_original_name_does_not_loop_during_drop() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE a(id int); ALTER TABLE a RENAME TO b; ALTER TABLE b RENAME TO a; DROP TABLE a;",
                &mut state,
            )
            .unwrap();

    assert!(!state.relation_is_present(&object_id("public", "a")));
}

#[test]
fn inherit_provenance_preserves_other_parents_and_local_status() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine.analyze("CREATE TABLE p1(id integer); CREATE TABLE p2(id integer); CREATE TABLE child() INHERITS(p1,p2);", &mut state).unwrap();
    for (sql, count, local) in [
        ("ALTER TABLE child NO INHERIT p1;", 1, false),
        ("ALTER TABLE child NO INHERIT p2;", 0, true),
        ("ALTER TABLE child INHERIT p1;", 1, true),
    ] {
        let findings = engine.analyze(sql, &mut state).unwrap();
        assert!(
            !findings
                .iter()
                .any(|finding| finding.rule_id == "chain-conflict"),
            "{findings:?}"
        );
        let RelationOverlay::Present(relation) =
            &state.local.relations[&object_id("public", "child")]
        else {
            panic!("missing child")
        };
        let provenance = &relation.column_inheritance["id"];
        assert_eq!(
            (provenance.parent_count, provenance.is_local),
            (count, local),
            "{sql}"
        );
    }
}

#[test]
fn create_table_records_column_inheritance_provenance() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE p1 (id integer); CREATE TABLE p2 (id integer);
             CREATE TABLE inherited () INHERITS (p1, p2);
             CREATE TABLE local_child (id integer) INHERITS (p1);
             CREATE TABLE partitioned (id integer) PARTITION BY RANGE (id);
             CREATE TABLE part PARTITION OF partitioned FOR VALUES FROM (0) TO (10);",
            &mut state,
        )
        .unwrap();
    for (name, parent_count, is_local) in [
        ("p1", 0, true),
        ("inherited", 2, false),
        ("local_child", 1, true),
        ("part", 1, false),
    ] {
        let RelationOverlay::Present(relation) = &state.local.relations[&object_id("public", name)]
        else {
            panic!("missing relation")
        };
        let provenance = &relation.column_inheritance["id"];
        assert_eq!(
            (provenance.parent_count, provenance.is_local),
            (parent_count, is_local),
            "{name}"
        );
    }
}

#[test]
fn recursive_column_rename_updates_descendant_metadata_and_rolls_back() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent (id integer CHECK (id > 0));
             CREATE TABLE child () INHERITS (parent);
             CREATE INDEX child_id_idx ON child (id);
             BEGIN; ALTER TABLE parent RENAME COLUMN id TO renamed;",
            &mut state,
        )
        .unwrap();
    for name in ["parent", "child"] {
        let RelationOverlay::Present(relation) = &state.local.relations[&object_id("public", name)]
        else {
            panic!("missing {name}")
        };
        assert!(relation.has_column("renamed"));
        assert!(!relation.has_column("id"));
    }
    assert!(
        state
            .local
            .constraints
            .values()
            .filter(
                |constraint| constraint.table_id == object_id("public", "parent")
                    && constraint.kind == ConstraintKind::Check
            )
            .all(|constraint| constraint
                .definition
                .as_deref()
                .is_some_and(|definition| definition.contains("renamed")))
    );
    assert!(state.local.graph.edges().iter().any(|edge| edge.dependent == object_id("public", "child_id_idx")
            && matches!(&edge.kind, DependencyKind::IndexOnRelation { definition, .. } if definition.key_column_names() == ["renamed"])));
    engine.analyze("ROLLBACK;", &mut state).unwrap();
    for name in ["parent", "child"] {
        let RelationOverlay::Present(relation) = &state.local.relations[&object_id("public", name)]
        else {
            panic!("missing {name}")
        };
        assert!(relation.has_column("id"));
        assert!(!relation.has_column("renamed"));
    }
}

#[test]
fn only_column_rename_rejects_descendants_without_mutation() {
    let engine = setup_engine();
    for child_sql in [
        "CREATE TABLE child () INHERITS (parent);",
        "CREATE TABLE child PARTITION OF parent FOR VALUES FROM (0) TO (10);",
    ] {
        let mut state = setup_state();
        let parent_sql = if child_sql.contains("PARTITION") {
            "CREATE TABLE parent (id integer) PARTITION BY RANGE (id);"
        } else {
            "CREATE TABLE parent (id integer);"
        };
        engine
            .analyze(&format!("{parent_sql} {child_sql}"), &mut state)
            .unwrap();
        let findings = engine
            .analyze(
                "ALTER TABLE ONLY parent RENAME COLUMN id TO renamed;",
                &mut state,
            )
            .unwrap();
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == "chain-conflict"),
            "{findings:?}"
        );
        for name in ["parent", "child"] {
            let RelationOverlay::Present(relation) =
                &state.local.relations[&object_id("public", name)]
            else {
                panic!("missing relation")
            };
            assert!(relation.has_column("id"));
            assert!(!relation.has_column("renamed"));
        }
    }
}

#[test]
fn multi_parent_outside_cone_column_rename_is_rejected_without_mutation() {
    // child INHERITS (parent_a, parent_b).
    // Renaming parent_a.id while parent_b also owns child.id is blocked:
    // child.id has parent_count=2, but only 1 parent is in the rename cone.
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent_a (id integer);
                 CREATE TABLE parent_b (id integer);
                 CREATE TABLE child () INHERITS (parent_a, parent_b);",
            &mut state,
        )
        .unwrap();
    let relations_before = state.local.relations.clone();
    let findings = engine
        .analyze(
            "ALTER TABLE parent_a RENAME COLUMN id TO renamed;",
            &mut state,
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "expected chain-conflict finding; got: {findings:?}"
    );
    // Nothing mutated on any of the three relations.
    assert_eq!(state.local.relations, relations_before);
}

#[test]
fn multi_parent_both_in_cone_column_rename_succeeds() {
    // When both parents are renamed together (via two statements in the same
    // migration the simulator processes sequentially), the child rename goes
    // through cleanly because every parent is in the already-renamed set by
    // the time we process parent_b.  Model this via a single shared ancestor:
    // grandparent → (parent_a, parent_b) → child.
    // Renaming grandparent.id propagates to both parents and the child, all
    // of which are descendants of grandparent — all in the cone.
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE grandparent (id integer);
                 CREATE TABLE parent_a () INHERITS (grandparent);
                 CREATE TABLE parent_b () INHERITS (grandparent);
                 CREATE TABLE child () INHERITS (parent_a, parent_b);",
            &mut state,
        )
        .unwrap();
    engine
        .analyze(
            "ALTER TABLE grandparent RENAME COLUMN id TO renamed;",
            &mut state,
        )
        .unwrap();
    for name in ["grandparent", "parent_a", "parent_b", "child"] {
        let RelationOverlay::Present(relation) = &state.local.relations[&object_id("public", name)]
        else {
            panic!("missing {name}");
        };
        assert!(
            relation.has_column("renamed"),
            "{name} missing column 'renamed'"
        );
        assert!(
            !relation.has_column("id"),
            "{name} still has old column 'id'"
        );
    }
}

#[test]
fn parenthesized_plain_column_keys_deparse_as_bare_columns() {
    let engine = setup_engine();
    for (columns, keys, bound, expected) in [
        (
            "a integer",
            "((a))",
            "FROM (10) TO (20)",
            "(((a IS NOT NULL) AND (a >= 10) AND (a < 20)))",
        ),
        (
            "a integer, b integer",
            "((a), (b))",
            "FROM (0, 0) TO (10, 10)",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND ((a > 0) OR ((a = 0) AND (b >= 0))) AND ((a < 10) OR ((a = 10) AND (b < 10)))))",
        ),
        (
            "a integer, b integer",
            "(((a)), b)",
            "FROM (0, 0) TO (10, 10)",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND ((a > 0) OR ((a = 0) AND (b >= 0))) AND ((a < 10) OR ((a = 10) AND (b < 10)))))",
        ),
        (
            "a character varying(32), b integer",
            "((a), (b))",
            "FROM ('a', 0) TO ('m', 10)",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND (((a)::text > 'a'::character varying(32)) OR (((a)::text = 'a'::character varying(32)) AND (b >= 0))) AND (((a)::text < 'm'::character varying(32)) OR (((a)::text = 'm'::character varying(32)) AND (b < 10)))))",
        ),
    ] {
        let mut state = setup_state();
        let sql = format!(
            "CREATE TABLE parent ({columns}) PARTITION BY RANGE {keys};
                CREATE TABLE child PARTITION OF parent FOR VALUES {bound};
                ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;"
        );
        engine.analyze(&sql, &mut state).unwrap();
        assert_eq!(state.local.confidence, Confidence::Exact, "{keys}");
        let child_id = object_id("public", "child");
        let constraint = state
            .local
            .constraints
            .values()
            .find(|c| c.table_id == child_id && c.kind == ConstraintKind::Check)
            .unwrap();
        assert_eq!(constraint.definition.as_deref(), Some(expected), "{bound}");
    }
}

#[test]
fn inherited_column_rename_across_table_rename_chains() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE p (a integer, b text);
             CREATE TABLE c () INHERITS (p);
             CREATE TABLE gc () INHERITS (c);
             ALTER TABLE p RENAME TO p_renamed;
             ALTER TABLE c RENAME TO c_renamed;
             ALTER TABLE p_renamed RENAME TO p_final;
             ALTER TABLE p_final RENAME COLUMN b TO b_renamed;",
            &mut state,
        )
        .unwrap();

    let Some(RelationOverlay::Present(p_rel)) = state.get_relation(&object_id("public", "p_final"))
    else {
        panic!("p_final relation should be present");
    };
    assert!(p_rel.has_column("b_renamed"));
    assert!(!p_rel.has_column("b"));

    let Some(RelationOverlay::Present(c_rel)) =
        state.get_relation(&object_id("public", "c_renamed"))
    else {
        panic!("c_renamed relation should be present");
    };
    assert!(c_rel.has_column("b_renamed"));
    assert!(!c_rel.has_column("b"));

    let Some(RelationOverlay::Present(gc_rel)) = state.get_relation(&object_id("public", "gc"))
    else {
        panic!("gc relation should be present");
    };
    assert!(gc_rel.has_column("b_renamed"));
    assert!(!gc_rel.has_column("b"));

    assert_eq!(
        gc_rel
            .column_inheritance
            .get("b_renamed")
            .unwrap()
            .parent_count,
        1
    );
}

#[test]
fn create_table_inherits_copies_parent_columns_and_records_each_edge() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent_a (id integer);
                 CREATE TABLE parent_b (created_at timestamp);
                 CREATE TABLE child (local_value text) INHERITS (parent_a, parent_b);",
            &mut state,
        )
        .unwrap();

    let child = object_id("public", "child");
    assert!(matches!(
        state.get_relation(&child),
        Some(RelationOverlay::Present(relation))
            if relation.has_column("id")
                && relation.has_column("created_at")
                && relation.has_column("local_value")
    ));
    for parent in ["parent_a", "parent_b"] {
        assert!(state.local.graph.edges().iter().any(|edge| {
            matches!(edge.kind, DependencyKind::InheritanceOf)
                && edge.dependent == child
                && edge.referenced == object_id("public", parent)
        }));
    }
}

#[test]
fn create_table_inherits_merges_compatible_columns_and_rejects_conflicts() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE parent_a (id integer NOT NULL, value integer DEFAULT 7);
                 CREATE TABLE parent_b (id integer, value integer DEFAULT 7);
                 CREATE TABLE child (id integer, value integer DEFAULT 9)
                   INHERITS (parent_a, parent_b);",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "compatible inherited columns should merge: {findings:?}"
    );
    let Some(RelationOverlay::Present(child)) = state.get_relation(&object_id("public", "child"))
    else {
        panic!("merged child relation missing")
    };
    assert!(!child.get_column("id").expect("id").is_nullable);
    assert_eq!(
        child.get_column("value").expect("value").default,
        Some(safe_migrate::_internal::analysis::expr_ir::ExprIr::Literal(
            "9".to_string()
        ))
    );

    let mut conflicting = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE left_parent (id integer);
                 CREATE TABLE right_parent (id text);
                 CREATE TABLE broken () INHERITS (left_parent, right_parent);",
            &mut conflicting,
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict")
    );
    assert!(!conflicting.relation_is_present(&object_id("public", "broken")));
}

#[test]
fn inheritance_requires_and_merges_matching_check_definitions() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE parent_a (value integer, CONSTRAINT positive CHECK (value > 0));
                 CREATE TABLE parent_b (value integer, CONSTRAINT positive CHECK (value > 0));
                 CREATE TABLE child () INHERITS (parent_a, parent_b);
                 CREATE TABLE attached (value integer, CONSTRAINT positive CHECK (value > 0));
                 ALTER TABLE attached INHERIT parent_a;",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "matching inherited CHECK definitions should merge: {findings:?}"
    );
    assert_eq!(
        state
            .local
            .constraints
            .values()
            .filter(|constraint| {
                constraint.table_id == object_id("public", "child") && constraint.name == "positive"
            })
            .count(),
        1
    );

    let mut conflict = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE parent_a (value integer, CONSTRAINT positive CHECK (value > 0));
                 CREATE TABLE parent_b (value integer, CONSTRAINT positive CHECK (value >= 0));
                 CREATE TABLE broken () INHERITS (parent_a, parent_b);",
            &mut conflict,
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict")
    );
    assert!(!conflict.relation_is_present(&object_id("public", "broken")));

    let mut literal_case = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE parent_a (value text, CONSTRAINT same_name CHECK (value = 'A'));
                 CREATE TABLE parent_b (value text, CONSTRAINT same_name CHECK (value = 'a'));
                 CREATE TABLE broken () INHERITS (parent_a, parent_b);",
            &mut literal_case,
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict")
    );
    assert!(!literal_case.relation_is_present(&object_id("public", "broken")));
}

#[test]
fn create_table_like_copies_only_default_like_column_properties() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE source (id integer NOT NULL DEFAULT 42, note text);
                 CREATE TABLE copy (LIKE source);",
            &mut state,
        )
        .unwrap();

    let relation = state
        .get_relation(&object_id("public", "copy"))
        .expect("LIKE target relation");
    let RelationOverlay::Present(relation) = relation else {
        panic!("LIKE target should be present");
    };
    let id = relation.get_column("id").expect("copied id column");
    assert!(!id.is_nullable);
    assert_eq!(id.data_type.as_deref(), Some("integer"));
    assert!(id.default.is_none());
    assert!(id.default_expr_text.is_none());
}

#[test]
fn create_table_like_copies_each_supported_selected_property() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
            .analyze(
                "CREATE TABLE source (id integer NOT NULL DEFAULT 42, computed integer GENERATED ALWAYS AS (id + 1) STORED);
                 ALTER TABLE source ALTER COLUMN id SET STORAGE PLAIN;
                 ALTER TABLE source ALTER COLUMN id SET STATISTICS 100;
                 ALTER TABLE source ALTER COLUMN id SET (n_distinct = -0.25);
                 CREATE TABLE copy (LIKE source INCLUDING DEFAULTS INCLUDING GENERATED INCLUDING STORAGE INCLUDING STATISTICS);",
                &mut state,
            )
            .unwrap();

    let RelationOverlay::Present(relation) = state
        .get_relation(&object_id("public", "copy"))
        .expect("LIKE target relation")
    else {
        panic!("LIKE target should be present");
    };
    let id = relation.get_column("id").expect("copied id column");
    assert!(id.default.is_some());
    assert_eq!(id.storage.as_deref(), Some("PLAIN"));
    assert_eq!(id.statistics_target, None);
    assert!(id.options.is_empty());
    assert_eq!(
        relation
            .get_column("computed")
            .and_then(|column| column.generated),
        Some(true),
        "INCLUDING GENERATED must preserve generated-column state"
    );
    assert_eq!(
        relation
            .generated_columns
            .get("computed")
            .map(|state| state.kind),
        Some(safe_migrate::_internal::model::relation::GeneratedColumnKind::Stored)
    );
    assert!(state.local.graph.edges().iter().any(|edge| {
        matches!(
            &edge.kind,
            DependencyKind::ColumnGeneratedFrom { column, depends_on_column }
                if edge.dependent == object_id("public", "copy")
                    && column == "computed"
                    && depends_on_column == "id"
        )
    }));
}

#[test]
fn alter_table_options_update_and_reset_relation_state() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE entries (id integer);
                 ALTER TABLE entries SET (fillfactor = 70);
                 ALTER TABLE entries RESET (fillfactor);",
            &mut state,
        )
        .unwrap();
    let Some(RelationOverlay::Present(relation)) =
        state.get_relation(&object_id("public", "entries"))
    else {
        panic!("relation should be present");
    };
    assert!(!relation.table_options.contains_key("fillfactor"));
}

#[test]
fn column_metadata_defaults_clear_prior_overrides() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE entries (payload text);
                 ALTER TABLE entries ALTER COLUMN payload SET STORAGE MAIN;
                 ALTER TABLE entries ALTER COLUMN payload SET STORAGE DEFAULT;
                 ALTER TABLE entries ALTER COLUMN payload SET STATISTICS 450;
                 ALTER TABLE entries ALTER COLUMN payload SET STATISTICS DEFAULT;",
            &mut state,
        )
        .unwrap();
    let Some(RelationOverlay::Present(relation)) =
        state.get_relation(&object_id("public", "entries"))
    else {
        panic!("relation should be present");
    };
    let column = relation.get_column("payload").expect("payload column");
    assert_eq!(column.storage, None);
    assert_eq!(column.statistics_target, None);
}

#[test]
fn test_topology_foreign_key_graph() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE p(id int PRIMARY KEY); CREATE TABLE c(p_id int); ALTER TABLE c ADD CONSTRAINT fk FOREIGN KEY (p_id) REFERENCES p(id);",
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
                safe_migrate::_internal::analysis::graph::DependencyKind::ForeignKey { .. }
            ))
            .any(|fk| fk.dependent == object_id("public", "c")
                && fk.referenced == object_id("public", "p"))
    );

    engine
        .analyze("ALTER TABLE c DROP CONSTRAINT fk;", &mut state)
        .unwrap();
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|e| matches!(
                e.kind,
                safe_migrate::_internal::analysis::graph::DependencyKind::ForeignKey { .. }
            ))
            .count()
            == 0
    );
}

#[test]
fn select_into_projects_simple_source_columns_exactly() {
    let engine = setup_engine();
    let mut state = setup_state();

    let findings = engine
        .analyze(
            "CREATE TABLE source (id integer NOT NULL, name varchar(40));
                 SELECT id AS copied_id, name INTO snapshot FROM source;
                 ALTER TABLE snapshot DROP COLUMN name;",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "simple SELECT INTO should remain exact: {findings:?}"
    );
    assert_eq!(
        state.local.confidence,
        Confidence::Exact,
        "unexpected evidence: {:?}",
        state.evidence()
    );
    let Some(RelationOverlay::Present(snapshot)) =
        state.get_relation(&object_id("public", "snapshot"))
    else {
        panic!("SELECT INTO relation missing")
    };
    let copied_id = snapshot
        .get_column("copied_id")
        .expect("projected alias missing");
    assert_eq!(copied_id.data_type.as_deref(), Some("integer"));
    assert!(copied_id.is_nullable, "SELECT INTO does not copy NOT NULL");
    assert!(!snapshot.has_column("name"));
}

#[test]
fn a_column_list_longer_than_the_projection_is_a_conflict() {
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
                 CREATE VIEW v (x, y, z) AS SELECT a, b FROM t;"
        )
        .iter()
        .any(|reason| reason.contains("CREATE VIEW specifies more column names than columns")),
        "a view column list may not exceed the projection"
    );
    assert!(
        conflicts(
            "CREATE TABLE t (a int, b int);
                 CREATE MATERIALIZED VIEW m (x, y, z) AS SELECT a, b FROM t;"
        )
        .iter()
        .any(|reason| reason.contains("too many column names were specified")),
        "a materialized view column list may not exceed the projection"
    );
}

#[test]
fn test_state_storage_and_access_method() {
    let engine = setup_engine();
    let mut state = setup_state();

    assert!(engine
            .analyze(
                "CREATE TABLE t(id int); ALTER TABLE t ALTER COLUMN id SET STORAGE MAIN; ALTER TABLE t SET ACCESS METHOD heap;",
                &mut state,
            )
            .is_ok());
}

#[test]
fn set_storage_with_multiple_spaces_applies_cleanly() {
    let engine = setup_engine();
    let mut state = setup_state();

    assert!(
        engine
            .analyze(
                "CREATE TABLE t(id int); ALTER TABLE t ALTER COLUMN id SET    STORAGE MAIN;",
                &mut state,
            )
            .is_ok()
    );
}

#[test]
fn test_state_adds_named_check_constraint() {
    use safe_migrate::_internal::model::constraint::ConstraintKind;

    let engine = setup_engine();
    let mut cache = cache_with_table("public", "t_large", None);
    cache
        .relations
        .get_mut(&object_id("public", "t_large"))
        .expect("baseline table")
        .columns
        .push(Column {
            name: "id".to_string(),
            data_type: Some("integer".to_string()),
            type_id: None,
            is_nullable: true,
            default: None,
            avg_width: None,
            default_expr_text: None,
            type_modifier: Some(-1),
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        });
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);
    engine
        .analyze(
            "ALTER TABLE t_large ADD CONSTRAINT positive_id CHECK (id > 0);",
            &mut state,
        )
        .unwrap();

    let constraint = state
        .local
        .constraints
        .get(&(object_id("public", "t_large"), "positive_id".to_string()))
        .expect("check constraint should be represented");
    assert_eq!(constraint.kind, ConstraintKind::Check);
    assert!(constraint.validated);
    assert!(state.local.graph.edges().iter().any(|edge| {
        matches!(
            &edge.kind,
            safe_migrate::_internal::analysis::graph::DependencyKind::ConstraintDependency {
                constraint_name,
                columns,
            } if constraint_name == "positive_id" && columns == &["id".to_string()]
        )
    }));
}

#[test]
fn cached_check_dependency_blocks_drop_without_cascade_and_cleans_up_with_cascade() {
    let engine = setup_engine();
    let table = object_id("public", "accounts");
    let mut cache = cache_with_table("public", "accounts", None);
    cache
        .relations
        .get_mut(&table)
        .expect("baseline table")
        .columns
        .extend([
            Column {
                name: "id".to_string(),
                data_type: Some("integer".to_string()),
                type_id: None,
                is_nullable: false,
                default: None,
                avg_width: None,
                default_expr_text: None,
                type_modifier: Some(-1),
                storage: None,
                compression: None,
                statistics_target: None,
                options: Default::default(),
                generated: None,
            },
            Column {
                name: "note".to_string(),
                data_type: Some("text".to_string()),
                type_id: None,
                is_nullable: true,
                default: None,
                avg_width: None,
                default_expr_text: None,
                type_modifier: Some(-1),
                storage: None,
                compression: None,
                statistics_target: None,
                options: Default::default(),
                generated: None,
            },
        ]);
    cache.constraints.push(
        safe_migrate::_internal::model::constraint::ConstraintState {
            table_id: table.clone(),
            name: "accounts_note_check".to_string(),
            kind: ConstraintKind::Check,
            validated: true,
            enforced: true,
            definition: Some("note IS NOT NULL".to_string()),
            backing_index: None,
        },
    );
    cache
        .constraint_dependencies
        .push(ConstraintDependencyCache {
            table_id: table.clone(),
            constraint_name: "accounts_note_check".to_string(),
            columns: vec!["note".to_string()],
        });

    let mut drop_constraint_state =
        crate::_internal::analysis::state::AnalysisState::new(cache.clone());
    engine
        .analyze(
            "ALTER TABLE accounts DROP CONSTRAINT accounts_note_check;",
            &mut drop_constraint_state,
        )
        .unwrap();
    assert!(
        !drop_constraint_state
            .local
            .graph
            .edges()
            .iter()
            .any(|edge| {
                matches!(
                    edge.kind,
                    DependencyKind::ConstraintDependency { ref constraint_name, .. }
                        if constraint_name == "accounts_note_check"
                )
            })
    );

    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache.clone());
    let findings = engine
        .analyze("ALTER TABLE accounts DROP COLUMN note;", &mut state)
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict")
    );
    assert!(!matches!(
        state.get_relation(&table),
        Some(RelationOverlay::Present(relation)) if relation.has_column("note")
    ));
    assert!(
        !state
            .local
            .constraints
            .contains_key(&(table.clone(), "accounts_note_check".to_string()))
    );

    let mut cascade_state = crate::_internal::analysis::state::AnalysisState::new(cache);
    let findings = engine
        .analyze(
            "ALTER TABLE accounts DROP COLUMN note CASCADE;",
            &mut cascade_state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict")
    );
    assert!(!matches!(
        cascade_state.get_relation(&table),
        Some(RelationOverlay::Present(relation)) if relation.has_column("note")
    ));
    assert!(
        !cascade_state
            .local
            .constraints
            .contains_key(&(table, "accounts_note_check".to_string()))
    );
}

#[test]
fn test_state_adds_named_unique_constraint() {
    use safe_migrate::_internal::model::constraint::ConstraintKind;

    let engine = setup_engine();
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache_with_table(
        "public", "t_large", None,
    ));
    engine
        .analyze(
            "ALTER TABLE t_large ADD CONSTRAINT unique_id UNIQUE (id);",
            &mut state,
        )
        .unwrap();

    let constraint = state
        .local
        .constraints
        .get(&(object_id("public", "t_large"), "unique_id".to_string()))
        .expect("unique constraint should be represented");
    assert_eq!(constraint.kind, ConstraintKind::Unique);
    assert!(constraint.validated);
}

#[test]
fn foreign_key_not_valid_then_validate_updates_constraint_state() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent (id integer PRIMARY KEY);
                 CREATE TABLE child (parent_id integer);
                 ALTER TABLE child ADD CONSTRAINT child_parent_fk
                    FOREIGN KEY (parent_id) REFERENCES parent(id) NOT VALID;",
            &mut state,
        )
        .unwrap();

    let key = (object_id("public", "child"), "child_parent_fk".to_string());
    let constraint = state
        .local
        .constraints
        .get(&key)
        .expect("foreign key should be recorded");
    assert_eq!(constraint.kind, ConstraintKind::ForeignKey);
    assert!(!constraint.validated);

    engine
        .analyze(
            "ALTER TABLE child VALIDATE CONSTRAINT child_parent_fk;",
            &mut state,
        )
        .unwrap();
    assert!(state.local.constraints[&key].validated);
}

#[test]
fn missing_foreign_key_source_column_is_a_conflict() {
    let engine = setup_engine();
    let mut state = setup_state();
    let violations = engine
        .analyze(
            "CREATE TABLE parent (id integer PRIMARY KEY);
                 CREATE TABLE child (parent_id integer);
                 ALTER TABLE child ADD CONSTRAINT child_parent_fk
                    FOREIGN KEY (missing_parent_id) REFERENCES parent(id) NOT VALID;",
            &mut state,
        )
        .unwrap();

    assert!(violations.iter().any(|violation| {
        violation.rule_id == "chain-conflict" && violation.reason.contains("missing_parent_id")
    }));
    assert!(
        !state
            .local
            .constraints
            .contains_key(&(object_id("public", "child"), "child_parent_fk".to_string()))
    );
}

#[test]
fn create_table_foreign_keys_accept_inherited_source_columns() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE target (id integer PRIMARY KEY);
             CREATE TABLE base (parent_id integer);
             CREATE TABLE child (FOREIGN KEY (parent_id) REFERENCES target(id))
                INHERITS (base);
             CREATE TABLE base_like (parent_id integer);
             CREATE TABLE child_like (
                LIKE base_like INCLUDING ALL,
                FOREIGN KEY (parent_id) REFERENCES target(id)
             );
             CREATE TYPE address AS (parent_id integer);
             CREATE TABLE child_of OF address (
                FOREIGN KEY (parent_id) REFERENCES target(id)
             );
             CREATE TABLE parent_part (parent_id integer, id integer)
                PARTITION BY RANGE (id);
             CREATE TABLE child_part PARTITION OF parent_part (
                FOREIGN KEY (parent_id) REFERENCES target(id)
             ) FOR VALUES FROM (0) TO (10);",
            &mut state,
        )
        .unwrap();

    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    for table in ["child", "child_like", "child_of", "child_part"] {
        assert!(
            state.local.constraints.contains_key(&(
                object_id("public", table),
                format!("{table}_parent_id_fkey")
            )),
            "missing foreign key on {table}"
        );
    }
}

#[test]
fn self_referencing_foreign_key_accepts_inherited_columns() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE base (id integer);
             CREATE TABLE child (
                PRIMARY KEY (id),
                FOREIGN KEY (id) REFERENCES child(id)
             ) INHERITS (base);",
            &mut state,
        )
        .unwrap();

    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    assert!(
        state
            .local
            .constraints
            .contains_key(&(object_id("public", "child"), "child_id_fkey".to_string()))
    );
}

#[test]
fn create_table_records_inline_primary_key_and_table_unique_constraints() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE accounts (
                    id integer PRIMARY KEY,
                    tenant_id integer,
                    email text,
                    UNIQUE (tenant_id, email)
                );",
            &mut state,
        )
        .unwrap();

    let table_id = object_id("public", "accounts");
    let primary_key = state
        .local
        .constraints
        .get(&(table_id.clone(), "accounts_pkey".to_string()))
        .expect("inline primary key should be recorded");
    assert_eq!(primary_key.kind, ConstraintKind::PrimaryKey);
    assert!(primary_key.validated);

    let unique = state
        .local
        .constraints
        .get(&(table_id, "accounts_tenant_id_email_key".to_string()))
        .expect("table unique constraint should be recorded");
    assert_eq!(unique.kind, ConstraintKind::Unique);
    assert!(unique.validated);
}

#[test]
fn alter_table_generated_key_and_exclusion_names_use_columns() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE generated_names (email text, period int4range);
             ALTER TABLE generated_names ADD UNIQUE (email);
             ALTER TABLE generated_names
                ADD EXCLUDE USING gist (period WITH &&);",
            &mut state,
        )
        .unwrap();

    let table = object_id("public", "generated_names");
    for (name, kind) in [
        ("generated_names_email_key", ConstraintKind::Unique),
        ("generated_names_period_excl", ConstraintKind::Exclusion),
    ] {
        let constraint = state
            .local
            .constraints
            .get(&(table.clone(), name.to_string()))
            .unwrap_or_else(|| panic!("missing generated constraint {name}"));
        assert_eq!(constraint.kind, kind);
        assert_eq!(
            constraint.backing_index.as_ref(),
            Some(&object_id("public", name))
        );
    }
}

#[test]
fn create_table_generated_exclusion_name_uses_columns() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE generated_exclusion (
                period int4range,
                EXCLUDE USING gist (period WITH &&)
             );",
            &mut state,
        )
        .unwrap();

    let table = object_id("public", "generated_exclusion");
    let constraint = state
        .local
        .constraints
        .get(&(table, "generated_exclusion_period_excl".to_string()))
        .expect("generated exclusion constraint should use its key columns");
    assert_eq!(constraint.kind, ConstraintKind::Exclusion);
}

#[test]
fn drop_column_cascades_exclusion_constraint_referenced_in_where_and_include() {
    let engine = setup_engine();

    // Inline CREATE TABLE EXCLUDE constraint
    let mut create_state = setup_state();
    let inline_table = object_id("public", "reservations_inline");
    engine
        .analyze(
            "CREATE TABLE reservations_inline (
                period int4range,
                extra text,
                active boolean,
                EXCLUDE USING gist (period WITH &&) INCLUDE (extra) WHERE (active)
             );",
            &mut create_state,
        )
        .unwrap();
    assert!(
        create_state.local.constraints.contains_key(&(
            inline_table.clone(),
            "reservations_inline_period_excl".to_string()
        )),
        "inline EXCLUDE constraint must exist before DROP COLUMN CASCADE"
    );
    engine
        .analyze(
            "ALTER TABLE reservations_inline DROP COLUMN active CASCADE;",
            &mut create_state,
        )
        .unwrap();
    assert!(
        !create_state
            .local
            .constraints
            .contains_key(&(inline_table, "reservations_inline_period_excl".to_string())),
        "dropping a WHERE-referenced column with CASCADE should remove the inline EXCLUDE constraint"
    );

    // ALTER TABLE ADD CONSTRAINT EXCLUDE
    let mut alter_state = setup_state();
    let alter_table = object_id("public", "reservations_alter");
    engine
        .analyze(
            "CREATE TABLE reservations_alter (
                period int4range,
                extra text,
                active boolean
             );
             ALTER TABLE reservations_alter
                ADD CONSTRAINT reservations_alter_excl
                EXCLUDE USING gist (period WITH &&) INCLUDE (extra) WHERE (active);",
            &mut alter_state,
        )
        .unwrap();
    assert!(
        alter_state
            .local
            .constraints
            .contains_key(&(alter_table.clone(), "reservations_alter_excl".to_string())),
        "altered EXCLUDE constraint must exist before DROP COLUMN CASCADE"
    );
    engine
        .analyze(
            "ALTER TABLE reservations_alter DROP COLUMN extra CASCADE;",
            &mut alter_state,
        )
        .unwrap();
    assert!(
        !alter_state
            .local
            .constraints
            .contains_key(&(alter_table, "reservations_alter_excl".to_string())),
        "dropping an INCLUDE-referenced column with CASCADE should remove the altered EXCLUDE constraint"
    );
}

#[test]
fn create_table_records_inline_foreign_key_check_and_exclusion_constraints() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent (id integer PRIMARY KEY);
                 CREATE TABLE reservations (
                    id integer,
                    parent_id integer,
                    period int4range,
                    CONSTRAINT reservations_parent_fk
                        FOREIGN KEY (parent_id) REFERENCES parent(id),
                    CONSTRAINT reservations_id_check CHECK (id > 0),
                    CONSTRAINT reservations_period_excl
                        EXCLUDE USING gist (period WITH &&)
                 );",
            &mut state,
        )
        .unwrap();

    let table = object_id("public", "reservations");
    for (name, kind) in [
        ("reservations_parent_fk", ConstraintKind::ForeignKey),
        ("reservations_id_check", ConstraintKind::Check),
        ("reservations_period_excl", ConstraintKind::Exclusion),
    ] {
        assert_eq!(
            state
                .local
                .constraints
                .get(&(table.clone(), name.to_string()))
                .map(|constraint| constraint.kind),
            Some(kind),
            "missing inline constraint {name}"
        );
    }
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.dependent == table
            && matches!(
                edge.kind,
                DependencyKind::ForeignKey {
                    constraint_name: Some(ref name),
                    ..
                } if name == "reservations_parent_fk"
            )
    }));
}

#[test]
fn create_table_preserves_explicit_constraint_names_and_avoids_generated_collisions() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE accounts (
                    id integer CONSTRAINT accounts_primary PRIMARY KEY,
                    email text CONSTRAINT accounts_email_unique UNIQUE,
                    a_b integer,
                    c integer,
                    a integer,
                    b_c integer,
                    UNIQUE (a_b, c),
                    UNIQUE (a, b_c)
                );",
            &mut state,
        )
        .unwrap();

    let table = object_id("public", "accounts");
    for (name, kind) in [
        ("accounts_primary", ConstraintKind::PrimaryKey),
        ("accounts_email_unique", ConstraintKind::Unique),
        ("accounts_a_b_c_key", ConstraintKind::Unique),
        ("accounts_a_b_c_key1", ConstraintKind::Unique),
    ] {
        assert_eq!(
            state
                .local
                .constraints
                .get(&(table.clone(), name.to_string()))
                .map(|constraint| constraint.kind),
            Some(kind),
            "missing constraint {name}"
        );
    }
}

#[test]
fn generated_check_names_avoid_other_tables_in_same_schema() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE SCHEMA other;
             CREATE TABLE other.holder (id integer
                 CONSTRAINT target_id_check CHECK (id > 0)
                 CONSTRAINT target_id_check1 CHECK (id < 100));
             CREATE TABLE public.holder (id integer CONSTRAINT target_id_check CHECK (id > 0));
             CREATE TABLE public.target (id integer CHECK (id > 0));
             CREATE TABLE other.target (id integer CHECK (id > 0));",
            &mut state,
        )
        .unwrap();
    for (schema, name) in [
        ("public", "target_id_check1"),
        ("other", "target_id_check2"),
    ] {
        assert!(
            state
                .local
                .constraints
                .contains_key(&(object_id(schema, "target"), name.into()))
        );
    }
}

#[test]
fn check_names_use_one_distinct_column_for_create_and_alter() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE check_names (id integer, other integer,
                CHECK (id > 0 AND id < 100), CHECK (id < other));
             ALTER TABLE check_names ADD CHECK (id > 1 AND id < 99);",
            &mut state,
        )
        .unwrap();
    let table = object_id("public", "check_names");
    for name in [
        "check_names_id_check",
        "check_names_check",
        "check_names_id_check1",
    ] {
        assert!(
            state
                .local
                .constraints
                .contains_key(&(table.clone(), name.into())),
            "missing {name}"
        );
    }
    let findings = engine
        .analyze(
            "ALTER TABLE check_names DROP CONSTRAINT check_names_id_check1;
             ALTER TABLE check_names RENAME CONSTRAINT check_names_id_check TO bounded_id;",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
}

#[test]
fn generated_constraint_names_follow_postgres_identifier_length_limit() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwx (
                    abcdefghijklmnopqrstuvwxyzabcd integer UNIQUE
                );",
            &mut state,
        )
        .unwrap();

    let table = object_id(
        "public",
        "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwx",
    );
    let expected = "abcdefghijklmnopqrstuvwxyzabc_abcdefghijklmnopqrstuvwxyzabc_key".to_string();
    assert_eq!(expected.len(), 63);
    assert!(state.local.constraints.contains_key(&(table, expected)));
}

#[test]
fn exclusion_constraint_is_recorded_and_reported() {
    let engine = setup_engine();
    let table_id = object_id("public", "reservations");
    let mut relation = RelationState::new(
        table_id.clone(),
        object_id("public", "postgres"),
        0,
        Some(500_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    relation
        .columns
        .push(safe_migrate::_internal::model::column::Column {
            name: "period".to_string(),
            data_type: Some("int4range".to_string()),
            type_id: None,
            is_nullable: true,
            default: None,
            avg_width: None,
            default_expr_text: None,
            type_modifier: None,
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        });
    let mut cache = synced_cache();
    cache.insert_baseline(table_id, relation);
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "ALTER TABLE reservations ADD CONSTRAINT no_overlap
                    EXCLUDE USING gist (period WITH &&);",
            &mut state,
        )
        .unwrap();

    assert!(
        violations
            .iter()
            .any(|violation| violation.rule_id == "blocking-index-constraint")
    );
    assert_eq!(
        state.local.constraints[&(
            object_id("public", "reservations"),
            "no_overlap".to_string()
        )]
            .kind,
        ConstraintKind::Exclusion
    );
}

#[test]
fn a_written_default_opclass_matches_an_omitted_one() {
    // Verified live: PostgreSQL records opclass OID 3126 for both
    // `CREATE INDEX ... (note)` and `CREATE INDEX ... (note text_ops)`,
    // and attaches one to the other. The simulator must agree, or it
    // rejects an attachment PostgreSQL accepts.
    let (state, violations) = attach_fixture(
        "CREATE TABLE p (a integer, note text) PARTITION BY RANGE (a);
             CREATE TABLE c (a integer, note text);
             ALTER TABLE p ATTACH PARTITION c FOR VALUES FROM (0) TO (10);
             CREATE INDEX c_note ON c (note text_ops);
             CREATE INDEX p_note ON p (note);
             ALTER INDEX p_note ATTACH PARTITION c_note;",
    );
    assert!(
        state.local.graph.edges().iter().any(|edge| matches!(
            edge.kind,
            DependencyKind::IndexPartitionOf
        ) && edge.dependent
            == object_id("public", "c_note")
            && edge.referenced == object_id("public", "p_note")),
        "an explicit default opclass must attach like an omitted one, got {violations:?}"
    );
}

#[test]
fn dropping_a_column_removes_it() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE t (id integer, doomed text, keep text);",
            &mut state,
        )
        .unwrap();
    assert!(state.relation_is_present(&object_id("public", "t")));
    engine
        .analyze("ALTER TABLE t DROP COLUMN doomed;", &mut state)
        .unwrap();
    let columns = state
        .local
        .relations
        .get(&object_id("public", "t"))
        .and_then(|o| match o {
            RelationOverlay::Present(r) => {
                Some(r.columns.iter().map(|c| c.name.clone()).collect::<Vec<_>>())
            }
            _ => None,
        })
        .unwrap_or_default();
    assert_eq!(columns, ["id", "keep"], "dropped column must be gone");
}

#[test]
fn dropping_a_column_works_alongside_a_pg18_not_null_constraint() {
    let tid = object_id("public", "t");
    let mut state = setup_state();
    state.pg_version_num = Some(180_006);
    setup_engine()
        .analyze(
            "CREATE TABLE t (id integer NOT NULL, doomed text);
                 ALTER TABLE t DROP COLUMN doomed;",
            &mut state,
        )
        .unwrap();
    let columns = state
        .local
        .relations
        .get(&tid)
        .and_then(|overlay| match overlay {
            RelationOverlay::Present(rel) => Some(
                rel.columns
                    .iter()
                    .map(|c| c.name.clone())
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    assert_eq!(columns, ["id"], "dropped column must be gone");
}

#[test]
fn foreign_table_accepts_the_statements_postgres_accepts() {
    let id = object_id("public", "remote_t");
    let mut cache = synced_cache();
    cache.insert_baseline(
        id.clone(),
        RelationState::new(
            id.clone(),
            object_id("public", "owner"),
            0,
            None,
            RelationKind::ForeignTable,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);

    let alter = Mutation::AlterTable(AlterTable {
        id: id.clone(),
        only: false,
        if_exists: false,
        action: AlterTableActionMutation::AddColumn {
            name: "extra".to_string(),
            ty: Some("integer".to_string()),
            if_not_exists: false,
            not_null: false,
            default: None,
            depends_on: None,
            generation: crate::_internal::analysis::facts::ColumnGeneration::Ordinary,
            identity_sequence: None,
            generated_expr: None,
            generated_expr_sql: None,
        },
    });
    assert!(
        matches!(state.apply(&alter, None), MutationResult::Applied),
        "ALTER TABLE is accepted on a foreign table"
    );
}

#[test]
fn drop_table_still_rejects_a_foreign_table() {
    let id = object_id("public", "remote_t");
    let mut cache = synced_cache();
    cache.insert_baseline(
        id.clone(),
        RelationState::new(
            id.clone(),
            object_id("public", "owner"),
            0,
            None,
            RelationKind::ForeignTable,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);

    let drop = Mutation::DropTable(DropTable {
        ids: vec![id],
        if_exists: false,
        cascade: false,
    });
    assert!(
        matches!(state.apply(&drop, None), MutationResult::Conflict { .. }),
        "the server answers DROP TABLE with 'is not a table'"
    );
}

#[test]
fn create_table_rejects_duplicate_columns_and_merges_typed_and_partition_options() {
    let engine = setup_engine();
    let mut state = setup_state();

    let duplicate = engine
        .analyze("CREATE TABLE public.dup_t (x int, x int);", &mut state)
        .unwrap();
    assert!(
        duplicate.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason.contains("column \"x\" specified more than once")
        }),
        "duplicate columns must report a chain conflict without panicking: {duplicate:?}"
    );

    let typed = engine
        .analyze(
            "CREATE TYPE public.comp_opts AS (x int, y text);
             CREATE TABLE public.typed_opts OF public.comp_opts (x WITH OPTIONS NOT NULL DEFAULT 1);",
            &mut state,
        )
        .unwrap();
    assert!(
        !typed.iter().any(|v| v.rule_id == "chain-conflict"),
        "valid typed table WITH OPTIONS must succeed: {typed:?}"
    );
    let Some(RelationOverlay::Present(typed_rel)) = state
        .local
        .relations
        .get(&object_id("public", "typed_opts"))
    else {
        panic!("typed_opts relation must exist");
    };
    let x_col = typed_rel.get_column("x").expect("column x must exist");
    assert!(!x_col.is_nullable, "WITH OPTIONS NOT NULL must apply to x");
    assert!(
        x_col.default.is_some(),
        "WITH OPTIONS DEFAULT must apply to x"
    );

    let missing_typed = engine
        .analyze(
            "CREATE TABLE public.typed_bad OF public.comp_opts (missing_col WITH OPTIONS NOT NULL);",
            &mut state,
        )
        .unwrap();
    assert!(
        missing_typed.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason.contains("column \"missing_col\" does not exist")
        }),
        "WITH OPTIONS on a nonexistent composite attribute must conflict: {missing_typed:?}"
    );

    let partition_opts = engine
        .analyze(
            "CREATE TABLE public.p_opts (x int, y text) PARTITION BY LIST (x);
             CREATE TABLE public.c_opts PARTITION OF public.p_opts (y WITH OPTIONS NOT NULL) FOR VALUES IN (1);",
            &mut state,
        )
        .unwrap();
    assert!(
        !partition_opts.iter().any(|v| v.rule_id == "chain-conflict"),
        "valid partition WITH OPTIONS must succeed: {partition_opts:?}"
    );
    let Some(RelationOverlay::Present(part_rel)) =
        state.local.relations.get(&object_id("public", "c_opts"))
    else {
        panic!("c_opts relation must exist");
    };
    assert!(
        !part_rel.get_column("y").expect("column y").is_nullable,
        "partition WITH OPTIONS NOT NULL must mark column y non-null"
    );
}

#[test]
fn set_access_method_is_rejected_on_postgresql_14_and_accepted_on_15_plus() {
    let engine = setup_engine();
    let mut pg14_cache = synced_cache();
    pg14_cache.pg_version_num = Some(140_000);
    let mut pg14_state = crate::_internal::analysis::state::AnalysisState::new(pg14_cache);
    let pg14_findings = engine
        .analyze(
            "CREATE TABLE public.am_t (id int);
             ALTER TABLE public.am_t SET ACCESS METHOD heap;",
            &mut pg14_state,
        )
        .unwrap();
    assert!(
        pg14_findings.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("SET ACCESS METHOD requires PostgreSQL 15 or later")
        }),
        "PG 14 must reject SET ACCESS METHOD: {pg14_findings:?}"
    );

    let mut pg15_cache = synced_cache();
    pg15_cache.pg_version_num = Some(150_000);
    let mut pg15_state = crate::_internal::analysis::state::AnalysisState::new(pg15_cache);
    let pg15_findings = engine
        .analyze(
            "CREATE TABLE public.am_t (id int);
             ALTER TABLE public.am_t SET ACCESS METHOD heap;",
            &mut pg15_state,
        )
        .unwrap();
    assert!(
        !pg15_findings.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 15 must accept SET ACCESS METHOD: {pg15_findings:?}"
    );
}

#[test]
fn set_generated_expression_validates_version_gate_and_virtual_constraints() {
    let engine = setup_engine();
    let mut pg16_cache = synced_cache();
    pg16_cache.pg_version_num = Some(160_000);
    let mut pg16_state = crate::_internal::analysis::state::AnalysisState::new(pg16_cache);
    let pg16_findings = engine
        .analyze(
            "CREATE TABLE public.gen_t (a int, b int GENERATED ALWAYS AS (a + 1) STORED);
             ALTER TABLE public.gen_t ALTER COLUMN b SET EXPRESSION AS (a + 2);",
            &mut pg16_state,
        )
        .unwrap();
    assert!(
        pg16_findings.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("SET EXPRESSION requires PostgreSQL 17 or later")
        }),
        "PG 16 must reject SET EXPRESSION: {pg16_findings:?}"
    );

    let mut pg18_cache = synced_cache();
    pg18_cache.pg_version_num = Some(180_000);
    let mut pg18_state = crate::_internal::analysis::state::AnalysisState::new(pg18_cache);
    let virtual_check_findings = engine
        .analyze(
            "CREATE TABLE public.v_gen_t (
                 a int,
                 b int GENERATED ALWAYS AS (a + 1) VIRTUAL,
                 CONSTRAINT b_pos CHECK (b > 0)
             );
             ALTER TABLE public.v_gen_t ALTER COLUMN b SET EXPRESSION AS (a + 2);",
            &mut pg18_state,
        )
        .unwrap();
    assert!(
        virtual_check_findings.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason.contains("ALTER TABLE / SET EXPRESSION is not supported for virtual generated columns in tables with check constraints")
        }),
        "SET EXPRESSION on virtual generated column with CHECK constraint must conflict: {virtual_check_findings:?}"
    );
}

#[test]
fn set_persistence_enforces_foreign_key_and_publication_invariants() {
    let engine = setup_engine();
    let mut pub_state = crate::_internal::analysis::state::AnalysisState::new(synced_cache());
    let pub_findings = engine
        .analyze(
            "CREATE TABLE public.pub_t (id int PRIMARY KEY);
             CREATE PUBLICATION p1 FOR TABLE public.pub_t;
             ALTER TABLE public.pub_t SET UNLOGGED;",
            &mut pub_state,
        )
        .unwrap();
    assert!(
        pub_findings.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason.contains("cannot change table \"public.pub_t\" to unlogged because it is part of a publication")
        }),
        "SET UNLOGGED on a published table must conflict: {pub_findings:?}"
    );

    let mut fk_state = crate::_internal::analysis::state::AnalysisState::new(synced_cache());
    let fk_findings = engine
        .analyze(
            "CREATE TABLE public.parent_logged (id int PRIMARY KEY);
             CREATE TABLE public.child_logged (id int REFERENCES public.parent_logged(id));
             ALTER TABLE public.parent_logged SET UNLOGGED;",
            &mut fk_state,
        )
        .unwrap();
    assert!(
        fk_findings.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("could not change table \"public.parent_logged\" to unlogged")
        }),
        "SET UNLOGGED on a table referenced by a permanent foreign key must conflict: {fk_findings:?}"
    );
}

#[test]
fn create_alter_drop_statistics_and_analyze_update_relation_state() {
    let engine = setup_engine();
    let mut state = crate::_internal::analysis::state::AnalysisState::new(synced_cache());
    let findings = engine
        .analyze(
            "CREATE TABLE public.stats_t (a int, b int, c text);
             CREATE STATISTICS public.s_ab (dependencies, ndistinct) ON a, b FROM public.stats_t;
             CREATE STATISTICS IF NOT EXISTS public.s_ab (dependencies) ON a, b FROM public.stats_t;
             ALTER STATISTICS public.s_ab SET STATISTICS 250;
             ALTER STATISTICS public.s_ab RENAME TO s_ab_renamed;
             ANALYZE public.stats_t(a, b);",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings.iter().any(|v| v.rule_id == "chain-conflict"),
        "valid CREATE/ALTER STATISTICS and ANALYZE must not conflict: {findings:?}"
    );
    let Some(RelationOverlay::Present(rel)) =
        state.local.relations.get(&object_id("public", "stats_t"))
    else {
        panic!("stats_t must exist");
    };
    let stat = rel
        .extended_statistics
        .get(&object_id("public", "s_ab_renamed"))
        .expect("s_ab_renamed must be present on stats_t");
    assert_eq!(stat.kinds, vec!["f".to_string(), "d".to_string()]);
    assert_eq!(stat.columns, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(stat.target, Some(250));
    assert!(
        !rel.is_stale(),
        "ANALYZE public.stats_t must clear stale statistics state"
    );

    let drop_findings = engine
        .analyze("DROP STATISTICS public.s_ab_renamed;", &mut state)
        .unwrap();
    assert!(
        !drop_findings.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP STATISTICS must succeed: {drop_findings:?}"
    );
    let Some(RelationOverlay::Present(rel_after)) =
        state.local.relations.get(&object_id("public", "stats_t"))
    else {
        panic!("stats_t must exist");
    };
    assert!(rel_after.extended_statistics.is_empty());
}

#[test]
fn generated_column_rejects_system_user_as_non_immutable_but_allows_quoted_column() {
    let engine = setup_engine();
    let mut state = setup_state();
    let bad = "
        CREATE TABLE t_sysuser (
            id int,
            who text GENERATED ALWAYS AS (system_user) STORED
        );
    ";
    let v = engine.analyze(bad, &mut state).unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "chain-conflict"),
        "unquoted SYSTEM_USER in GENERATED STORED column must conflict as non-immutable, got: {v:#?}"
    );

    let mut state_ok = setup_state();
    let ok = r#"
        CREATE TABLE t_sysuser_col (
            "system_user" text,
            copy_val text GENERATED ALWAYS AS ("system_user") STORED
        );
    "#;
    let v_ok = engine.analyze(ok, &mut state_ok).unwrap();
    assert!(
        !v_ok.iter().any(|x| x.rule_id == "chain-conflict"),
        "quoted \"system_user\" column ref must be allowed in GENERATED STORED, got: {v_ok:#?}"
    );
}

#[test]
fn drop_then_create_table_if_not_exists_creates_fresh_table() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
        CREATE TABLE t_recreate (old_col int);
        DROP TABLE t_recreate;
        CREATE TABLE IF NOT EXISTS t_recreate (new_col text);
        ALTER TABLE t_recreate ALTER COLUMN new_col SET NOT NULL;
    ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "DROP followed by CREATE TABLE IF NOT EXISTS must create new_col cleanly, got: {v:#?}"
    );
}

#[test]
fn truncate_cascade_does_not_pull_traditional_inherits_child_of_fk_target() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
        CREATE TABLE a (id int PRIMARY KEY);
        CREATE TABLE b (id int PRIMARY KEY, a_id int REFERENCES a(id));
        CREATE TABLE c (extra text) INHERITS (b);
        TRUNCATE a CASCADE;
    ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "TRUNCATE a CASCADE with unrelated INHERITS child c must succeed, got: {v:#?}"
    );
    let lock_finding = v
        .iter()
        .find(|x| x.rule_id == "lock-risk" && x.sql.as_deref() == Some("TRUNCATE a CASCADE;"))
        .expect("expected lock-risk finding for TRUNCATE a CASCADE");
    assert!(
        !lock_finding.reason.contains("public.c"),
        "TRUNCATE a CASCADE must not report traditional INHERITS child c: {}",
        lock_finding.reason
    );
}

#[test]
fn double_quoted_u_ampersand_identifier_is_not_unicode_decoded() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = r#"
        CREATE TABLE "U&""x""" (id int);
        ALTER TABLE "U&""x""" ADD COLUMN name text;
        CREATE TABLE U&"a\0062" (id int);
        ALTER TABLE "ab" ADD COLUMN ok bool;
    "#;
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "quoted U&\"x\" and U&\"a\\0062\" must resolve distinctly without double-decoding, got: {v:#?}"
    );
    assert!(
        state.local.relations.contains_key(
            &safe_migrate::_internal::ast::identifiers::ObjectId::new("public", "U&\"x\"")
        ),
        "literal identifier U&\"x\" must exist in state"
    );
    assert!(
        state.local.relations.contains_key(
            &safe_migrate::_internal::ast::identifiers::ObjectId::new("public", "ab")
        ),
        "unicode-decoded identifier ab must exist in state"
    );
}

#[test]
fn quoted_immutable_system_user_function_allowed_in_generated_column() {
    let engine = setup_engine();
    let mut state = setup_state();
    let ok = r#"
        CREATE FUNCTION "system_user"() RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT 'ok' $$;
        CREATE TABLE t_quoted_su_ok (
            id int,
            v text GENERATED ALWAYS AS ("system_user"()) STORED
        );
    "#;
    let v_ok = engine.analyze(ok, &mut state).unwrap();
    assert!(
        !v_ok.iter().any(|x| x.rule_id == "chain-conflict"),
        "quoted IMMUTABLE \"system_user\"() must be allowed in GENERATED STORED, got: {v_ok:#?}"
    );

    let bad_volatile = r#"
        CREATE FUNCTION "system_user"(int) RETURNS text LANGUAGE sql VOLATILE AS $$ SELECT 'no' $$;
        CREATE TABLE t_quoted_su_bad (
            id int,
            v text GENERATED ALWAYS AS ("system_user"(id)) STORED
        );
    "#;
    let v_vol = engine.analyze(bad_volatile, &mut state).unwrap();
    assert!(
        v_vol
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("immutable")),
        "quoted VOLATILE \"system_user\"(int) must still conflict in GENERATED STORED, got: {v_vol:#?}"
    );

    let bad_builtin = r#"
        CREATE TABLE t_unquoted_su (
            id int,
            v text GENERATED ALWAYS AS (SYSTEM_USER) STORED
        );
    "#;
    let v_bi = engine.analyze(bad_builtin, &mut state).unwrap();
    assert!(
        v_bi.iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("immutable")),
        "unquoted SYSTEM_USER must still conflict in GENERATED STORED, got: {v_bi:#?}"
    );

    let bad_quoted_builtins = r#"
        CREATE TABLE t_quoted_now (
            id int,
            ts timestamptz GENERATED ALWAYS AS ("now"()) STORED
        );
        CREATE TABLE t_quoted_random (
            id int,
            r double precision GENERATED ALWAYS AS ("random"()) STORED
        );
    "#;
    let v_qb = engine.analyze(bad_quoted_builtins, &mut state).unwrap();
    let qb_conflicts: Vec<_> = v_qb
        .iter()
        .filter(|x| x.rule_id == "chain-conflict" && x.reason.contains("immutable"))
        .collect();
    assert_eq!(
        qb_conflicts.len(),
        2,
        "quoted \"now\"() and \"random\"() must still conflict in GENERATED STORED, got: {v_qb:#?}"
    );
}

#[test]
fn drop_column_cascade_cleans_descendant_policies_relation_triggers_and_generated_not_null() {
    let engine = setup_engine();
    let mut state = setup_state();
    state.pg_version_num = Some(180_000);
    let setup = "
        CREATE FUNCTION noop_trig() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
        CREATE TABLE parent_c (
            id int,
            val int,
            gen_val int GENERATED ALWAYS AS (val + 1) STORED,
            NOT NULL gen_val
        ) PARTITION BY RANGE (id);
        CREATE TABLE child_c PARTITION OF parent_c FOR VALUES FROM (0) TO (100);
        CREATE POLICY child_pol ON child_c FOR SELECT USING (val > 0);
        CREATE TRIGGER trg_val BEFORE UPDATE OF val ON parent_c FOR EACH ROW EXECUTE FUNCTION noop_trig();
    ";
    let v_setup = engine.analyze(setup, &mut state).unwrap();
    assert!(
        !v_setup.iter().any(|x| x.rule_id == "chain-conflict"),
        "setup should succeed: {v_setup:#?}"
    );
    let parent_id = object_id("public", "parent_c");
    assert!(
        state.local.constraints.iter().any(|((tid, cname), c)| {
            *tid == parent_id && c.kind == ConstraintKind::NotNull && cname.contains("gen_val")
        }),
        "NotNull constraint for generated column must exist before DROP COLUMN CASCADE: {:?}",
        state.local.constraints
    );

    let v_drop = engine
        .analyze("ALTER TABLE parent_c DROP COLUMN val CASCADE;", &mut state)
        .unwrap();
    assert!(
        !v_drop.iter().any(|x| x.rule_id == "chain-conflict"),
        "DROP COLUMN CASCADE should succeed: {v_drop:#?}"
    );

    // Descendant policy referencing val must be cleaned up.
    let Some(RelationOverlay::Present(child_rel)) =
        state.local.relations.get(&object_id("public", "child_c"))
    else {
        panic!("child_c must remain present");
    };
    assert!(
        !child_rel.policies.contains("child_pol"),
        "descendant policy referencing dropped column must be removed on CASCADE"
    );

    // Relation trigger list must not retain the cascaded trigger name.
    let Some(RelationOverlay::Present(parent_rel)) =
        state.local.relations.get(&object_id("public", "parent_c"))
    else {
        panic!("parent_c must remain present");
    };
    assert!(
        !parent_rel.triggers.contains("trg_val"),
        "cascaded trigger name must be removed from parent_rel.triggers"
    );

    // NotNull constraint on the cascaded generated column must be removed.
    assert!(
        !state.local.constraints.iter().any(|((tid, cname), c)| {
            *tid == parent_id && c.kind == ConstraintKind::NotNull && cname.contains("gen_val")
        }),
        "NotNull constraint for cascaded generated column must be removed: {:?}",
        state.local.constraints
    );
}

#[test]
fn foreign_key_type_compatibility_is_consistent_across_create_alter_and_set_type() {
    let engine = setup_engine();

    // time vs timetz are distinct families in PostgreSQL and must be rejected on CREATE TABLE FK.
    let mut bad_state = setup_state();
    let v_bad = engine
        .analyze(
            "CREATE TABLE p_fk (id int PRIMARY KEY, t time UNIQUE);
             CREATE TABLE c_fk (ts timetz REFERENCES p_fk(t));",
            &mut bad_state,
        )
        .unwrap();
    assert!(
        v_bad.iter().any(|x| x.rule_id == "chain-conflict"),
        "timetz referencing time must conflict: {v_bad:#?}"
    );

    // int -> numeric is allowed under unified numeric family, whereas int -> text conflicts.
    let mut set_type_state = setup_state();
    let v_num = engine
        .analyze(
            "CREATE TABLE p_fk (id int PRIMARY KEY);
             CREATE TABLE c_fk (pid int REFERENCES p_fk(id));
             ALTER TABLE c_fk ALTER COLUMN pid TYPE numeric;",
            &mut set_type_state,
        )
        .unwrap();
    assert!(
        !v_num.iter().any(|x| x.rule_id == "chain-conflict"),
        "ALTER COLUMN TYPE int -> numeric on FK column should be compatible: {v_num:#?}"
    );
    let v_txt = engine
        .analyze(
            "ALTER TABLE c_fk ALTER COLUMN pid TYPE text USING pid::text;",
            &mut set_type_state,
        )
        .unwrap();
    assert!(
        v_txt.iter().any(|x| x.rule_id == "chain-conflict"),
        "ALTER COLUMN TYPE numeric -> text on FK column must conflict: {v_txt:#?}"
    );
}

#[test]
fn foreign_table_rejects_foreign_key_unique_primary_key_and_exclude_constraints() {
    let engine = setup_engine();
    let mut state = setup_state();
    let setup_v = engine
        .analyze(
            "CREATE TABLE ref_tbl (id int PRIMARY KEY);
             CREATE FOREIGN TABLE ft_constraints (id int, ref_id int) SERVER remote_srv;",
            &mut state,
        )
        .unwrap();
    assert!(
        !setup_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "setup should succeed: {setup_v:#?}"
    );

    for sql in [
        "ALTER FOREIGN TABLE ft_constraints ADD CONSTRAINT ft_fk FOREIGN KEY (ref_id) REFERENCES ref_tbl(id);",
        "ALTER FOREIGN TABLE ft_constraints ADD CONSTRAINT ft_uq UNIQUE (id);",
        "ALTER FOREIGN TABLE ft_constraints ADD PRIMARY KEY (id);",
        "ALTER FOREIGN TABLE ft_constraints ADD CONSTRAINT ft_ex EXCLUDE USING btree (id WITH =);",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "foreign table must reject `{sql}`, got {v:#?}"
        );
    }

    let chk_v = engine
        .analyze(
            "ALTER FOREIGN TABLE ft_constraints ADD CONSTRAINT ft_chk CHECK (id > 0);",
            &mut state,
        )
        .unwrap();
    assert!(
        !chk_v.iter().any(|x| x.rule_id == "chain-conflict"),
        "foreign table must still permit CHECK constraints: {chk_v:#?}"
    );
}

#[test]
fn drop_column_auto_drops_table_owned_exclude_constraint_without_cascade() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE ex_tbl (id int, span int, CONSTRAINT ex_span EXCLUDE USING btree (span WITH =));
             ALTER TABLE ex_tbl DROP COLUMN span;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "DROP COLUMN without CASCADE must auto-drop table-owned EXCLUDE constraint: {v:#?}"
    );
    assert!(
        !state
            .local
            .constraints
            .contains_key(&(object_id("public", "ex_tbl"), "ex_span".to_string())),
        "EXCLUDE constraint should be removed when its column is dropped"
    );
}
