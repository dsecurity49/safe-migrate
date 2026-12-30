use super::*;

#[test]
fn partition_key_rename_updates_keys_for_synthesis() {
    let mut state = setup_state();
    let engine = setup_engine();
    engine
        .analyze(
            "CREATE TABLE parent (a integer) PARTITION BY LIST (a);
                 ALTER TABLE parent RENAME COLUMN a TO b;
                 CREATE TABLE child PARTITION OF parent FOR VALUES IN (1);",
            &mut state,
        )
        .unwrap();

    let child = object_id("public", "child");
    let relation = match state.local.relations.get(&child).unwrap() {
        RelationOverlay::Present(rel) => rel,
        _ => panic!("missing child"),
    };
    // The check must reference 'b' not 'a'
    let constraint = relation.partition_constraint.as_deref().unwrap();
    assert!(constraint.contains("(b = 1)"), "found: {}", constraint);
    assert!(!constraint.contains("a"), "found: {}", constraint);
}

#[test]
fn exponent_form_numeric_list_bounds_are_not_scale_padded() {
    let mut state = setup_state();
    let engine = setup_engine();
    engine
        .analyze(
            "CREATE TABLE parent (a numeric(10,2)) PARTITION BY LIST (a);
                 CREATE TABLE child_multi PARTITION OF parent FOR VALUES IN (5e2, 6e2);
                 CREATE TABLE child_single PARTITION OF parent FOR VALUES IN (7e2);",
            &mut state,
        )
        .unwrap();

    for (child, needle) in [
        ("child_multi", "'{5e2,6e2}'::numeric(10,2)[]"),
        ("child_single", "7e2::numeric(10,2)"),
    ] {
        let relation = match state
            .local
            .relations
            .get(&object_id("public", child))
            .unwrap()
        {
            RelationOverlay::Present(rel) => rel,
            _ => panic!("missing {child}"),
        };
        let constraint = relation.partition_constraint.as_deref().unwrap();
        assert!(constraint.contains(needle), "{child} found: {}", constraint);
        assert!(
            !constraint.contains("5e2.00") && !constraint.contains("7e2.00"),
            "{child} found: {}",
            constraint
        );
    }
}

#[test]
fn dropping_a_table_removes_publication_and_partition_edges() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE parent (id int) PARTITION BY LIST (id); CREATE TABLE child PARTITION OF parent FOR VALUES IN (1); CREATE PUBLICATION pub FOR TABLE child; DROP TABLE parent CASCADE;",
                &mut state,
            )
            .unwrap();

    assert!(state.local.graph.edges().iter().all(|edge| {
        edge.dependent != object_id("public", "parent")
            && edge.dependent != object_id("public", "child")
            && edge.referenced != object_id("public", "parent")
            && edge.referenced != object_id("public", "child")
    }));
}

#[test]
fn cascade_drop_marks_triggers_on_partition_children_as_dropped() {
    use safe_migrate::_internal::model::trigger::TriggerOverlay;

    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE parent (id int) PARTITION BY LIST (id); CREATE TABLE child PARTITION OF parent FOR VALUES IN (1); CREATE FUNCTION audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$; CREATE TRIGGER audit_trigger BEFORE INSERT ON child FOR EACH ROW EXECUTE FUNCTION audit(); DROP TABLE parent CASCADE;",
                &mut state,
            )
            .unwrap();

    assert!(
        state
            .local
            .triggers
            .values()
            .all(|trigger| { matches!(trigger, TriggerOverlay::Dropped) })
    );
}

#[test]
fn malformed_partition_ancestry_is_rejected_without_looping() {
    let a = object_id("public", "a");
    let b = object_id("public", "b");
    let child = object_id("public", "new_child");
    let mut graph = DependencyGraph::new();
    graph.add_edge(DependencyEdge::new(
        a.clone(),
        b.clone(),
        DependencyKind::PartitionOf,
    ));
    graph.add_edge(DependencyEdge::new(
        b,
        a.clone(),
        DependencyKind::PartitionOf,
    ));

    assert!(graph.check_partition_cycle(&a, &child));
}

#[test]
fn partition_operations_reject_unpartitioned_or_unattached_targets() {
    let engine = setup_engine();
    let mut state = setup_state();
    let violations = engine
        .analyze(
            "CREATE TABLE plain (id integer);
                 CREATE TABLE child (id integer);
                 CREATE TABLE invalid PARTITION OF plain FOR VALUES IN (1);
                 ALTER TABLE plain ATTACH PARTITION child FOR VALUES IN (1);
                 ALTER TABLE plain DETACH PARTITION child;",
            &mut state,
        )
        .unwrap();

    assert!(!state.relation_is_present(&object_id("public", "invalid")));
    assert!(!state.local.graph.edges().iter().any(|edge| {
        matches!(edge.kind, DependencyKind::PartitionOf)
            && edge.dependent == object_id("public", "child")
    }));
    assert_eq!(
        violations
            .iter()
            .filter(|violation| violation.rule_id == "chain-conflict")
            .count(),
        3,
        "every invalid partition operation should be rejected: {violations:?}"
    );
}

#[test]
fn partition_bounds_follow_attach_detach_and_rollback() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine.analyze("CREATE TABLE bound_parent(id integer) PARTITION BY RANGE(id); CREATE TABLE bound_child PARTITION OF bound_parent DEFAULT;", &mut state).unwrap();
    let child = object_id("public", "bound_child");
    let bound = |state: &safe_migrate::_internal::analysis::state::AnalysisState| {
        let RelationOverlay::Present(relation) = &state.local.relations[&child] else {
            panic!("missing child")
        };
        relation.partition_bound.clone()
    };
    assert_eq!(bound(&state).as_deref(), Some("DEFAULT"));
    engine
        .analyze(
            "BEGIN; ALTER TABLE bound_parent DETACH PARTITION bound_child;",
            &mut state,
        )
        .unwrap();
    assert_eq!(bound(&state), None);
    engine.analyze("ROLLBACK;", &mut state).unwrap();
    assert_eq!(bound(&state).as_deref(), Some("DEFAULT"));
    engine.analyze("ALTER TABLE bound_parent DETACH PARTITION bound_child; ALTER TABLE bound_parent ATTACH PARTITION bound_child FOR VALUES FROM (0) TO (10);", &mut state).unwrap();
    assert_eq!(
        bound(&state).as_deref(),
        Some("FOR VALUES FROM (0) TO (10)")
    );
}

#[test]
fn partition_strategy_is_typed_and_invalid_values_leave_no_table() {
    let engine = setup_engine();
    for strategy in ["range", "\"RANGE\"", "list", "hash"] {
        let mut state = setup_state();
        let findings = engine.analyze(&format!("CREATE TABLE typed_parent(id integer) PARTITION /* comment */ BY {strategy} (id);"), &mut state).unwrap();
        assert!(
            !findings
                .iter()
                .any(|finding| finding.rule_id == "chain-conflict"),
            "{findings:?}"
        );
        let RelationOverlay::Present(parent) =
            &state.local.relations[&object_id("public", "typed_parent")]
        else {
            panic!("missing parent")
        };
        assert_eq!(
            parent.partition_type.as_deref(),
            Some(strategy.trim_matches('"').to_uppercase().as_str())
        );
    }
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE invalid_strategy(id integer) PARTITION BY imaginary(id);",
            &mut state,
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"
                && finding
                    .reason
                    .contains("unrecognized partitioning strategy")),
        "{findings:?}"
    );
    assert!(!state.relation_is_present(&object_id("public", "invalid_strategy")));
}

#[test]
fn concurrent_detach_rejects_default_and_pending_siblings() {
    let engine = setup_engine();
    for pending in [false, true] {
        let mut state = setup_state();
        engine.analyze("CREATE TABLE bound_parent(id integer) PARTITION BY RANGE(id); CREATE TABLE bound_child PARTITION OF bound_parent FOR VALUES FROM (0) TO (10); CREATE TABLE bound_default PARTITION OF bound_parent DEFAULT;", &mut state).unwrap();
        if pending {
            state
                .local
                .graph
                .retain_edges(|edge| edge.dependent != object_id("public", "bound_default"));
            state.local.graph.add_edge(DependencyEdge::new(
                object_id("public", "bound_default"),
                object_id("public", "bound_parent"),
                DependencyKind::PartitionDetachPending,
            ));
        }
        let findings = engine
            .analyze(
                "ALTER TABLE bound_parent DETACH PARTITION bound_child CONCURRENTLY;",
                &mut state,
            )
            .unwrap();
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == "chain-conflict"
                    && finding.reason.contains(if pending {
                        "pending detach"
                    } else {
                        "default partition"
                    })),
            "{findings:?}"
        );
        assert!(
            state
                .local
                .graph
                .edges()
                .iter()
                .any(|edge| edge.dependent == object_id("public", "bound_child")
                    && matches!(edge.kind, DependencyKind::PartitionOf))
        );
    }
}

#[test]
fn concurrent_detach_in_transaction_preserves_partition_state() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine.analyze("CREATE TABLE detach_parent(id integer) PARTITION BY RANGE(id); CREATE TABLE detach_child PARTITION OF detach_parent FOR VALUES FROM (0) TO (10); BEGIN; ALTER TABLE detach_parent DETACH PARTITION detach_child CONCURRENTLY; ROLLBACK;", &mut state).unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"
                && finding.reason.contains("inside a transaction"))
    );
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .any(|edge| edge.dependent == object_id("public", "detach_child")
                && edge.referenced == object_id("public", "detach_parent")
                && matches!(edge.kind, DependencyKind::PartitionOf))
    );
    assert!(
        !state
            .local
            .graph
            .edges()
            .iter()
            .any(|edge| matches!(edge.kind, DependencyKind::PartitionDetachPending))
    );
}

#[test]
fn concurrent_hash_partition_detach_completes_without_pending_or_check() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine.analyze("CREATE TABLE hash_parent(id integer PRIMARY KEY) PARTITION BY HASH(id); CREATE TABLE hash_child PARTITION OF hash_parent FOR VALUES WITH (MODULUS 2, REMAINDER 0); ALTER TABLE hash_parent DETACH PARTITION hash_child CONCURRENTLY;", &mut state).unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    let child = object_id("public", "hash_child");
    assert!(
        !state
            .local
            .graph
            .edges()
            .iter()
            .any(|edge| edge.dependent == child
                && matches!(
                    edge.kind,
                    DependencyKind::PartitionOf | DependencyKind::PartitionDetachPending
                ))
    );
    let RelationOverlay::Present(relation) = &state.local.relations[&child] else {
        panic!("missing detached child")
    };
    assert_eq!(relation.partition_bound, None);
    assert!(
        !state
            .local
            .constraints
            .values()
            .any(|constraint| constraint.table_id == child
                && constraint.kind == ConstraintKind::Check)
    );
    let findings = engine
        .analyze(
            "ALTER TABLE hash_parent DETACH PARTITION hash_child FINALIZE;",
            &mut state,
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"
                && finding.reason.contains("no pending")),
        "{findings:?}"
    );
}

#[test]
fn partition_attachment_provenance_follows_detach_and_rollback() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine.analyze("CREATE TABLE parent(id integer) PARTITION BY RANGE(id); CREATE TABLE child(id integer);", &mut state).unwrap();
    let child = object_id("public", "child");
    let provenance = |state: &safe_migrate::_internal::analysis::state::AnalysisState| {
        let RelationOverlay::Present(relation) = &state.local.relations[&child] else {
            panic!("missing child")
        };
        let value = &relation.column_inheritance["id"];
        (value.parent_count, value.is_local)
    };
    assert_eq!(provenance(&state), (0, true));
    engine
        .analyze(
            "ALTER TABLE parent ATTACH PARTITION child FOR VALUES FROM (0) TO (10);",
            &mut state,
        )
        .unwrap();
    assert_eq!(provenance(&state), (1, false));
    engine
        .analyze(
            "BEGIN; ALTER TABLE parent DETACH PARTITION child;",
            &mut state,
        )
        .unwrap();
    assert_eq!(provenance(&state), (0, true));
    engine.analyze("ROLLBACK;", &mut state).unwrap();
    assert_eq!(provenance(&state), (1, false));
}

#[test]
fn ancestor_detach_invalidates_descendant_predicate_and_rollback_restores_it() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine.analyze(
            "CREATE TABLE root (id integer) PARTITION BY RANGE (id);
             CREATE TABLE middle PARTITION OF root FOR VALUES FROM (0) TO (100) PARTITION BY RANGE (id);
             CREATE TABLE leaf PARTITION OF middle FOR VALUES FROM (0) TO (10);",
            &mut state,
        ).unwrap();
    let leaf = object_id("public", "leaf");
    let predicate = "(id IS NOT NULL) AND (id >= 0) AND (id < 10)";
    let Some(RelationOverlay::Present(relation)) = state.local.relations.get_mut(&leaf) else {
        panic!("missing leaf");
    };
    relation.partition_constraint = Some(predicate.into());
    let findings = engine
        .analyze(
            "BEGIN; ALTER TABLE root DETACH PARTITION middle;",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    let RelationOverlay::Present(relation) = &state.local.relations[&leaf] else {
        panic!("missing leaf");
    };
    assert_eq!(relation.partition_constraint, None);
    engine.analyze("ROLLBACK;", &mut state).unwrap();
    let RelationOverlay::Present(relation) = &state.local.relations[&leaf] else {
        panic!("missing leaf");
    };
    assert_eq!(relation.partition_constraint.as_deref(), Some(predicate));
}

#[test]
fn partition_key_column_rename_preserves_expressions_and_rollback() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine.analyze(
            "CREATE TABLE key_parent (id integer, other integer) PARTITION BY RANGE (id, (id + other));",
            &mut state,
        ).unwrap();
    let id = object_id("public", "key_parent");
    let RelationOverlay::Present(before) = &state.local.relations[&id] else {
        panic!("missing parent")
    };
    let original = before.partition_by.clone();
    let findings = engine
        .analyze(
            "BEGIN; ALTER TABLE key_parent RENAME COLUMN id TO \"NewKey\";",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    let RelationOverlay::Present(relation) = &state.local.relations[&id] else {
        panic!("missing parent")
    };
    assert_eq!(
        relation.partition_by.as_deref(),
        Some("PARTITION BY RANGE (\"NewKey\", (\"NewKey\" + other))")
    );
    engine.analyze("ROLLBACK;", &mut state).unwrap();
    let RelationOverlay::Present(relation) = &state.local.relations[&id] else {
        panic!("missing parent")
    };
    assert_eq!(relation.partition_by, original);
}

#[test]
fn partition_predicate_column_rename_restores_on_rollback() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze("CREATE TABLE predicate_child (id integer);", &mut state)
        .unwrap();
    let id = object_id("public", "predicate_child");
    let predicate = "id IS NOT NULL AND id >= 0 AND id < 10";
    let RelationOverlay::Present(relation) = state.local.relations.get_mut(&id).unwrap() else {
        panic!("missing relation")
    };
    relation.partition_constraint = Some(predicate.into());
    engine
        .analyze(
            "BEGIN; ALTER TABLE predicate_child RENAME COLUMN id TO renamed;",
            &mut state,
        )
        .unwrap();
    let RelationOverlay::Present(relation) = &state.local.relations[&id] else {
        panic!("missing relation")
    };
    assert_eq!(
        relation.partition_constraint.as_deref(),
        Some("renamed IS NOT NULL AND renamed >= 0 AND renamed < 10")
    );
    engine.analyze("ROLLBACK;", &mut state).unwrap();
    let RelationOverlay::Present(relation) = &state.local.relations[&id] else {
        panic!("missing relation")
    };
    assert_eq!(relation.partition_constraint.as_deref(), Some(predicate));
}

#[test]
fn finalize_interrupted_detach_retains_existing_check_and_undo_state() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine.analyze(
            "CREATE TABLE parent (id integer) PARTITION BY RANGE (id);
             CREATE TABLE child PARTITION OF parent FOR VALUES FROM (0) TO (10);
             ALTER TABLE child ADD CONSTRAINT retained_bound CHECK (id IS NOT NULL AND id >= 0 AND id < 10);",
            &mut state,
        ).unwrap();
    let child = object_id("public", "child");
    let parent = object_id("public", "parent");
    // Model the catalog after the first internal transaction was committed.
    state.local.graph.retain_edges(|edge| {
        !(edge.dependent == child
            && edge.referenced == parent
            && matches!(edge.kind, DependencyKind::PartitionOf))
    });
    state.local.graph.add_edge(DependencyEdge::new(
        child.clone(),
        parent.clone(),
        DependencyKind::PartitionDetachPending,
    ));
    let check = state.local.constraints[&(child.clone(), "retained_bound".into())].clone();
    let findings = engine
        .analyze(
            "BEGIN; ALTER TABLE parent DETACH PARTITION child FINALIZE; ROLLBACK;",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.dependent == child
            && edge.referenced == parent
            && matches!(edge.kind, DependencyKind::PartitionDetachPending)
    }));
    let findings = engine
        .analyze(
            "ALTER TABLE parent DETACH PARTITION child FINALIZE;",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    assert!(!state.local.graph.edges().iter().any(|edge| {
        edge.dependent == child
            && edge.referenced == parent
            && matches!(
                edge.kind,
                DependencyKind::PartitionDetachPending | DependencyKind::PartitionOf
            )
    }));
    assert_eq!(
        state.local.constraints[&(child.clone(), "retained_bound".into())],
        check
    );
    assert_eq!(
        state
            .local
            .constraints
            .values()
            .filter(|constraint| {
                constraint.table_id == child && constraint.kind == ConstraintKind::Check
            })
            .count(),
        1
    );
}

#[test]
fn successful_concurrent_partition_detach_completes_without_finalize() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE TABLE parent (id integer) PARTITION BY RANGE (id);
                 CREATE TABLE child (id integer);
                 ALTER TABLE parent ATTACH PARTITION child FOR VALUES FROM (0) TO (10);
                 ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            &mut state,
        )
        .unwrap();

    assert!(!state.local.graph.edges().iter().any(|edge| {
        matches!(
            edge.kind,
            DependencyKind::PartitionOf | DependencyKind::PartitionDetachPending
        ) && edge.dependent == object_id("public", "child")
            && edge.referenced == object_id("public", "parent")
    }));

    let RelationOverlay::Present(child) = &state.local.relations[&object_id("public", "child")]
    else {
        panic!("detached child must remain present")
    };
    assert_eq!(child.partition_bound, None);
    assert_eq!(child.partition_constraint, None);
    // Concurrent detach retained a CHECK reproducing the partition
    // predicate; the chain is now provable.
    assert_eq!(state.local.confidence, Confidence::Exact);
    let retained =
        &state.local.constraints[&(object_id("public", "child"), "child_id_check".into())];
    assert_eq!(retained.kind, ConstraintKind::Check);
    assert!(retained.validated);
    assert_eq!(
        retained.definition.as_deref(),
        Some("(((id IS NOT NULL) AND (id >= 0) AND (id < 10)))")
    );

    let findings = engine
        .analyze(
            "ALTER TABLE parent DETACH PARTITION child FINALIZE;",
            &mut state,
        )
        .unwrap();
    assert!(findings.iter().any(|finding| {
        finding.rule_id == "chain-conflict" && finding.reason.contains("no pending")
    }));
}

#[test]
fn retained_partition_check_preserves_quoted_key_identity() {
    let engine = setup_engine();
    for name in ["MyKey", "key with space", "key\"quote"] {
        let mut state = setup_state();
        let quoted = format!("\"{}\"", name.replace('"', "\"\""));
        let sql = format!(
            "CREATE TABLE parent({quoted} integer) PARTITION BY RANGE ({quoted});
                CREATE TABLE child PARTITION OF parent FOR VALUES FROM (0) TO (10);
                ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;"
        );
        engine.analyze(&sql, &mut state).unwrap();
        let child = object_id("public", "child");
        let check = state
            .local
            .constraints
            .values()
            .find(|check| check.table_id == child && check.kind == ConstraintKind::Check)
            .expect("retained check");
        assert_eq!(
            check.definition.as_deref(),
            Some(
                format!("((({quoted} IS NOT NULL) AND ({quoted} >= 0) AND ({quoted} < 10)))")
                    .as_str()
            )
        );
        assert!(state.local.graph.edges().iter().any(|edge|
                edge.dependent == child && matches!(&edge.kind, DependencyKind::ConstraintDependency { columns, .. } if columns == &[name.to_string()])));
    }
}

#[test]
fn concurrent_detach_of_list_null_partition_retains_or_predicate() {
    let engine = setup_engine();
    for (bound, expected) in [
        (
            "IN (1, 2, NULL)",
            "(((a IS NULL) OR (a = ANY ('{1,2}'::integer[]))))",
        ),
        ("IN (NULL)", "((a IS NULL))"),
        ("IN (5, NULL)", "(((a IS NULL) OR (a = 5)))"),
    ] {
        let mut state = setup_state();
        let sql = format!(
            "CREATE TABLE parent(a integer) PARTITION BY LIST (a);
                CREATE TABLE child PARTITION OF parent FOR VALUES {bound};
                ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;"
        );
        engine.analyze(&sql, &mut state).unwrap();
        let child = object_id("public", "child");
        let check = state
            .local
            .constraints
            .values()
            .find(|check| check.table_id == child && check.kind == ConstraintKind::Check)
            .expect("retained check");
        assert_eq!(check.definition.as_deref(), Some(expected));
    }
}

#[test]
fn retained_partition_check_tracks_all_cached_predicate_columns() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine.analyze("CREATE TABLE parent(id integer, ancestor_key integer) PARTITION BY RANGE(id); CREATE TABLE child PARTITION OF parent FOR VALUES FROM (0) TO (10);", &mut state).unwrap();
    let child = object_id("public", "child");
    let RelationOverlay::Present(relation) = state.local.relations.get_mut(&child).unwrap() else {
        panic!("child")
    };
    relation.partition_constraint =
        Some("id IS NOT NULL AND id >= 0 AND id < 10 AND ancestor_key > 5".into());
    engine
        .analyze(
            "ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert!(
        state
            .local
            .constraints
            .contains_key(&(child.clone(), "child_check".into()))
    );
    assert!(
        state
            .local
            .graph
            .edges()
            .iter()
            .any(|edge| edge.dependent == child
                && matches!(&edge.kind, DependencyKind::ConstraintDependency { columns, .. }
                if columns == &["ancestor_key".to_string(), "id".to_string()]))
    );
}

#[test]
fn concurrent_detach_uses_parent_strategy_for_subpartitioned_child() {
    let engine = setup_engine();
    for (parent_strategy, child_strategy, bound, check_expected) in [
        ("RANGE", "HASH", "FROM (0) TO (10)", true),
        ("HASH", "RANGE", "WITH (MODULUS 2, REMAINDER 0)", false),
    ] {
        let mut state = setup_state();
        let sql = format!("CREATE TABLE parent(id integer) PARTITION BY {parent_strategy}(id);
                CREATE TABLE child PARTITION OF parent FOR VALUES {bound} PARTITION BY {child_strategy}(id);
                ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;");
        let findings = engine.analyze(&sql, &mut state).unwrap();
        assert!(
            !findings
                .iter()
                .any(|finding| finding.rule_id == "chain-conflict"),
            "{findings:?}"
        );
        assert_eq!(
            state
                .local
                .constraints
                .values()
                .any(
                    |constraint| constraint.table_id == object_id("public", "child")
                        && constraint.kind == ConstraintKind::Check
                ),
            check_expected
        );
    }
}

#[test]
fn concurrent_detach_retains_check_from_created_partition_bound() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent (id integer) PARTITION BY RANGE (id);
                 CREATE TABLE child PARTITION OF parent FOR VALUES FROM (0) TO (10);
                 ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.confidence, Confidence::Exact);
    let retained =
        &state.local.constraints[&(object_id("public", "child"), "child_id_check".into())];
    assert_eq!(
        retained.definition.as_deref(),
        Some("(((id IS NOT NULL) AND (id >= 0) AND (id < 10)))")
    );
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.dependent == object_id("public", "child")
            && edge.referenced == object_id("public", "child")
            && matches!(
                edge.kind,
                DependencyKind::ConstraintDependency { ref columns, .. }
                    if columns == &vec!["id".to_string()]
            )
    }));
}

#[test]
fn concurrent_detach_synthesizes_check_for_composite_range_key() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent (a integer, b integer) PARTITION BY RANGE (a, b);
                 CREATE TABLE child PARTITION OF parent FOR VALUES FROM (0, 0) TO (10, 10);
                 ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.confidence, Confidence::Exact);
    assert!(state.local.constraints.values().any(|constraint| {
            constraint.table_id == object_id("public", "child")
                && constraint.kind == ConstraintKind::Check
                && constraint.definition.as_deref() == Some("(((a IS NOT NULL) AND (b IS NOT NULL) AND ((a > 0) OR ((a = 0) AND (b >= 0))) AND ((a < 10) OR ((a = 10) AND (b < 10)))))")
        }));
}

#[test]
fn composite_range_detach_synthesis_matches_postgres_wildcard_bounds() {
    let engine = setup_engine();
    for (columns, keys, bound, expected) in [
        (
            "a integer, b integer, c integer",
            "(a, b, c)",
            "FROM (1, 2, 3) TO (10, 20, 30)",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND (c IS NOT NULL) AND ((a > 1) OR ((a = 1) AND (b > 2)) OR ((a = 1) AND (b = 2) AND (c >= 3))) AND ((a < 10) OR ((a = 10) AND (b < 20)) OR ((a = 10) AND (b = 20) AND (c < 30)))))",
        ),
        (
            "a integer, b integer, c integer",
            "(a, b, c)",
            "FROM (1, 2, MINVALUE) TO (10, 20, MAXVALUE)",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND (c IS NOT NULL) AND ((a > 1) OR ((a = 1) AND (b >= 2))) AND ((a < 10) OR ((a = 10) AND (b <= 20)))))",
        ),
        (
            "a integer, b integer, c integer",
            "(a, b, c)",
            "FROM (1, MINVALUE, MINVALUE) TO (10, MAXVALUE, MAXVALUE)",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND (c IS NOT NULL) AND (a >= 1) AND (a <= 10)))",
        ),
        (
            "a integer, b integer",
            "(a, b)",
            "FROM (MINVALUE, MINVALUE) TO (MAXVALUE, MAXVALUE)",
            "(((a IS NOT NULL) AND (b IS NOT NULL)))",
        ),
        (
            "a integer, b integer",
            "(a, b)",
            "FROM (MINVALUE, MINVALUE) TO (10, 20)",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND ((a < 10) OR ((a = 10) AND (b < 20)))))",
        ),
    ] {
        let mut state = setup_state();
        let sql = format!(
            "CREATE TABLE parent ({columns}) PARTITION BY RANGE {keys};
                CREATE TABLE child PARTITION OF parent FOR VALUES {bound};
                ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;"
        );
        engine.analyze(&sql, &mut state).unwrap();
        assert_eq!(state.local.confidence, Confidence::Exact, "{bound}");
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
fn composite_range_detach_synthesis_matches_postgres_for_varchar_keys() {
    let engine = setup_engine();
    for (columns, keys, bound, expected) in [
        (
            "a character varying(32), b character varying(32)",
            "(a, b)",
            "FROM ('a', 'b') TO ('m', 'n')",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND (((a)::text > 'a'::character varying(32)) OR (((a)::text = 'a'::character varying(32)) AND ((b)::text >= 'b'::character varying(32)))) AND (((a)::text < 'm'::character varying(32)) OR (((a)::text = 'm'::character varying(32)) AND ((b)::text < 'n'::character varying(32))))))",
        ),
        (
            "a character varying(32), b integer",
            "(a, b)",
            "FROM ('a', 0) TO ('m', 10)",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND (((a)::text > 'a'::character varying(32)) OR (((a)::text = 'a'::character varying(32)) AND (b >= 0))) AND (((a)::text < 'm'::character varying(32)) OR (((a)::text = 'm'::character varying(32)) AND (b < 10)))))",
        ),
        (
            "a character varying(16), b character varying(16), c character varying(16)",
            "(a, b, c)",
            "FROM ('a', 'b', 'c') TO ('x', 'y', 'z')",
            "(((a IS NOT NULL) AND (b IS NOT NULL) AND (c IS NOT NULL) AND (((a)::text > 'a'::character varying(16)) OR (((a)::text = 'a'::character varying(16)) AND ((b)::text > 'b'::character varying(16))) OR (((a)::text = 'a'::character varying(16)) AND ((b)::text = 'b'::character varying(16)) AND ((c)::text >= 'c'::character varying(16)))) AND (((a)::text < 'x'::character varying(16)) OR (((a)::text = 'x'::character varying(16)) AND ((b)::text < 'y'::character varying(16))) OR (((a)::text = 'x'::character varying(16)) AND ((b)::text = 'y'::character varying(16)) AND ((c)::text < 'z'::character varying(16))))))",
        ),
    ] {
        let mut state = setup_state();
        let sql = format!(
            "CREATE TABLE parent ({columns}) PARTITION BY RANGE {keys};
                CREATE TABLE child PARTITION OF parent FOR VALUES {bound};
                ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;"
        );
        engine.analyze(&sql, &mut state).unwrap();
        assert_eq!(state.local.confidence, Confidence::Exact, "{bound}");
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
fn expression_partition_keys_retain_conservative_taint() {
    let engine = setup_engine();
    for keys in ["((a * 2))", "((upper(a)))", "(((a)::date))", "((a + b))"] {
        let mut state = setup_state();
        let columns = if keys.contains("a + b") {
            "a integer, b integer"
        } else if keys.contains("upper(a)") {
            "a text"
        } else if keys.contains("::date") {
            "a date"
        } else {
            "a integer"
        };
        let sql = format!(
            "CREATE TABLE parent ({columns}) PARTITION BY RANGE {keys};
                CREATE TABLE child PARTITION OF parent FOR VALUES FROM ({lower}) TO ({upper});
                ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            lower = if keys.contains("upper(a)") {
                "'A'"
            } else {
                "0"
            },
            upper = if keys.contains("upper(a)") {
                "'Z'"
            } else {
                "10"
            }
        );
        engine.analyze(&sql, &mut state).unwrap();
        assert_ne!(state.local.confidence, Confidence::Exact, "{keys}");
        assert!(
            !state.local.constraints.values().any(|constraint| {
                constraint.table_id == object_id("public", "child")
                    && constraint.kind == ConstraintKind::Check
            }),
            "{keys}"
        );
    }
}

#[test]
fn concurrent_detach_of_hash_partition_adds_no_check() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent (id integer) PARTITION BY HASH (id);
                 CREATE TABLE child PARTITION OF parent FOR VALUES WITH (MODULUS 2, REMAINDER 0);
                 ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.confidence, Confidence::Exact);
    assert!(!state.local.constraints.values().any(|constraint| {
        constraint.table_id == object_id("public", "child")
            && constraint.kind == ConstraintKind::Check
    }));
}

#[test]
fn concurrent_detach_folds_baseline_cached_list_predicate() {
    use safe_migrate::_internal::db::cache::InheritanceCache;

    let engine = setup_engine();
    let mut cache = synced_cache();
    let parent_id = object_id("public", "parent");
    let child_id = object_id("public", "child");
    let owner = object_id("public", "postgres");
    let mut parent = RelationState::new(
        parent_id.clone(),
        owner.clone(),
        0,
        Some(1000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    parent.partition_type = Some("LIST".into());
    parent.partition_by = Some("PARTITION BY LIST (b)".into());
    parent.last_analyze = Some("2024-01-01 00:00:00+00".into());
    let mut child = RelationState::new(
        child_id.clone(),
        owner.clone(),
        0,
        Some(1000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    child.partition_type = Some("LIST".into());
    child.partition_bound = Some("FOR VALUES IN (true, false)".into());
    child.partition_constraint =
        Some("((b IS NOT NULL) AND (b = ANY (ARRAY[true, false])))".into());
    child.columns.push(Column {
        name: "b".into(),
        data_type: Some("boolean".into()),
        type_id: None,
        is_nullable: false,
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
    cache.insert_baseline(parent_id.clone(), parent);
    cache.insert_baseline(child_id.clone(), child);
    cache.inheritances.push(InheritanceCache {
        child: child_id.clone(),
        parent: parent_id.clone(),
        sequence: 0,
        is_partition: true,
        detach_pending: false,
    });
    let mut state = safe_migrate::_internal::analysis::state::AnalysisState::new(cache);
    engine
        .analyze(
            "ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.confidence, Confidence::Exact);
    let retained = &state.local.constraints[&(child_id, "child_b_check".into())];
    assert_eq!(retained.kind, ConstraintKind::Check);
    assert!(retained.validated);
    assert_eq!(
        retained.definition.as_deref(),
        Some("((b IS NOT NULL) AND (b = ANY ('{t,f}'::boolean[])))")
    );
}

#[test]
fn concurrent_detach_folds_baseline_cached_boolean_single_predicate() {
    use safe_migrate::_internal::db::cache::InheritanceCache;

    let engine = setup_engine();
    let mut cache = synced_cache();
    let parent_id = object_id("public", "parent");
    let child_id = object_id("public", "child");
    let owner = object_id("public", "postgres");
    let mut parent = RelationState::new(
        parent_id.clone(),
        owner.clone(),
        0,
        Some(1000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    parent.partition_type = Some("LIST".into());
    parent.partition_by = Some("PARTITION BY LIST (b)".into());
    parent.last_analyze = Some("2024-01-01 00:00:00+00".into());
    let mut child = RelationState::new(
        child_id.clone(),
        owner.clone(),
        0,
        Some(1000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    child.partition_type = Some("LIST".into());
    child.partition_bound = Some("FOR VALUES IN (true)".into());
    child.last_analyze = Some("2024-01-01 00:00:00+00".into());
    child.partition_constraint = Some("((b IS NOT NULL) AND (b = true))".into());
    child.columns.push(Column {
        name: "b".into(),
        data_type: Some("boolean".into()),
        type_id: None,
        is_nullable: false,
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
    cache.insert_baseline(parent_id.clone(), parent);
    cache.insert_baseline(child_id.clone(), child);
    cache.inheritances.push(InheritanceCache {
        child: child_id.clone(),
        parent: parent_id.clone(),
        sequence: 0,
        is_partition: true,
        detach_pending: false,
    });
    let mut state = safe_migrate::_internal::analysis::state::AnalysisState::new(cache);
    engine
        .analyze(
            "ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.confidence, Confidence::Exact);
    let retained = &state.local.constraints[&(child_id, "child_b_check".into())];
    assert_eq!(
        retained.definition.as_deref(),
        Some("((b IS NOT NULL) AND b)")
    );
}

#[test]
fn concurrent_detach_synthesizes_list_integer_array_from_bound() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent (a integer) PARTITION BY LIST (a);
                 CREATE TABLE child PARTITION OF parent FOR VALUES IN (1, 2, 3);
                 ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.confidence, Confidence::Exact);
    let retained =
        &state.local.constraints[&(object_id("public", "child"), "child_a_check".into())];
    assert_eq!(
        retained.definition.as_deref(),
        Some("(((a IS NOT NULL) AND (a = ANY ('{1,2,3}'::integer[]))))")
    );
}

#[test]
fn partition_attachment_validates_catalog_and_tracks_generated_objects() {
    use safe_migrate::_internal::model::constraint::ConstraintKind;
    use safe_migrate::_internal::model::trigger::TriggerOverlay;

    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE parent (
                     id integer PRIMARY KEY,
                     value text,
                     CONSTRAINT positive CHECK (id > 0)
                 ) PARTITION BY RANGE (id);
                 CREATE INDEX parent_value_idx ON parent (value);
                 CREATE FUNCTION audit_row() RETURNS trigger LANGUAGE plpgsql
                     AS $$ BEGIN RETURN NEW; END; $$;
                 CREATE TRIGGER audit_row AFTER INSERT ON parent
                     FOR EACH ROW EXECUTE FUNCTION audit_row();
                 CREATE TRIGGER audit_statement AFTER INSERT ON parent
                     FOR EACH STATEMENT EXECUTE FUNCTION audit_row();
                 CREATE TABLE child (
                     id integer NOT NULL,
                     value text,
                     CONSTRAINT positive CHECK (id > 0)
                 );
                 ALTER TABLE parent ATTACH PARTITION child
                     FOR VALUES FROM (1) TO (100);",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "valid partition attachment conflicted: {findings:?}"
    );

    let parent = object_id("public", "parent");
    let child = object_id("public", "child");
    assert_eq!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|edge| {
                edge.referenced == child
                    && matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
            })
            .count(),
        2,
        "both parent indexes should have child counterparts"
    );
    assert!(state.local.constraints.values().any(|constraint| {
        constraint.table_id == child && constraint.kind == ConstraintKind::PrimaryKey
    }));
    let clone = state
        .local
        .triggers
        .values()
        .find_map(|overlay| match overlay {
            TriggerOverlay::Present(trigger)
                if trigger.table_id == child && trigger.name == "audit_row" =>
            {
                Some(trigger)
            }
            _ => None,
        });
    assert!(clone.is_some_and(|trigger| {
        trigger.row_level
            && trigger.parent_trigger_id.as_ref() == Some(&object_id("public", "parent\0audit_row"))
    }));
    assert!(!state.local.triggers.values().any(|overlay| {
        matches!(overlay, TriggerOverlay::Present(trigger)
                if trigger.table_id == child && trigger.name == "audit_statement")
    }));

    engine
        .analyze(
            "ALTER TABLE parent DETACH PARTITION child CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert!(!state.local.triggers.values().any(|overlay| {
        matches!(overlay, TriggerOverlay::Present(trigger)
                if trigger.table_id == child && trigger.parent_trigger_id.is_some())
    }));
    assert!(state.local.constraints.values().any(|constraint| {
        constraint.table_id == child && constraint.kind == ConstraintKind::PrimaryKey
    }));
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.referenced == parent && matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
    }));

    engine
        .analyze(
            "CREATE TABLE rollback_child (
                     id integer NOT NULL,
                     value text,
                     CONSTRAINT positive CHECK (id > 0)
                 );
                 BEGIN;
                 ALTER TABLE parent ATTACH PARTITION rollback_child
                     FOR VALUES FROM (100) TO (200);
                 ROLLBACK;",
            &mut state,
        )
        .unwrap();
    let rollback_child = object_id("public", "rollback_child");
    assert!(!state.local.graph.edges().iter().any(|edge| {
        edge.referenced == rollback_child
            && matches!(
                edge.kind,
                DependencyKind::IndexOnRelation { .. } | DependencyKind::PartitionOf
            )
    }));
    assert!(!state.local.constraints.values().any(|constraint| {
        constraint.table_id == rollback_child && constraint.kind == ConstraintKind::PrimaryKey
    }));
    assert!(!state.local.triggers.values().any(|overlay| {
        matches!(overlay, TriggerOverlay::Present(trigger)
                if trigger.table_id == rollback_child && trigger.parent_trigger_id.is_some())
    }));
}

#[test]
fn partition_columns_match_by_name_not_position() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE parent (a integer, b text) PARTITION BY RANGE (a);
             CREATE TABLE child (b text, a integer);
             ALTER TABLE parent ATTACH PARTITION child
                FOR VALUES FROM (0) TO (10);",
            &mut state,
        )
        .unwrap();

    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.referenced == object_id("public", "parent")
            && edge.dependent == object_id("public", "child")
            && matches!(edge.kind, DependencyKind::PartitionOf)
    }));
}

#[test]
fn partition_attachment_accepts_builtin_type_aliases() {
    let engine = setup_engine();
    let mut state = setup_state();
    for (index, (parent_type, child_type, from, to)) in [
        ("integer", "int", "0", "10"),
        ("varchar", "character varying", "'a'", "'z'"),
        (
            "timestamptz",
            "timestamp with time zone",
            "'2020-01-01'",
            "'2021-01-01'",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let findings = engine
            .analyze(
                &format!(
                    "CREATE TABLE parent_{index} (a {parent_type}) PARTITION BY RANGE (a);
                     CREATE TABLE child_{index} (a {child_type});
                     ALTER TABLE parent_{index} ATTACH PARTITION child_{index}
                        FOR VALUES FROM ({from}) TO ({to});"
                ),
                &mut state,
            )
            .unwrap();
        assert!(
            !findings
                .iter()
                .any(|finding| finding.rule_id == "chain-conflict"),
            "{parent_type}/{child_type}: {findings:?}"
        );
        assert!(state.local.graph.edges().iter().any(|edge| {
            edge.referenced == object_id("public", &format!("parent_{index}"))
                && edge.dependent == object_id("public", &format!("child_{index}"))
                && matches!(edge.kind, DependencyKind::PartitionOf)
        }));
    }
}

#[test]
fn partition_attachment_rejects_incompatible_columns_checks_and_triggers() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
            .analyze(
                "CREATE TABLE parent (id integer NOT NULL, CONSTRAINT positive CHECK (id > 0))
                     PARTITION BY RANGE (id);
                 CREATE FUNCTION audit_row() RETURNS trigger LANGUAGE plpgsql
                     AS $$ BEGIN RETURN NEW; END; $$;
                 CREATE TRIGGER audit AFTER INSERT ON parent
                     FOR EACH ROW EXECUTE FUNCTION audit_row();
                 CREATE TABLE wrong_type (id bigint NOT NULL, CONSTRAINT positive CHECK (id > 0));
                 CREATE TABLE wrong_check (id integer NOT NULL, CONSTRAINT positive CHECK (id >= 0));
                 CREATE TABLE trigger_collision (id integer NOT NULL, CONSTRAINT positive CHECK (id > 0));
                 CREATE TRIGGER audit AFTER INSERT ON trigger_collision
                     FOR EACH ROW EXECUTE FUNCTION audit_row();
                 ALTER TABLE parent ATTACH PARTITION wrong_type FOR VALUES FROM (1) TO (10);
                 ALTER TABLE parent ATTACH PARTITION wrong_check FOR VALUES FROM (10) TO (20);
                 ALTER TABLE parent ATTACH PARTITION trigger_collision FOR VALUES FROM (20) TO (30);",
                &mut state,
            )
            .unwrap();
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.rule_id == "chain-conflict")
            .count(),
        3,
        "every incompatible attachment should conflict: {findings:?}"
    );
    assert!(!state.local.graph.edges().iter().any(|edge| {
        edge.referenced == object_id("public", "parent")
            && matches!(edge.kind, DependencyKind::PartitionOf)
    }));
}

#[test]
fn writing_the_default_collation_leaves_attachment_undecidable() {
    // Live PostgreSQL attaches: both spellings land on collation OID 100
    // when the column carries no collation of its own. The simulator does
    // not record column collations, so it cannot prove the written
    // `default` is the same choice and refuses to equate them silently.
    let (state, violations) = attach_fixture(
        "CREATE TABLE p (a integer, b text) PARTITION BY RANGE (a);
             CREATE TABLE c (a integer, b text);
             ALTER TABLE p ATTACH PARTITION c FOR VALUES FROM (0) TO (10);
             CREATE INDEX c_def ON c (b COLLATE \"default\");
             CREATE INDEX p_plain ON ONLY p (b);
             ALTER INDEX p_plain ATTACH PARTITION c_def;",
    );
    assert!(
        !state.local.graph.edges().iter().any(|edge| matches!(
            edge.kind,
            DependencyKind::IndexPartitionOf
        ) && edge.dependent
            == object_id("public", "c_def")),
        "a written default collation must not be silently equated"
    );
    assert_eq!(
        state.local.confidence,
        Confidence::Tainted,
        "got {violations:?}"
    );
}

#[test]
fn an_explicit_opclass_on_an_expression_leaves_attachment_undecidable() {
    // Live PostgreSQL attaches: `lower(b)` on a text column is `text_ops`
    // (OID 3126) whether written or not. The simulator does not infer an
    // expression's result type, so it cannot prove the written class is
    // the expression's default and refuses to guess.
    let (state, violations) = attach_fixture(
        "CREATE TABLE p (a integer, b text) PARTITION BY RANGE (a);
             CREATE TABLE c (a integer, b text);
             ALTER TABLE p ATTACH PARTITION c FOR VALUES FROM (0) TO (10);
             CREATE INDEX c_ops ON c (lower(b) text_ops);
             CREATE INDEX p_lower ON ONLY p (lower(b));
             ALTER INDEX p_lower ATTACH PARTITION c_ops;",
    );
    assert!(
        !state.local.graph.edges().iter().any(|edge| matches!(
            edge.kind,
            DependencyKind::IndexPartitionOf
        ) && edge.dependent
            == object_id("public", "c_ops")),
        "a written class on an expression must not be silently equated"
    );
    assert_eq!(
        state.local.confidence,
        Confidence::Tainted,
        "got {violations:?}"
    );
}

#[test]
fn opclasses_in_the_same_family_attach_despite_different_names() {
    // Verified live: `varchar_pattern_ops` and `text_pattern_ops` both
    // belong to family `text_pattern_ops`, and `CompareIndexInfo`
    // compares family OIDs, so the attachment succeeds.
    let (state, violations) = attach_fixture(
        "CREATE TABLE p (a integer, b text) PARTITION BY RANGE (a);
             CREATE TABLE c (a integer, b text);
             ALTER TABLE p ATTACH PARTITION c FOR VALUES FROM (0) TO (10);
             CREATE INDEX c_ops ON c (b text_pattern_ops);
             CREATE INDEX p_ops ON p (b varchar_pattern_ops);
             ALTER INDEX p_ops ATTACH PARTITION c_ops;",
    );
    assert!(
        state.local.graph.edges().iter().any(|edge| matches!(
            edge.kind,
            DependencyKind::IndexPartitionOf
        ) && edge.dependent
            == object_id("public", "c_ops")
            && edge.referenced == object_id("public", "p_ops")),
        "same-family classes must attach, got {violations:?}"
    );
}

#[test]
fn dropping_an_attached_child_with_its_parent_in_one_statement_is_allowed() {
    // PostgreSQL applies a statement's DROP INDEX targets as a batch, so
    // the parent and its attached child may be named together.
    let (state, violations) = attach_fixture(
        "CREATE TABLE p (a integer) PARTITION BY RANGE (a);
             CREATE INDEX p_a ON p (a);
             CREATE TABLE c PARTITION OF p FOR VALUES FROM (0) TO (10);
             DROP INDEX p_a, c_a_idx;",
    );
    assert!(
        !violations
            .iter()
            .any(|violation| violation.reason.contains("requires it")),
        "a parent dropped in the same statement does not require its child, got {violations:?}"
    );
    assert!(
        !state.local.graph.edges().iter().any(|edge| matches!(
            edge.kind,
            DependencyKind::IndexOnRelation { .. }
        ) && (edge.dependent
            == object_id("public", "p_a")
            || edge.dependent == object_id("public", "c_a_idx"))),
        "both indexes must be gone, got {violations:?}"
    );
}

#[test]
fn a_foreign_table_can_hold_a_partition() {
    let parent = object_id("public", "parent");
    let child = object_id("public", "child");
    let mut cache = synced_cache();
    for (id, kind) in [
        (parent.clone(), RelationKind::Table),
        (child.clone(), RelationKind::ForeignTable),
    ] {
        cache.insert_baseline(
            id.clone(),
            RelationState::new(
                id.clone(),
                object_id("public", "owner"),
                0,
                None,
                kind,
                Persistence::Permanent,
                0,
            ),
        );
    }
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);
    if let Some(RelationOverlay::Present(parent_state)) = state.local.relations.get_mut(&parent) {
        parent_state.partition_type = Some("RANGE".to_string());
        parent_state.partition_by = Some("id".to_string());
    }
    let attach = Mutation::AlterTable(AlterTable {
        id: parent,
        only: false,
        if_exists: false,
        action: AlterTableActionMutation::AttachPartition {
            child,
            strategy: None,
            bound: None,
        },
    });
    assert!(
        !matches!(state.apply(&attach, None), MutationResult::Conflict { .. }),
        "ATTACH PARTITION accepts a foreign table"
    );
}

#[test]
fn attach_partition_clones_parent_foreign_keys() {
    let engine = setup_engine();
    let mut state = setup_state();
    let findings = engine
        .analyze(
            "CREATE TABLE customers (id integer PRIMARY KEY);
             CREATE TABLE orders (
                id integer,
                customer_id integer,
                CONSTRAINT orders_customer_fk FOREIGN KEY (customer_id) REFERENCES customers(id)
             ) PARTITION BY RANGE (id);
             CREATE TABLE orders_2026 (id integer, customer_id integer);
             ALTER TABLE orders ATTACH PARTITION orders_2026 FOR VALUES FROM (1) TO (1000);",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
    let child = object_id("public", "orders_2026");
    let constraint = state
        .local
        .constraints
        .get(&(child.clone(), "orders_customer_fk".to_string()))
        .expect("attach must clone the parent foreign key");
    assert_eq!(constraint.kind, ConstraintKind::ForeignKey);
    assert!(state.local.graph.edges().iter().any(|edge| {
        edge.dependent == child
            && edge.referenced == object_id("public", "customers")
            && matches!(
                &edge.kind,
                DependencyKind::ForeignKey {
                    constraint_name: Some(name),
                    ..
                } if name == "orders_customer_fk"
            )
    }));
}

#[test]
fn detached_partition_keeps_its_cloned_foreign_key_dependency() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE cust (id integer PRIMARY KEY);
             CREATE TABLE parent_part (
                id integer,
                cust_id integer,
                CONSTRAINT fk_cust FOREIGN KEY (cust_id) REFERENCES cust(id)
             ) PARTITION BY RANGE (id);
             CREATE TABLE child_part (id integer, cust_id integer);
             ALTER TABLE parent_part ATTACH PARTITION child_part FOR VALUES FROM (1) TO (100);
             ALTER TABLE parent_part DETACH PARTITION child_part;
             DROP TABLE parent_part CASCADE;",
            &mut state,
        )
        .unwrap();

    let child = object_id("public", "child_part");
    let constraint = state
        .local
        .constraints
        .get(&(child.clone(), "fk_cust".to_string()))
        .expect("detach keeps the foreign key on the former partition");
    assert_eq!(constraint.kind, ConstraintKind::ForeignKey);
    assert!(state.relation_is_present(&child));

    let findings = engine
        .analyze("DROP TABLE cust RESTRICT;", &mut state)
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "the detached partition must still reference cust: {findings:?}"
    );
    assert!(state.relation_is_present(&object_id("public", "cust")));
}

#[test]
fn adding_parent_foreign_key_clones_onto_attached_partitions() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE customers (id integer PRIMARY KEY);
             CREATE TABLE orders (id integer, customer_id integer) PARTITION BY RANGE (id);
             CREATE TABLE orders_2026 (id integer, customer_id integer);
             ALTER TABLE orders ATTACH PARTITION orders_2026 FOR VALUES FROM (1) TO (1000);
             ALTER TABLE orders ADD CONSTRAINT orders_customer_fk
                FOREIGN KEY (customer_id) REFERENCES customers(id);",
            &mut state,
        )
        .unwrap();

    let child = object_id("public", "orders_2026");
    let constraint = state
        .local
        .constraints
        .get(&(child.clone(), "orders_customer_fk".to_string()))
        .expect("adding the parent foreign key must clone it onto partitions");
    assert_eq!(constraint.kind, ConstraintKind::ForeignKey);
    let findings = engine
        .analyze("DROP TABLE customers RESTRICT;", &mut state)
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "{findings:?}"
    );
}

#[test]
fn attach_partition_adopts_an_equivalent_foreign_key_and_suffixes_collisions() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE customers (id integer PRIMARY KEY);
             CREATE TABLE orders (
                id integer,
                customer_id integer,
                CONSTRAINT orders_customer_fk FOREIGN KEY (customer_id) REFERENCES customers(id)
             ) PARTITION BY RANGE (id);
             CREATE TABLE adopted (id integer, customer_id integer,
                CONSTRAINT local_fk FOREIGN KEY (customer_id) REFERENCES customers(id));
             CREATE TABLE collision (id integer, customer_id integer,
                CONSTRAINT orders_customer_fk CHECK (id > 0));
             ALTER TABLE orders ATTACH PARTITION adopted FOR VALUES FROM (0) TO (100);
             ALTER TABLE orders ATTACH PARTITION collision FOR VALUES FROM (100) TO (200);",
            &mut state,
        )
        .unwrap();

    let adopted = object_id("public", "adopted");
    assert!(
        state
            .local
            .constraints
            .contains_key(&(adopted.clone(), "local_fk".to_string())),
        "an equivalent child foreign key is adopted"
    );
    assert!(
        !state
            .local
            .constraints
            .contains_key(&(adopted.clone(), "orders_customer_fk".to_string())),
        "adoption must not duplicate the foreign key"
    );
    assert_eq!(
        state
            .local
            .graph
            .edges()
            .iter()
            .filter(|edge| {
                edge.dependent == adopted && matches!(edge.kind, DependencyKind::ForeignKey { .. })
            })
            .count(),
        1
    );

    let collision = object_id("public", "collision");
    let cloned = state
        .local
        .constraints
        .get(&(collision.clone(), "orders_customer_fk_1".to_string()))
        .expect("a same-named constraint forces PostgreSQL's numeric suffix");
    assert_eq!(cloned.kind, ConstraintKind::ForeignKey);
}

#[test]
fn merge_partitions_validates_range_contiguity_list_union_hash_rejection_and_lifecycle() {
    let engine = setup_engine();

    // PG 14-19 reject MERGE PARTITIONS with a syntax error (reverted before PG 19 GA)
    let mut pg19_cache = synced_cache();
    pg19_cache.pg_version_num = Some(190_000);
    let mut pg19_state = AnalysisState::new(pg19_cache);
    engine
        .analyze(
            "CREATE TABLE rp(id int) PARTITION BY RANGE (id);
             CREATE TABLE rp1 PARTITION OF rp FOR VALUES FROM (1) TO (10);
             CREATE TABLE rp2 PARTITION OF rp FOR VALUES FROM (10) TO (20);",
            &mut pg19_state,
        )
        .unwrap();
    let err19 = engine
        .analyze(
            "ALTER TABLE rp MERGE PARTITIONS (rp1, rp2) INTO rp12;",
            &mut pg19_state,
        )
        .expect_err("PG 19 must reject MERGE PARTITIONS with a syntax error");
    assert!(
        err19
            .iter()
            .any(|e| e.contains("not supported in PostgreSQL 14-19")),
        "unexpected PG 19 error: {err19:#?}"
    );

    // PG 20+ RANGE contiguity, lifecycle, and ROLLBACK
    let mut cache = synced_cache();
    cache.pg_version_num = Some(200_000);
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "CREATE TABLE rp(id int) PARTITION BY RANGE (id);
             CREATE TABLE rp1 PARTITION OF rp FOR VALUES FROM (1) TO (10);
             CREATE TABLE rp2 PARTITION OF rp FOR VALUES FROM (10) TO (20);
             CREATE TABLE rp_gap PARTITION OF rp FOR VALUES FROM (30) TO (40);",
            &mut state,
        )
        .unwrap();

    // Non-contiguous RANGE partitions -> conflict
    let v_gap = engine
        .analyze(
            "ALTER TABLE rp MERGE PARTITIONS (rp1, rp_gap) INTO rp_bad;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_gap
            .iter()
            .any(|v| v.rule_id == "chain-conflict"
                && v.reason.contains("does not match upper bound")),
        "non-contiguous RANGE merge must conflict: {v_gap:#?}"
    );

    // Valid contiguous RANGE merge inside a transaction + ROLLBACK restores rp1 & rp2
    engine
        .analyze(
            "BEGIN;
             ALTER TABLE rp MERGE PARTITIONS (rp1, rp2) INTO rp12;
             ROLLBACK;",
            &mut state,
        )
        .unwrap();
    assert!(matches!(
        state.local.relations.get(&ObjectId::new("public", "rp1")),
        Some(RelationOverlay::Present(_))
    ));
    assert!(!matches!(
        state.local.relations.get(&ObjectId::new("public", "rp12")),
        Some(RelationOverlay::Present(_))
    ));

    // Committed RANGE merge drops rp1/rp2 and creates rp12 with [1, 20)
    let v_ok = engine
        .analyze(
            "ALTER TABLE rp MERGE PARTITIONS (rp1, rp2) INTO rp12;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_ok.iter().all(|v| v.rule_id != "chain-conflict"),
        "contiguous RANGE merge must succeed: {v_ok:#?}"
    );
    assert!(matches!(
        state.local.relations.get(&ObjectId::new("public", "rp1")),
        Some(RelationOverlay::Dropped)
    ));
    assert!(matches!(
        state.local.relations.get(&ObjectId::new("public", "rp12")),
        Some(RelationOverlay::Present(_))
    ));
    // Overlapping [15, 25) against merged rp12 [1, 20) must conflict; [20, 30) succeeds
    let v_ov = engine
        .analyze(
            "CREATE TABLE rp_ov PARTITION OF rp FOR VALUES FROM (15) TO (25);",
            &mut state,
        )
        .unwrap();
    assert!(
        v_ov.iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("overlap")),
        "overlap with merged partition bound must conflict: {v_ov:#?}"
    );
    let v_adj = engine
        .analyze(
            "CREATE TABLE rp_adj PARTITION OF rp FOR VALUES FROM (20) TO (30);",
            &mut state,
        )
        .unwrap();
    assert!(
        v_adj.iter().all(|v| v.rule_id != "chain-conflict"),
        "adjacent partition after merged bound must succeed: {v_adj:#?}"
    );

    // LIST merge & HASH rejection
    let v_list = engine
        .analyze(
            "CREATE TABLE lp(k text) PARTITION BY LIST (k);
             CREATE TABLE lp1 PARTITION OF lp FOR VALUES IN ('a');
             CREATE TABLE lp2 PARTITION OF lp FOR VALUES IN ('b');
             ALTER TABLE lp MERGE PARTITIONS (lp1, lp2) INTO lp12;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_list.iter().all(|v| v.rule_id != "chain-conflict"),
        "LIST merge must succeed: {v_list:#?}"
    );

    let v_hash = engine
        .analyze(
            "CREATE TABLE hp(id int) PARTITION BY HASH (id);
             CREATE TABLE hp0 PARTITION OF hp FOR VALUES WITH (MODULUS 2, REMAINDER 0);
             CREATE TABLE hp1 PARTITION OF hp FOR VALUES WITH (MODULUS 2, REMAINDER 1);
             ALTER TABLE hp MERGE PARTITIONS (hp0, hp1) INTO hp_all;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_hash
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("hash-partitioned")),
        "HASH merge must conflict: {v_hash:#?}"
    );
}

#[test]
fn split_partition_validates_bound_containment_non_overlap_and_lifecycle() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(200_000);
    let mut state = AnalysisState::new(cache);

    engine
        .analyze(
            "CREATE TABLE sp(id int) PARTITION BY RANGE (id);
             CREATE TABLE sp12 PARTITION OF sp FOR VALUES FROM (1) TO (20);
             CREATE TABLE sp_def PARTITION OF sp DEFAULT;",
            &mut state,
        )
        .unwrap();

    // Target exceeding source bound -> conflict
    let v_exc = engine
        .analyze(
            "ALTER TABLE sp SPLIT PARTITION sp12 INTO (
                 PARTITION sp1 FOR VALUES FROM (0) TO (10),
                 PARTITION sp2 FOR VALUES FROM (10) TO (20)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_exc
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("exceeds bounds")),
        "split target exceeding source bound must conflict: {v_exc:#?}"
    );

    // Overlapping targets -> conflict
    let v_ov = engine
        .analyze(
            "ALTER TABLE sp SPLIT PARTITION sp12 INTO (
                 PARTITION sp1 FOR VALUES FROM (1) TO (12),
                 PARTITION sp2 FOR VALUES FROM (10) TO (20)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_ov.iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("overlap")),
        "overlapping split targets must conflict: {v_ov:#?}"
    );

    // Valid RANGE split drops sp12 and creates sp1 & sp2
    let v_ok = engine
        .analyze(
            "ALTER TABLE sp SPLIT PARTITION sp12 INTO (
                 PARTITION sp1 FOR VALUES FROM (1) TO (10),
                 PARTITION sp2 FOR VALUES FROM (10) TO (20)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_ok.iter().all(|v| v.rule_id != "chain-conflict"),
        "valid RANGE split must succeed: {v_ok:#?}"
    );
    assert!(matches!(
        state.local.relations.get(&ObjectId::new("public", "sp12")),
        Some(RelationOverlay::Dropped)
    ));
    assert!(matches!(
        state.local.relations.get(&ObjectId::new("public", "sp1")),
        Some(RelationOverlay::Present(_))
    ));
    assert!(matches!(
        state.local.relations.get(&ObjectId::new("public", "sp2")),
        Some(RelationOverlay::Present(_))
    ));

    // Splitting DEFAULT partition into concrete range + new DEFAULT succeeds
    let v_def = engine
        .analyze(
            "ALTER TABLE sp SPLIT PARTITION sp_def INTO (
                 PARTITION sp3 FOR VALUES FROM (20) TO (30),
                 PARTITION sp_def_new DEFAULT
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_def.iter().all(|v| v.rule_id != "chain-conflict"),
        "splitting DEFAULT partition into concrete + DEFAULT must succeed: {v_def:#?}"
    );

    // LIST split rejecting value outside source partition
    let v_list_bad = engine
        .analyze(
            "CREATE TABLE lsp(k text) PARTITION BY LIST (k);
             CREATE TABLE lsp12 PARTITION OF lsp FOR VALUES IN ('a', 'b');
             ALTER TABLE lsp SPLIT PARTITION lsp12 INTO (
                 PARTITION lsp1 FOR VALUES IN ('a'),
                 PARTITION lsp2 FOR VALUES IN ('c')
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_list_bad
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("not in split partition")),
        "LIST split with value outside source partition must conflict: {v_list_bad:#?}"
    );

    // Sub-partitioned source rejected in both MERGE and SPLIT
    engine
        .analyze(
            "CREATE TABLE subp(id int, k int) PARTITION BY RANGE (id);
             CREATE TABLE subp_mid PARTITION OF subp FOR VALUES FROM (1) TO (20) PARTITION BY LIST (k);
             CREATE TABLE subp_leaf PARTITION OF subp_mid FOR VALUES IN (1);
             CREATE TABLE subp_other PARTITION OF subp FOR VALUES FROM (20) TO (30);",
            &mut state,
        )
        .unwrap();
    let v_sub_merge = engine
        .analyze(
            "ALTER TABLE subp MERGE PARTITIONS (subp_mid, subp_other) INTO subp_all;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_sub_merge
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("leaf partition")),
        "merging a sub-partitioned intermediate table must conflict: {v_sub_merge:#?}"
    );
    let v_sub_split = engine
        .analyze(
            "ALTER TABLE subp SPLIT PARTITION subp_mid INTO (
                 PARTITION subp_a FOR VALUES FROM (1) TO (10),
                 PARTITION subp_b FOR VALUES FROM (10) TO (20)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_sub_split
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("leaf partition")),
        "splitting a sub-partitioned intermediate table must conflict: {v_sub_split:#?}"
    );

    // Merging DEFAULT with non-contiguous RANGE partitions must still reject the gap
    engine
        .analyze(
            "CREATE TABLE dgp(id int) PARTITION BY RANGE (id);
             CREATE TABLE dgp1 PARTITION OF dgp FOR VALUES FROM (1) TO (10);
             CREATE TABLE dgp3 PARTITION OF dgp FOR VALUES FROM (30) TO (40);
             CREATE TABLE dgp_def PARTITION OF dgp DEFAULT;",
            &mut state,
        )
        .unwrap();
    let v_def_gap = engine
        .analyze(
            "ALTER TABLE dgp MERGE PARTITIONS (dgp1, dgp3, dgp_def) INTO dgp_merged;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_def_gap
            .iter()
            .any(|v| v.rule_id == "chain-conflict"
                && v.reason.contains("does not match upper bound")),
        "merging DEFAULT with non-contiguous RANGE partitions must conflict: {v_def_gap:#?}"
    );

    // Multi-column RANGE arity mismatch in SPLIT must conflict
    engine
        .analyze(
            "CREATE TABLE mcp(a int, b int) PARTITION BY RANGE (a, b);
             CREATE TABLE mcp12 PARTITION OF mcp FOR VALUES FROM (1, 1) TO (10, 10);",
            &mut state,
        )
        .unwrap();
    let v_arity = engine
        .analyze(
            "ALTER TABLE mcp SPLIT PARTITION mcp12 INTO (
                 PARTITION mcp_a FOR VALUES FROM (1) TO (5),
                 PARTITION mcp_b FOR VALUES FROM (5) TO (10)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_arity
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("mismatched column count")),
        "split target with wrong column count must conflict: {v_arity:#?}"
    );
}

#[test]
fn range_partition_text_key_with_c_collation_does_not_use_numeric_order() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = r#"
        CREATE TABLE p_coll (k text) PARTITION BY RANGE (k COLLATE "C");
        CREATE TABLE p_coll_1 PARTITION OF p_coll FOR VALUES FROM (E'10') TO (E'2');
        CREATE TABLE p_text (k text) PARTITION BY RANGE (k);
        CREATE TABLE p_text_1 PARTITION OF p_text FOR VALUES FROM ('10') TO ('2');
    "#;
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "text/collated RANGE bounds FROM ('10') TO ('2') must not false-conflict as empty range, got: {v:#?}"
    );
}

#[test]
fn merge_and_split_partition_inheritance_row_estimates_schema_and_namespace_checks() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(200_000);
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "CREATE TABLE mp_inh (id int, val text) PARTITION BY RANGE (id);
             CREATE TABLE mp_inh_1 PARTITION OF mp_inh FOR VALUES FROM (1) TO (10);
             CREATE TABLE mp_inh_2 PARTITION OF mp_inh FOR VALUES FROM (10) TO (20);
             ALTER TABLE mp_inh MERGE PARTITIONS (mp_inh_1, mp_inh_2) INTO mp_inh_m;",
            &mut state,
        )
        .unwrap();
    let v_ren_m = engine
        .analyze(
            "ALTER TABLE mp_inh_m RENAME COLUMN val TO val2;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_ren_m
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("inherited")),
        "renaming inherited column on MERGE target must conflict: {v_ren_m:#?}"
    );

    // Split populated source -> target estimated_rows is None; split empty source -> Some(0)
    if let Some(RelationOverlay::Present(rel)) = state
        .local
        .relations
        .get_mut(&object_id("public", "mp_inh_m"))
    {
        rel.estimated_rows = Some(500);
    }
    engine
        .analyze(
            "ALTER TABLE mp_inh SPLIT PARTITION mp_inh_m INTO (
                 PARTITION mp_inh_s1 FOR VALUES FROM (1) TO (10),
                 PARTITION mp_inh_s2 FOR VALUES FROM (10) TO (20)
             );",
            &mut state,
        )
        .unwrap();
    let v_ren_s = engine
        .analyze(
            "ALTER TABLE mp_inh_s1 RENAME COLUMN val TO val2;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_ren_s
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("inherited")),
        "renaming inherited column on SPLIT target must conflict: {v_ren_s:#?}"
    );
    let rows_s1 = match state.get_relation(&object_id("public", "mp_inh_s1")) {
        Some(RelationOverlay::Present(r)) => r.estimated_rows,
        other => panic!("expected mp_inh_s1, got {other:?}"),
    };
    assert_eq!(
        rows_s1, None,
        "splitting a populated partition must leave target estimated_rows unknown (None)"
    );

    // Empty source partition preserves Some(0)
    engine
        .analyze(
            "CREATE TABLE ep_src (id int) PARTITION BY RANGE (id);
             CREATE TABLE ep_all PARTITION OF ep_src FOR VALUES FROM (1) TO (20);
             ALTER TABLE ep_src SPLIT PARTITION ep_all INTO (
                 PARTITION ep_a FOR VALUES FROM (1) TO (10),
                 PARTITION ep_b FOR VALUES FROM (10) TO (20)
             );",
            &mut state,
        )
        .unwrap();
    let rows_ep_a = match state.get_relation(&object_id("public", "ep_a")) {
        Some(RelationOverlay::Present(r)) => r.estimated_rows,
        other => panic!("expected ep_a, got {other:?}"),
    };
    assert_eq!(
        rows_ep_a,
        Some(0),
        "splitting a known-empty partition preserves estimated_rows = Some(0)"
    );

    // Absent creation schema for non-reused merge/split target
    let v_ghost_merge = engine
        .analyze(
            "ALTER TABLE ep_src MERGE PARTITIONS (ep_a, ep_b) INTO ghost_schema.ep_merged;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_ghost_merge
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("ghost_schema")),
        "MERGE target in nonexistent schema must conflict: {v_ghost_merge:#?}"
    );
    let v_ghost_split = engine
        .analyze(
            "ALTER TABLE ep_src SPLIT PARTITION ep_a INTO (
                 PARTITION ghost_schema.ep_a1 FOR VALUES FROM (1) TO (5),
                 PARTITION ep_a2 FOR VALUES FROM (5) TO (10)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_ghost_split
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("ghost_schema")),
        "SPLIT target in nonexistent schema must conflict: {v_ghost_split:#?}"
    );

    // Relation-namespace collision with existing sequence
    engine
        .analyze("CREATE SEQUENCE clash_seq;", &mut state)
        .unwrap();
    let v_seq_merge = engine
        .analyze(
            "ALTER TABLE ep_src MERGE PARTITIONS (ep_a, ep_b) INTO clash_seq;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_seq_merge
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("already exists")),
        "MERGE target colliding with existing sequence must conflict: {v_seq_merge:#?}"
    );
    let v_seq_split = engine
        .analyze(
            "ALTER TABLE ep_src SPLIT PARTITION ep_a INTO (
                 PARTITION clash_seq FOR VALUES FROM (1) TO (5),
                 PARTITION ep_a2 FOR VALUES FROM (5) TO (10)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_seq_split
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("already exists")),
        "SPLIT target colliding with existing sequence must conflict: {v_seq_split:#?}"
    );
}

#[test]
fn partition_bounds_qualified_numeric_unknown_adjacency_and_split_coverage() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(200_000);
    let mut state = AnalysisState::new(cache);

    // pg_catalog.int4 uses numeric bound ordering
    let v_num = engine
        .analyze(
            "CREATE TABLE qnum (id pg_catalog.int4) PARTITION BY RANGE (id);
             CREATE TABLE qnum_ok PARTITION OF qnum FOR VALUES FROM (2) TO (10);
             CREATE TABLE qnum_bad PARTITION OF qnum FOR VALUES FROM (20) TO (15);",
            &mut state,
        )
        .unwrap();
    assert!(
        v_num
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("empty range")),
        "pg_catalog.int4 must reject inverted numeric bounds FROM (20) TO (15): {v_num:#?}"
    );

    // Unknown comparison on expression key must not false-conflict in MERGE
    let v_expr = engine
        .analyze(
            "CREATE TABLE expr_m (id numeric) PARTITION BY RANGE ((id + 0));
             CREATE TABLE expr_m1 PARTITION OF expr_m FOR VALUES FROM ('0') TO ('1.0');
             CREATE TABLE expr_m2 PARTITION OF expr_m FOR VALUES FROM ('1.00') TO ('2');
             ALTER TABLE expr_m MERGE PARTITIONS (expr_m1, expr_m2) INTO expr_m_all;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_expr.iter().any(|x| x.rule_id == "chain-conflict"),
        "expression-key MERGE with unprovable adjacency must not false-conflict: {v_expr:#?}"
    );

    // SPLIT coverage gap rejection for RANGE without DEFAULT
    engine
        .analyze(
            "CREATE TABLE sp_r (id int) PARTITION BY RANGE (id);
             CREATE TABLE sp_r_all PARTITION OF sp_r FOR VALUES FROM (1) TO (100);",
            &mut state,
        )
        .unwrap();
    let v_r_gap = engine
        .analyze(
            "ALTER TABLE sp_r SPLIT PARTITION sp_r_all INTO (
                 PARTITION sp_r_1 FOR VALUES FROM (1) TO (40),
                 PARTITION sp_r_2 FOR VALUES FROM (60) TO (100)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_r_gap
            .iter()
            .any(|x| x.rule_id == "chain-conflict"
                && x.reason.contains("does not match upper bound")),
        "RANGE SPLIT with gap [40, 60) and no DEFAULT must conflict: {v_r_gap:#?}"
    );

    // Same RANGE SPLIT is allowed when a DEFAULT partition exists
    engine
        .analyze(
            "CREATE TABLE sp_r_def PARTITION OF sp_r DEFAULT;",
            &mut state,
        )
        .unwrap();
    let v_r_with_def = engine
        .analyze(
            "ALTER TABLE sp_r SPLIT PARTITION sp_r_all INTO (
                 PARTITION sp_r_1 FOR VALUES FROM (1) TO (40),
                 PARTITION sp_r_2 FOR VALUES FROM (60) TO (100)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_r_with_def.iter().any(|x| x.rule_id == "chain-conflict"),
        "RANGE SPLIT with gap should succeed when DEFAULT partition exists: {v_r_with_def:#?}"
    );

    // SPLIT coverage gap rejection for LIST without DEFAULT
    engine
        .analyze(
            "CREATE TABLE sp_l (k int) PARTITION BY LIST (k);
             CREATE TABLE sp_l_all PARTITION OF sp_l FOR VALUES IN (1, 2, 3);",
            &mut state,
        )
        .unwrap();
    let v_l_gap = engine
        .analyze(
            "ALTER TABLE sp_l SPLIT PARTITION sp_l_all INTO (
                 PARTITION sp_l_1 FOR VALUES IN (1),
                 PARTITION sp_l_2 FOR VALUES IN (3)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        v_l_gap
            .iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("do not cover")),
        "LIST SPLIT dropping value 2 without DEFAULT must conflict: {v_l_gap:#?}"
    );
}

#[test]
fn pending_detach_partition_blocks_overlapping_sibling_and_joins_parent_cascade_drop() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE parent (id integer) PARTITION BY RANGE (id);
             CREATE TABLE p1 PARTITION OF parent FOR VALUES FROM (0) TO (10);",
            &mut state,
        )
        .unwrap();

    let parent = object_id("public", "parent");
    let p1 = object_id("public", "p1");
    state.local.graph.retain_edges(|edge| {
        !(edge.dependent == p1
            && edge.referenced == parent
            && matches!(edge.kind, DependencyKind::PartitionOf))
    });
    state.local.graph.add_edge(DependencyEdge::new(
        p1.clone(),
        parent.clone(),
        DependencyKind::PartitionDetachPending,
    ));

    // A pending-detach sibling still occupies [0, 10) until FINALIZE completes.
    let mut overlap_state = state.clone();
    let overlap = engine
        .analyze(
            "CREATE TABLE p2 PARTITION OF parent FOR VALUES FROM (5) TO (15);",
            &mut overlap_state,
        )
        .unwrap();
    assert!(
        overlap
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("overlap")),
        "pending-detach sibling must block overlapping partition bound: {overlap:#?}"
    );

    // Dropping the parent with CASCADE must also drop the pending-detach child.
    let drop_v = engine
        .analyze("DROP TABLE parent CASCADE;", &mut state)
        .unwrap();
    assert!(
        !drop_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP TABLE parent CASCADE should succeed: {drop_v:#?}"
    );
    assert!(
        !state.relation_is_present(&p1),
        "DROP TABLE parent CASCADE must cascade to PartitionDetachPending child"
    );
}

#[test]
fn partition_bound_comparison_handles_timestamptz_inet_uuid_and_quoted_casts() {
    let engine = setup_engine();

    // timestamptz: +02 is 2 hours earlier in UTC than +00, so [00:00+02, 00:00+00) is valid.
    let mut ts_state = setup_state();
    let ts_v = engine
        .analyze(
            "CREATE TABLE events_ts (ts timestamptz) PARTITION BY RANGE (ts);
             CREATE TABLE events_ts_p1 PARTITION OF events_ts
                 FOR VALUES FROM ('2026-01-01 00:00:00+02') TO ('2026-01-01 00:00:00+00');",
            &mut ts_state,
        )
        .unwrap();
    assert!(
        !ts_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "timestamptz range from +02 to +00 is strictly ascending in UTC: {ts_v:#?}"
    );

    // inet: 10.0.0.2 < 10.0.0.10 numerically (lexicographical would reject as inverted).
    let mut inet_state = setup_state();
    let inet_v = engine
        .analyze(
            "CREATE TABLE hosts (ip inet) PARTITION BY RANGE (ip);
             CREATE TABLE hosts_p1 PARTITION OF hosts
                 FOR VALUES FROM ('10.0.0.2') TO ('10.0.0.10');",
            &mut inet_state,
        )
        .unwrap();
    assert!(
        !inet_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "inet range from 10.0.0.2 to 10.0.0.10 is strictly ascending: {inet_v:#?}"
    );

    // uuid: case-insensitive UUID equality must detect overlap.
    let mut uuid_state = setup_state();
    let uuid_v = engine
        .analyze(
            "CREATE TABLE items_u (u uuid) PARTITION BY RANGE (u);
             CREATE TABLE items_u_p1 PARTITION OF items_u
                 FOR VALUES FROM ('a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11') TO ('a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a20');
             CREATE TABLE items_u_p2 PARTITION OF items_u
                 FOR VALUES FROM ('A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11') TO ('A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A30');",
            &mut uuid_state,
        )
        .unwrap();
    assert!(
        uuid_v
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("overlap")),
        "case-insensitively equal UUID bounds must conflict as overlapping: {uuid_v:#?}"
    );

    // Quote-aware cast splitting: 'a::b'::text in a LIST partition must preserve inner '::'.
    let mut list_state = setup_state();
    let list_v = engine
        .analyze(
            "CREATE TABLE kv (k text) PARTITION BY LIST (k);
             CREATE TABLE kv_p1 PARTITION OF kv FOR VALUES IN ('a::b'::text);
             ALTER TABLE kv DETACH PARTITION kv_p1 CONCURRENTLY;",
            &mut list_state,
        )
        .unwrap();
    assert!(
        !list_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "quoted literal containing :: should detach cleanly: {list_v:#?}"
    );
    let retained = list_state
        .local
        .constraints
        .iter()
        .find(|((tid, _), c)| {
            *tid == object_id("public", "kv_p1") && c.kind == ConstraintKind::Check
        })
        .and_then(|(_, c)| c.definition.as_deref());
    assert!(
        retained.is_some_and(|def| def.contains("a::b")),
        "retained CHECK must preserve 'a::b' literal: {retained:?}"
    );

    // PG float8->int uses IEEE-754 round-half-to-even (2.5::float8::int == 2),
    // while numeric->int uses round-half-away-from-zero (2.5::int == 3).
    let mut round_state = setup_state();
    let round_v = engine
        .analyze(
            "CREATE TABLE nums (n int) PARTITION BY RANGE (n);
             CREATE TABLE nums_p1 PARTITION OF nums FOR VALUES FROM (2.5::float8::int) TO (3);",
            &mut round_state,
        )
        .unwrap();
    assert!(
        !round_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG float8->int rounds 2.5 to 2 so [2, 3) is non-empty: {round_v:#?}"
    );
    let mut numeric_round_state = setup_state();
    let numeric_round_v = engine
        .analyze(
            "CREATE TABLE nums_num (n int) PARTITION BY RANGE (n);
             CREATE TABLE nums_num_p1 PARTITION OF nums_num FOR VALUES FROM (2.5::int) TO (3);",
            &mut numeric_round_state,
        )
        .unwrap();
    assert!(
        numeric_round_v
            .iter()
            .any(|v| v.rule_id == "chain-conflict"),
        "PG numeric->int rounds 2.5 to 3 so [3, 3) must conflict as an empty range: {numeric_round_v:#?}"
    );

    // Out-of-range date year literals must fail closed without integer overflow or panic.
    let mut extreme_date_state = setup_state();
    let _ = engine
        .analyze(
            "CREATE TABLE events_date (d date) PARTITION BY RANGE (d);
             CREATE TABLE events_date_p1 PARTITION OF events_date
                 FOR VALUES FROM ('2025-01-01') TO ('999999999999999999-01-01');",
            &mut extreme_date_state,
        )
        .unwrap();
}

#[test]
fn permanent_partition_of_temporary_parent_and_like_including_indexes_on_partitioned_table_conflict()
 {
    let engine = setup_engine();

    let mut temp_state = setup_state();
    let temp_v = engine
        .analyze(
            "CREATE TEMP TABLE tmp_parent (id int) PARTITION BY RANGE (id);
             CREATE TABLE public.perm_child PARTITION OF tmp_parent FOR VALUES FROM (0) TO (10);",
            &mut temp_state,
        )
        .unwrap();
    assert!(
        temp_v.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason
                    .contains("permanent relation as partition of temporary relation")
        }),
        "permanent partition of temporary parent must conflict: {temp_v:#?}"
    );

    let mut like_state = setup_state();
    let like_v = engine
        .analyze(
            "CREATE TABLE src_tbl (id int PRIMARY KEY, tenant_id int);
             CREATE TABLE dst_tbl (LIKE src_tbl INCLUDING INDEXES) PARTITION BY RANGE (tenant_id);",
            &mut like_state,
        )
        .unwrap();
    assert!(
        like_v.iter().any(|v| {
            v.rule_id == "chain-conflict"
                && v.reason.contains("must include all partitioning columns")
        }),
        "LIKE INCLUDING INDEXES on partitioned table must enforce partition key inclusion: {like_v:#?}"
    );
}

#[test]
fn incomparable_partition_bound_taints_unmodeled_state() {
    let engine = setup_engine();
    let mut state = setup_state();
    // Within +/-16h, ordering between an explicit-offset bound and a timezone-less
    // timestamptz bound genuinely depends on the session TimeZone.
    let v = engine
        .analyze(
            "CREATE TABLE ts_events (created_at timestamptz) PARTITION BY RANGE (created_at);
             CREATE TABLE ts_events_a PARTITION OF ts_events
                 FOR VALUES FROM ('2025-01-01 00:00:00+00') TO ('2025-01-01 06:00:00');",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "incomparable timestamptz bounds should not emit a false conflict: {v:#?}"
    );
    assert_eq!(
        state.local.confidence,
        Confidence::Tainted,
        "incomparable partition bounds must taint confidence"
    );
}

#[test]
fn timestamptz_date_only_overlap_and_date_offset_inverted_bounds_conflict() {
    let engine = setup_engine();

    // Date-only timestamptz bounds overlapping an existing +00 partition must conflict
    // even without knowing the session timezone (28-day span exceeds +/-16h).
    let mut overlap_state = setup_state();
    let overlap_v = engine
        .analyze(
            "CREATE TABLE ts_overlap (created_at timestamptz) PARTITION BY RANGE (created_at);
             CREATE TABLE ts_overlap_feb_tz PARTITION OF ts_overlap
                 FOR VALUES FROM ('2025-02-01 00:00:00+00') TO ('2025-03-01 00:00:00+00');
             CREATE TABLE ts_overlap_feb_date PARTITION OF ts_overlap
                 FOR VALUES FROM ('2025-02-01') TO ('2025-03-01');",
            &mut overlap_state,
        )
        .unwrap();
    assert!(
        overlap_v
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("overlap")),
        "date-only timestamptz range overlapping a +00 partition must conflict: {overlap_v:#?}"
    );

    // Adjacent date-only and +00 partitions must NOT falsely conflict when timezone is unknown.
    let mut adj_state = setup_state();
    let adj_v = engine
        .analyze(
            "CREATE TABLE ts_adj (created_at timestamptz) PARTITION BY RANGE (created_at);
             CREATE TABLE ts_adj_jan PARTITION OF ts_adj
                 FOR VALUES FROM ('2025-01-01 00:00:00+00') TO ('2025-02-01 00:00:00+00');
             CREATE TABLE ts_adj_feb PARTITION OF ts_adj
                 FOR VALUES FROM ('2025-02-01') TO ('2025-03-01');",
            &mut adj_state,
        )
        .unwrap();
    assert!(
        !adj_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "adjacent +00 and date-only partitions must not falsely conflict: {adj_v:#?}"
    );

    // Inverted date-plus-offset bounds ('2025-09-01+00' TO '2025-08-01+00') must conflict.
    for (label, from_lit, to_lit) in [
        ("compact_plus", "2025-09-01+00", "2025-08-01+00"),
        ("spaced_plus", "2025-09-01 +00", "2025-08-01 +00"),
        ("z_suffix", "2025-09-01Z", "2025-08-01Z"),
    ] {
        let mut inv_state = setup_state();
        let sql = format!(
            "CREATE TABLE ts_inv_{label} (created_at timestamptz) PARTITION BY RANGE (created_at);
             CREATE TABLE ts_inv_{label}_p PARTITION OF ts_inv_{label}
                 FOR VALUES FROM ('{from_lit}') TO ('{to_lit}');"
        );
        let inv_v = engine.analyze(&sql, &mut inv_state).unwrap();
        assert!(
            inv_v
                .iter()
                .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("empty range bound")),
            "inverted {label} timestamptz bound must conflict: {inv_v:#?}"
        );
    }
}

#[test]
fn attach_partition_checks_collation_generated_expr_and_check_expression_regardless_of_name() {
    let engine = setup_engine();

    // Collation mismatch must be refused
    let mut coll_state = setup_state();
    let coll_v = engine
        .analyze(
            r#"CREATE TABLE coll_p (k text COLLATE "C") PARTITION BY LIST (k);
               CREATE TABLE coll_c (k text COLLATE "POSIX");
               ALTER TABLE coll_p ATTACH PARTITION coll_c FOR VALUES IN ('a');"#,
            &mut coll_state,
        )
        .unwrap();
    assert!(
        coll_v
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("collation")),
        "mismatched column collation on ATTACH PARTITION must conflict: {coll_v:#?}"
    );

    // Generated expression mismatch must be refused
    let mut gen_state = setup_state();
    let gen_v = engine
        .analyze(
            "CREATE TABLE gen_p (a int, b int GENERATED ALWAYS AS (a * 2) STORED) PARTITION BY RANGE (a);
             CREATE TABLE gen_c (a int, b int GENERATED ALWAYS AS (a * 3) STORED);
             ALTER TABLE gen_p ATTACH PARTITION gen_c FOR VALUES FROM (0) TO (10);",
            &mut gen_state,
        )
        .unwrap();
    assert!(
        gen_v
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("generation expression")),
        "mismatched generated expression on ATTACH PARTITION must conflict: {gen_v:#?}"
    );

    // CHECK constraint matched by expression even when child uses a different constraint name
    let mut chk_state = setup_state();
    let chk_v = engine
        .analyze(
            "CREATE TABLE chk_p (a int, CONSTRAINT parent_pos CHECK (a > 0)) PARTITION BY RANGE (a);
             CREATE TABLE chk_c (a int, CONSTRAINT child_different_name CHECK (a > 0));
             ALTER TABLE chk_p ATTACH PARTITION chk_c FOR VALUES FROM (1) TO (100);",
            &mut chk_state,
        )
        .unwrap();
    assert!(
        !chk_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "child CHECK constraint with matching expression and different name must be accepted: {chk_v:#?}"
    );
}

#[test]
fn partition_of_and_inherits_reject_mismatched_type_modifier_and_accept_builtin_aliases() {
    let engine = setup_engine();

    let mut alias_state = setup_state();
    let alias_v = engine
        .analyze(
            "CREATE TABLE base_alias (a int4, b varchar(20));
             CREATE TABLE child_alias (a integer, b character varying(20)) INHERITS (base_alias);",
            &mut alias_state,
        )
        .unwrap();
    assert!(
        !alias_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "equivalent builtin aliases with matching typmods must be accepted: {alias_v:#?}"
    );

    let mut mismatch_state = setup_state();
    let mismatch_v = engine
        .analyze(
            "CREATE TABLE base_mod (b varchar(10));
             CREATE TABLE child_mod (b varchar(20)) INHERITS (base_mod);",
            &mut mismatch_state,
        )
        .unwrap();
    assert!(
        mismatch_v.iter().any(|v| v.rule_id == "chain-conflict"
            && v.reason.contains("conflicts with an inherited column type")),
        "mismatched varchar typmod on INHERITS must conflict: {mismatch_v:#?}"
    );
}

#[test]
fn add_check_unique_primary_key_and_alter_constraint_cascade_to_partitions() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE casc_p (a int, b int) PARTITION BY RANGE (a);
             CREATE TABLE casc_c PARTITION OF casc_p FOR VALUES FROM (0) TO (100);
             ALTER TABLE casc_p ADD CONSTRAINT casc_chk CHECK (b > 0);
             ALTER TABLE casc_p ADD CONSTRAINT casc_uq UNIQUE (a, b);
             ALTER TABLE casc_p ADD PRIMARY KEY (a);
             ALTER TABLE casc_p ALTER CONSTRAINT casc_chk NOT ENFORCED;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "parent constraint additions and ALTER CONSTRAINT should succeed: {v:#?}"
    );
    let child_id = object_id("public", "casc_c");
    let child_chk = state
        .local
        .constraints
        .get(&(child_id.clone(), "casc_chk".to_string()))
        .expect("CHECK constraint must cascade to partition");
    assert!(
        !child_chk.enforced,
        "ALTER CONSTRAINT ... NOT ENFORCED must cascade to partition CHECK constraint"
    );
    assert!(
        state
            .local
            .constraints
            .values()
            .any(|c| c.table_id == child_id && c.kind == ConstraintKind::Unique),
        "UNIQUE constraint must cascade to partition"
    );
    assert!(
        state
            .local
            .constraints
            .values()
            .any(|c| c.table_id == child_id && c.kind == ConstraintKind::PrimaryKey),
        "PRIMARY KEY constraint must cascade to partition"
    );
    let Some(RelationOverlay::Present(child_rel)) = state.local.relations.get(&child_id) else {
        panic!("child partition must exist");
    };
    assert!(
        !child_rel.get_column("a").expect("a column").is_nullable,
        "PRIMARY KEY cascade must mark partition key column NOT NULL"
    );

    // Compound ALTER failure after ALTER CONSTRAINT must not leave mutated constraint state
    let v_fail = engine
        .analyze(
            "ALTER TABLE casc_p ALTER CONSTRAINT casc_chk ENFORCED, DROP COLUMN missing_col;",
            &mut state,
        )
        .unwrap();
    assert!(
        v_fail.iter().any(|x| x.rule_id == "chain-conflict"),
        "compound ALTER with missing column must conflict: {v_fail:#?}"
    );
    let parent_chk = state
        .local
        .constraints
        .get(&(object_id("public", "casc_p"), "casc_chk".to_string()))
        .expect("parent CHECK constraint must remain");
    assert!(
        !parent_chk.enforced,
        "failed compound ALTER must not leak ALTER CONSTRAINT mutation into state"
    );
}

#[test]
fn drop_column_and_set_type_cascade_to_partitions_and_inherited_children() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE p_col (a int, b varchar(10), c int) PARTITION BY RANGE (a);
             CREATE TABLE c_part PARTITION OF p_col FOR VALUES FROM (0) TO (10);
             CREATE TABLE p_inh (x int, y int);
             CREATE TABLE c_inh (y int) INHERITS (p_inh);
             ALTER TABLE p_col ALTER COLUMN b TYPE varchar(30);
             ALTER TABLE p_col DROP COLUMN c;
             ALTER TABLE p_inh DROP COLUMN x;
             ALTER TABLE p_inh DROP COLUMN y;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "column type change and drops should succeed: {v:#?}"
    );
    let Some(RelationOverlay::Present(part)) =
        state.local.relations.get(&object_id("public", "c_part"))
    else {
        panic!("c_part must exist");
    };
    assert!(
        !part.has_column("c"),
        "DROP COLUMN must cascade to partition"
    );
    assert_eq!(
        part.get_column("b").and_then(|c| c.data_type.as_deref()),
        Some("varchar(30)"),
        "SET TYPE must cascade to partition"
    );

    let Some(RelationOverlay::Present(inh)) =
        state.local.relations.get(&object_id("public", "c_inh"))
    else {
        panic!("c_inh must exist");
    };
    assert!(
        !inh.has_column("x"),
        "DROP COLUMN of purely inherited column must cascade to child"
    );
    assert!(
        inh.has_column("y"),
        "DROP COLUMN must preserve child column that is also locally defined"
    );
}

#[test]
fn merge_and_split_partitions_preserve_reused_partition_metadata() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(200_000);
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            r#"CREATE TABLE ms_p (a int, label text COLLATE "C") PARTITION BY RANGE (a);
               CREATE TABLE ms_p1 PARTITION OF ms_p FOR VALUES FROM (0) TO (10);
               CREATE TABLE ms_p2 PARTITION OF ms_p FOR VALUES FROM (10) TO (20);
               ALTER TABLE ms_p MERGE PARTITIONS (ms_p1, ms_p2) INTO ms_p1;
               ALTER TABLE ms_p SPLIT PARTITION ms_p1 INTO (
                   PARTITION ms_p1 FOR VALUES FROM (0) TO (10),
                   PARTITION ms_p3 FOR VALUES FROM (10) TO (20)
               );"#,
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "MERGE and SPLIT reusing source partition name should succeed: {v:#?}"
    );
    let Some(RelationOverlay::Present(reused)) =
        state.local.relations.get(&object_id("public", "ms_p1"))
    else {
        panic!("reused partition ms_p1 must exist");
    };
    assert_eq!(
        reused.column_collations.get("label").map(String::as_str),
        Some("C"),
        "reused partition must preserve local column metadata across MERGE and SPLIT"
    );
}

#[test]
fn drop_column_on_grandparent_stops_at_locally_defined_middle_inheritance_child() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE inh_gp (x int, z int);
             CREATE TABLE inh_mid (x int) INHERITS (inh_gp);
             CREATE TABLE inh_leaf () INHERITS (inh_mid);
             ALTER TABLE inh_gp DROP COLUMN x;
             ALTER TABLE inh_gp DROP COLUMN z;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "grandparent column drops should succeed: {v:#?}"
    );
    let Some(RelationOverlay::Present(mid)) =
        state.local.relations.get(&object_id("public", "inh_mid"))
    else {
        panic!("inh_mid must exist");
    };
    let Some(RelationOverlay::Present(leaf)) =
        state.local.relations.get(&object_id("public", "inh_leaf"))
    else {
        panic!("inh_leaf must exist");
    };
    assert!(
        mid.has_column("x"),
        "middle child with local definition must retain x"
    );
    assert!(
        leaf.has_column("x"),
        "leaf child inheriting x from middle child must retain x when middle child retains it"
    );
    assert!(
        !mid.has_column("z") && !leaf.has_column("z"),
        "purely inherited column z must still cascade through all levels"
    );
}
