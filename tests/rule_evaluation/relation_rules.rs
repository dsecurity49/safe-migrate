use super::*;
use safe_migrate::_internal::analysis::graph::{DependencyEdge, DependencyKind};
use safe_migrate::_internal::db::cache::{DbCache, InheritanceCache};
use safe_migrate::_internal::report::violations::Violation;

#[test]
fn test_rule_size_aware_toast_escalation() {
    let engine = setup_engine();

    let mut cache = crate::common::synced_cache();

    let tid = object_id("public", "t_toast");

    let mut rel = RelationState::new(
        tid.clone(),
        ObjectId::new("public", "postgres"),
        0,
        Some(50_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );

    rel.columns.push(Column {
        name: "data".into(),
        data_type: Some("text".into()),
        type_id: None,
        is_nullable: true,
        default: None,
        avg_width: Some(3000),
        default_expr_text: None,
        type_modifier: None,
        storage: None,
        compression: None,
        statistics_target: None,
        options: Default::default(),
        generated: None,
    });

    cache.insert_baseline(tid, rel);

    let mut state = AnalysisState::new(cache);

    let violations = engine
        .analyze(
            "
                ALTER TABLE t_toast
                ADD COLUMN c INT DEFAULT random();
                ",
            &mut state,
        )
        .unwrap();

    assert!(violations.iter().any(|v| v.rule_id.contains("size")
        || v.rule_id.contains("rewrite")
        || v.rule_id.contains("toast")));
}

#[test]
fn test_rule_blocking_constraint_check_and_not_valid_fast_path() {
    let engine = setup_engine();

    let mut cache = crate::common::synced_cache();

    cache.insert_baseline(
        object_id("public", "t"),
        RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );

    let mut state = AnalysisState::new(cache);

    let v1 = engine
        .analyze(
            "
                ALTER TABLE t
                ADD CONSTRAINT c CHECK (id > 0);
                ",
            &mut state,
        )
        .unwrap();

    assert!(v1.iter().any(|v| v.rule_id.contains("constraint")));

    let v2 = engine
        .analyze(
            "
                ALTER TABLE t
                ADD CONSTRAINT c2 CHECK (id > 0) NOT VALID;
                ",
            &mut state,
        )
        .unwrap();

    assert!(!v2.iter().any(|v| v.rule_id == "blocking-constraint"));
}

#[test]
fn test_rule_blocking_constraint_reports_lock_modes() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(crate::common::synced_cache());

    engine
        .analyze(
            "CREATE TABLE parent (id integer PRIMARY KEY);
             CREATE TABLE child (id integer, parent_id integer);",
            &mut state,
        )
        .unwrap();
    for overlay in state.local.relations.values_mut() {
        if let safe_migrate::_internal::model::relation::RelationOverlay::Present(relation) =
            overlay
        {
            relation.estimated_rows = Some(500_000);
            relation.last_analyze = Some("2026-01-01 00:00:00".to_string());
        }
    }

    let check_findings = engine
        .analyze(
            "ALTER TABLE child ADD CONSTRAINT child_check CHECK (id > 0);",
            &mut state,
        )
        .unwrap();
    let check = check_findings
        .iter()
        .find(|violation| {
            violation.rule_id == "blocking-constraint" && violation.reason.contains("child_check")
        })
        .expect("valid CHECK constraint should be reported");
    assert!(!check.reason.contains("ACCESS EXCLUSIVE"), "{check:#?}");
    assert!(
        !check.recipe.contains("ACCESS EXCLUSIVE") && !check.recipe.contains("FOREIGN KEY"),
        "CHECK scan recipe must not repeat lock-mode text: {check:#?}"
    );
    let check_lock = check_findings
        .iter()
        .find(|violation| {
            violation.rule_id == "lock-risk" && violation.reason.contains("CHECK constraint")
        })
        .expect("valid CHECK constraint must have a separate lock-risk finding");
    assert!(
        check_lock.reason.contains("ACCESS EXCLUSIVE"),
        "{check_lock:#?}"
    );

    let foreign_key_findings = engine
        .analyze(
            "ALTER TABLE child ADD CONSTRAINT child_fk FOREIGN KEY (parent_id) REFERENCES parent(id);",
            &mut state,
        )
        .unwrap();
    let foreign_key = foreign_key_findings
        .iter()
        .find(|violation| {
            violation.rule_id == "blocking-constraint" && violation.reason.contains("child_fk")
        })
        .expect("valid FOREIGN KEY constraint should be reported");
    assert!(
        !foreign_key.reason.contains("SHARE ROW EXCLUSIVE"),
        "{foreign_key:#?}"
    );
    assert!(
        foreign_key.reason.contains("child") && foreign_key.reason.contains("parent"),
        "{foreign_key:#?}"
    );
    assert!(
        !foreign_key.recipe.contains("SHARE ROW EXCLUSIVE")
            && foreign_key.recipe.contains("FOREIGN KEY")
            && !foreign_key.recipe.contains("CHECK"),
        "FOREIGN KEY scan recipe must not repeat lock-mode text: {foreign_key:#?}"
    );
    let foreign_key_lock = foreign_key_findings
        .iter()
        .find(|violation| {
            violation.rule_id == "lock-risk" && violation.reason.contains("FOREIGN KEY")
        })
        .expect("valid FOREIGN KEY must have a separate lock-risk finding");
    assert!(
        foreign_key_lock.reason.contains("SHARE ROW EXCLUSIVE")
            && foreign_key_lock.reason.contains("child")
            && foreign_key_lock.reason.contains("parent"),
        "{foreign_key_lock:#?}"
    );

    engine
        .analyze(
            "ALTER TABLE child ADD CONSTRAINT child_fk_pending FOREIGN KEY (parent_id) REFERENCES parent(id) NOT VALID;",
            &mut state,
        )
        .unwrap();
    let validate_findings = engine
        .analyze(
            "ALTER TABLE child VALIDATE CONSTRAINT child_fk_pending;",
            &mut state,
        )
        .unwrap();
    let validate = validate_findings
        .iter()
        .find(|violation| {
            violation.rule_id == "blocking-constraint"
                && violation.reason.contains("child_fk_pending")
        })
        .expect("validating a pending constraint should be reported");
    assert!(
        !validate.reason.contains("SHARE UPDATE EXCLUSIVE"),
        "{validate:#?}"
    );
    let validate_lock = validate_findings
        .iter()
        .find(|violation| {
            violation.rule_id == "lock-risk" && violation.reason.contains("Validating a constraint")
        })
        .expect("VALIDATE must have a separate lock-risk finding");
    assert!(
        validate_lock.reason.contains("SHARE UPDATE EXCLUSIVE"),
        "{validate_lock:#?}"
    );
}

#[test]
fn test_rule_blocking_constraint_validate_scans_large_table() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.insert_baseline(
        object_id("public", "t"),
        RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    let added = engine
        .analyze(
            "ALTER TABLE t ADD CONSTRAINT c CHECK (id > 0) NOT VALID;",
            &mut state,
        )
        .unwrap();
    assert!(
        !added
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint"),
        "NOT VALID must not be reported as blocking: {added:#?}"
    );

    let validated = engine
        .analyze("ALTER TABLE t VALIDATE CONSTRAINT c;", &mut state)
        .unwrap();
    let finding = validated
        .iter()
        .find(|violation| violation.rule_id == "blocking-constraint")
        .expect("validating a large table must be reported");
    assert_eq!(finding.tier, ViolationTier::Tier3);
    assert_eq!(finding.object_kind, ObjectKind::Table);
    assert!(
        finding.reason.contains("'c'") && finding.reason.contains("scans the table"),
        "{finding:#?}"
    );

    let again = engine
        .analyze("ALTER TABLE t VALIDATE CONSTRAINT c;", &mut state)
        .unwrap();
    assert!(
        !again
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint"),
        "re-validating a valid constraint scans nothing: {again:#?}"
    );
}

#[test]
fn test_rule_blocking_constraint_validate_small_table_is_silent() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.insert_baseline(
        object_id("public", "t"),
        RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(10),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    engine
        .analyze(
            "ALTER TABLE t ADD CONSTRAINT c CHECK (id > 0) NOT VALID;",
            &mut state,
        )
        .unwrap();
    let violations = engine
        .analyze("ALTER TABLE t VALIDATE CONSTRAINT c;", &mut state)
        .unwrap();

    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint"),
        "{violations:#?}"
    );
}

fn domain_rule_state(column_type: &str, relation_rows: u64) -> AnalysisState {
    let mut cache = crate::common::synced_cache();
    let domain = object_id("public", "d");
    cache.types.insert(
        domain.clone(),
        TypeState {
            id: domain.clone(),
            generation: 0,
            owner: ObjectId::new("", "postgres"),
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
        },
    );
    let table = object_id("public", "t");
    let mut relation = RelationState::new(
        table.clone(),
        ObjectId::new("public", "postgres"),
        0,
        Some(relation_rows),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    relation.columns.push(Column {
        name: "value".into(),
        data_type: Some(column_type.into()),
        type_id: Some(object_id("public", column_type)),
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
    cache.insert_baseline(table, relation);
    AnalysisState::new(cache)
}

#[test]
fn domain_validation_uses_relations_that_store_the_domain() {
    let engine = setup_engine();
    let mut state = domain_rule_state("d", 500_000);
    let violations = engine
        .analyze(
            "ALTER DOMAIN d ADD CONSTRAINT c CHECK (VALUE > 0);",
            &mut state,
        )
        .unwrap();
    assert!(
        violations.iter().any(|violation| {
            violation.rule_id == "blocking-constraint"
                && violation.object_kind == ObjectKind::Domain
                && violation.tier == ViolationTier::Tier1
        }),
        "{violations:#?}"
    );

    let violations = engine
        .analyze(
            "ALTER DOMAIN d ADD CONSTRAINT c2 CHECK (VALUE > 0) NOT VALID;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint")
    );

    let violations = engine
        .analyze("ALTER DOMAIN d VALIDATE CONSTRAINT c2;", &mut state)
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint")
    );

    let violations = engine
        .analyze("ALTER DOMAIN d VALIDATE CONSTRAINT c2;", &mut state)
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint"),
        "an already validated constraint is a no-op: {violations:#?}"
    );

    let violations = engine
        .analyze("ALTER DOMAIN d SET NOT NULL;", &mut state)
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint")
    );
}

#[test]
fn domain_validation_estimates_nested_domain_columns() {
    let engine = setup_engine();
    let mut state = domain_rule_state("e", 500_000);
    let nested = object_id("public", "e");
    state.local.types.insert(
        nested.clone(),
        TypeOverlay::Present(TypeState {
            id: nested.clone(),
            generation: 1,
            owner: ObjectId::new("", "postgres"),
            kind: TypeKind::Domain {
                base_type: "d".into(),
                base_type_id: Some(object_id("public", "d")),
                collation: None,
                collation_id: None,
                default: None,
                default_text: None,
                not_null: false,
                not_null_constraint: None,
                constraints: Default::default(),
            },
        }),
    );
    let table = object_id("public", "t");
    let Some(RelationOverlay::Present(relation)) = state.local.relations.get_mut(&table) else {
        panic!("baseline relation missing");
    };
    relation.columns[0].type_id = Some(nested);
    let violations = engine
        .analyze(
            "ALTER DOMAIN d ADD CONSTRAINT c CHECK (VALUE > 0);",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint")
    );
}

#[test]
fn test_rule_blocking_constraint_pk_and_unique() {
    let engine = setup_engine();

    let mut cache = crate::common::synced_cache();

    let mut rel = RelationState::new(
        object_id("public", "t"),
        ObjectId::new("public", "postgres"),
        0,
        Some(500_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns.push(Column::migration_created(
        "id".into(),
        Some("integer".into()),
        false,
        None,
    ));
    cache.insert_baseline(object_id("public", "t"), rel);

    let mut state = AnalysisState::new(cache);

    let v1 = engine
        .analyze("ALTER TABLE t ADD PRIMARY KEY (id);", &mut state)
        .unwrap();

    assert!(
        v1.iter()
            .any(|v| v.rule_id.contains("constraint") || v.rule_id.contains("index"))
    );

    let v2 = engine
        .analyze("ALTER TABLE t ADD UNIQUE (id);", &mut state)
        .unwrap();

    assert!(
        v2.iter()
            .any(|v| v.rule_id.contains("constraint") || v.rule_id.contains("index"))
    );
}

#[test]
fn test_rule_partition_attach_detach() {
    let engine = setup_engine();

    let mut cache = crate::common::synced_cache();

    baseline_table(&mut cache, "p", 500_000, Some("LIST"));
    baseline_table(&mut cache, "c", 500_000, None);

    let mut state = AnalysisState::new(cache);

    let v1 = engine
        .analyze(
            "
                ALTER TABLE p
                ATTACH PARTITION c
                FOR VALUES IN (1);
                ",
            &mut state,
        )
        .unwrap();

    assert!(v1.iter().any(|v| v.rule_id.contains("partition")));

    let v2 = engine
        .analyze(
            "
                ALTER TABLE p
                DETACH PARTITION c;
                ",
            &mut state,
        )
        .unwrap();

    assert!(v2.iter().any(|v| v.rule_id.contains("partition")));
}

fn baseline_table(
    cache: &mut DbCache,
    name: &str,
    rows: u64,
    partition_type: Option<&str>,
) -> ObjectId {
    let id = object_id("public", name);
    let mut relation = RelationState::new(
        id.clone(),
        ObjectId::new("public", "postgres"),
        0,
        Some(rows),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    relation.last_analyze = Some("2026-01-01 00:00:00+00".to_string());
    relation.partition_type = partition_type.map(str::to_string);
    cache.insert_baseline(id.clone(), relation);
    id
}

fn partition_violations(cache: DbCache, sql: &str) -> Vec<Violation> {
    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    engine.analyze(sql, &mut state).unwrap()
}

fn has_partition_tier1(violations: &[Violation], needle: &str) -> bool {
    violations.iter().any(|violation| {
        violation.rule_id == "blocking-partition-mutation"
            && violation.tier == ViolationTier::Tier1
            && violation.reason.contains(needle)
    })
}

#[test]
fn attach_partition_cost_uses_candidate_rows_not_parent_rows() {
    let mut cache = synced_cache();
    baseline_table(&mut cache, "p", 0, Some("LIST"));
    baseline_table(&mut cache, "c", 500_000, None);

    let violations =
        partition_violations(cache, "ALTER TABLE p ATTACH PARTITION c FOR VALUES IN (1);");

    assert!(
        has_partition_tier1(&violations, "500000"),
        "candidate partition rows must drive ATTACH cost: {violations:?}"
    );
}

#[test]
fn attach_partition_cost_does_not_use_parent_rows() {
    let mut cache = synced_cache();
    baseline_table(&mut cache, "p", 500_000, Some("LIST"));
    baseline_table(&mut cache, "c", 0, None);

    let violations =
        partition_violations(cache, "ALTER TABLE p ATTACH PARTITION c FOR VALUES IN (1);");

    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "blocking-partition-mutation"),
        "a small candidate partition must not inherit the parent estimate: {violations:?}"
    );
}

#[test]
fn attach_partition_cost_includes_default_partition_rows() {
    let mut cache = synced_cache();
    let parent = baseline_table(&mut cache, "p", 0, Some("LIST"));
    baseline_table(&mut cache, "c", 0, None);
    let default = baseline_table(&mut cache, "p_default", 500_000, None);
    cache.relations.get_mut(&default).unwrap().partition_bound = Some("DEFAULT".into());
    cache.inheritances.push(InheritanceCache {
        child: default,
        parent,
        sequence: 0,
        is_partition: true,
        detach_pending: false,
    });

    let violations =
        partition_violations(cache, "ALTER TABLE p ATTACH PARTITION c FOR VALUES IN (1);");

    assert!(
        has_partition_tier1(&violations, "default partition public.p_default"),
        "the default partition scan must drive ATTACH cost: {violations:?}"
    );
}

#[test]
fn attach_partition_cost_sums_candidate_and_default_rows() {
    let mut cache = synced_cache();
    let parent = baseline_table(&mut cache, "p", 0, Some("LIST"));
    baseline_table(&mut cache, "c", 60_000, None);
    let default = baseline_table(&mut cache, "p_default", 60_000, None);
    cache.relations.get_mut(&default).unwrap().partition_bound = Some("DEFAULT".into());
    cache.inheritances.push(InheritanceCache {
        child: default,
        parent,
        sequence: 0,
        is_partition: true,
        detach_pending: false,
    });

    let violations =
        partition_violations(cache, "ALTER TABLE p ATTACH PARTITION c FOR VALUES IN (1);");

    assert!(
        has_partition_tier1(&violations, "120000"),
        "both scanned relations contribute rows: {violations:?}"
    );
}

#[test]
fn attach_partition_cost_sums_nested_partition_leaves() {
    let mut cache = synced_cache();
    baseline_table(&mut cache, "p", 0, Some("RANGE"));
    let child = baseline_table(&mut cache, "c", 0, Some("RANGE"));
    let leaf = baseline_table(&mut cache, "c_leaf", 500_000, None);
    cache.inheritances.push(InheritanceCache {
        child: leaf,
        parent: child,
        sequence: 0,
        is_partition: true,
        detach_pending: false,
    });

    let violations = partition_violations(
        cache,
        "ALTER TABLE p ATTACH PARTITION c FOR VALUES FROM (0) TO (10);",
    );

    assert!(
        has_partition_tier1(&violations, "500000"),
        "nested partition leaves must be scanned: {violations:?}"
    );
}

#[test]
fn detach_partition_cost_still_uses_parent_rows() {
    let mut cache = synced_cache();
    let parent = baseline_table(&mut cache, "p", 500_000, Some("LIST"));
    let child = baseline_table(&mut cache, "c", 0, None);
    cache.inheritances.push(InheritanceCache {
        child,
        parent,
        sequence: 0,
        is_partition: true,
        detach_pending: false,
    });

    let violations = partition_violations(cache, "ALTER TABLE p DETACH PARTITION c;");

    assert!(
        has_partition_tier1(&violations, "heavily utilized parent table public.p"),
        "DETACH cost remains parent-based: {violations:?}"
    );
}

#[test]
fn test_rule_volatile_default_create() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "
                CREATE TABLE t(
                    id int DEFAULT random()
                );
                ",
            &mut state,
        )
        .unwrap();

    assert!(
        v.iter()
            .any(|v| v.rule_id.contains("volatile") || v.rule_id.contains("default"))
    );
}

#[test]
fn test_rule_volatile_default_alter() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    let tid = object_id("public", "t");
    let rel = RelationState::new(
        tid.clone(),
        object_id("public", "postgres"),
        0,
        Some(10),
        safe_migrate::_internal::model::relation::RelationKind::Table,
        safe_migrate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    cache.insert_baseline(tid, rel);
    let mut state = AnalysisState::new(cache);

    // test ADD COLUMN
    let v = engine
        .analyze(
            "ALTER TABLE t ADD COLUMN new_col int DEFAULT random();",
            &mut state,
        )
        .unwrap();
    assert!(v.iter().any(|v| v.rule_id == "volatile-default"));

    // test SET DEFAULT
    let v2 = engine
        .analyze(
            "ALTER TABLE t ALTER COLUMN new_col SET DEFAULT random();",
            &mut state,
        )
        .unwrap();
    assert!(v2.iter().any(|v| v.rule_id == "volatile-default"));

    let v3 = engine
            .analyze(
                "ALTER TABLE t ADD COLUMN nested_default double precision DEFAULT coalesce(random(), 0);",
                &mut state,
            )
            .unwrap();
    assert!(v3.iter().any(|v| v.rule_id == "volatile-default"));
}

#[test]
fn test_rule_concurrent_index() {
    let engine = setup_engine();
    let mut state = setup_state();

    // 1. Setup table
    engine
        .analyze("CREATE TABLE t(id int);", &mut state)
        .unwrap();

    // 2. Force the table to be "massive" and originate from an old transaction
    // to bypass the same-transaction exemption logic we introduced.
    if let Some(safe_migrate::_internal::model::relation::RelationOverlay::Present(rel)) =
        state.local.relations.get_mut(&object_id("public", "t"))
    {
        rel.estimated_rows = Some(500_000);
        rel.created_at_tx_depth = 999;
    }

    // 3. Evaluate synchronous lock escalation
    let v1 = engine
        .analyze("CREATE INDEX i ON t(id);", &mut state)
        .unwrap();

    assert!(
        v1.iter()
            .any(|v| v.rule_id.contains("concurrent") || v.rule_id.contains("index"))
    );

    // 4. Evaluate safe concurrent creation
    let v2 = engine
        .analyze("CREATE INDEX CONCURRENTLY i2 ON t(id);", &mut state)
        .unwrap();

    assert!(!v2.iter().any(|v| v.rule_id == "require-concurrent-index"));
}

#[test]
fn test_rule_concurrent_index_outside_transaction() {
    let engine = setup_engine();
    let mut state = setup_state();

    state.baseline_relations.insert(object_id("public", "t"));
    state.local.relations.insert(
        object_id("public", "t"),
        safe_migrate::_internal::model::relation::RelationOverlay::Present(
            safe_migrate::_internal::model::relation::RelationState::new(
                object_id("public", "t"),
                object_id("public", "postgres"),
                0,
                Some(500_000),
                safe_migrate::_internal::model::relation::RelationKind::Table,
                safe_migrate::_internal::model::relation::Persistence::Permanent,
                0,
            ),
        ),
    );

    let v1 = engine
        .analyze("CREATE INDEX i ON t(id);", &mut state)
        .unwrap();

    assert!(v1.iter().any(|v| v.rule_id == "require-concurrent-index"));
}

#[test]
fn test_rule_concurrent_drop_index() {
    let mut config = Config::default();
    config.rules.insert(
        "require-concurrent-index".to_string(),
        RuleConfig {
            tier1_threshold_rows: Some(1_000_000),
            tier2_threshold_rows: Some(800_000),
            ..RuleConfig::default()
        },
    );
    let engine = SafeMigrateEngine::new(config);

    let mut cache = crate::common::synced_cache();
    cache.insert_baseline(
        object_id("public", "t"),
        safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(500_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );

    let mut state = AnalysisState::new(cache);

    engine
        .analyze("CREATE INDEX i ON t(id);", &mut state)
        .unwrap();

    let v = engine.analyze("DROP INDEX i;", &mut state).unwrap();

    let finding = v
        .iter()
        .find(|v| v.rule_id == "require-concurrent-drop-index")
        .expect("non-concurrent DROP INDEX should be flagged");
    assert_eq!(finding.tier, ViolationTier::Tier3);
}

#[test]
fn test_rule_concurrent_drop_index_small() {
    let engine = setup_engine();

    let mut cache = crate::common::synced_cache();
    cache.insert_baseline(
        object_id("public", "t"),
        safe_migrate::_internal::model::relation::RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            Some(100),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );

    let mut state = AnalysisState::new(cache);

    engine
        .analyze("CREATE INDEX i ON t(id);", &mut state)
        .unwrap();

    let v = engine.analyze("DROP INDEX i;", &mut state).unwrap();

    assert!(
        v.iter()
            .any(|v| v.rule_id == "require-concurrent-drop-index"),
        "Small table DROP INDEX should still be flagged at Tier3 or not at all"
    );
}

#[test]
fn an_unresolvable_create_index_evaluates_require_concurrent_index_conservatively() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.metadata.schemas = Some(vec!["app".to_string()]);
    let mut state = AnalysisState::new(cache);

    let violations = engine
        .analyze("CREATE INDEX i ON public.secret_table (id);", &mut state)
        .unwrap();

    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "require-concurrent-index"),
        "synchronous CREATE INDEX on an unresolved relation must still flag require-concurrent-index: {violations:#?}"
    );
    assert!(
        !state
            .not_evaluated()
            .iter()
            .any(|entry| entry.rule_id == "require-concurrent-index"),
        "evaluated require-concurrent-index must not also be recorded as not_evaluated"
    );
}

#[test]
fn reindex_of_an_exclusion_backing_index_is_not_flagged() {
    // PostgreSQL raises an error if an exclusion-constraint index is named
    // directly in a concurrent REINDEX, so the synchronous form is required.
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
            CREATE TABLE bookings (
                room int, during tsrange,
                CONSTRAINT bookings_no_overlap EXCLUDE USING gist (room WITH =, during WITH &&));
            REINDEX INDEX bookings_no_overlap;
        ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "require-concurrent-reindex"
            && v.object_name.contains("bookings_no_overlap")),
        "an exclusion backing index must not demand CONCURRENTLY: {v:?}"
    );
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "the backing index must exist in the simulated state: {v:?}"
    );
}

#[test]
fn exclude_constraint_recipe_does_not_recommend_using_index() {
    let engine = setup_engine();
    let mut cache = cache_with_table("public", "bookings", Some(500_000));
    if let Some(rel) = cache.relations.get_mut(&object_id("public", "bookings")) {
        rel.columns.push(Column::migration_created(
            "room".into(),
            Some("integer".into()),
            true,
            None,
        ));
        rel.columns.push(Column::migration_created(
            "during".into(),
            Some("tsrange".into()),
            true,
            None,
        ));
    }
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "ALTER TABLE bookings ADD EXCLUDE USING gist (room WITH =, during WITH &&);",
            &mut state,
        )
        .unwrap();
    let finding = v
        .iter()
        .find(|v| v.rule_id == "blocking-index-constraint")
        .expect("adding an exclusion constraint should be reported");
    // PostgreSQL rejects EXCLUDE ... USING INDEX outright.
    assert!(
        !finding.recipe.contains("add the constraint USING INDEX"),
        "must not recommend a form PostgreSQL rejects: {}",
        finding.recipe
    );
}

#[test]
fn unique_constraint_recipe_still_recommends_using_index() {
    let engine = setup_engine();
    let mut cache = cache_with_table("public", "bookings", Some(500_000));
    if let Some(rel) = cache.relations.get_mut(&object_id("public", "bookings")) {
        rel.columns.push(Column::migration_created(
            "room".into(),
            Some("integer".into()),
            true,
            None,
        ));
    }
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze("ALTER TABLE bookings ADD UNIQUE (room);", &mut state)
        .unwrap();
    let finding = v
        .iter()
        .find(|v| v.rule_id == "blocking-index-constraint")
        .expect("adding a unique constraint should be reported");
    assert!(
        finding.recipe.contains("USING INDEX"),
        "USING INDEX is valid for UNIQUE: {}",
        finding.recipe
    );
}

#[test]
fn version_dependent_reloption_without_a_baseline_does_not_conflict() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE base_v (id int);
                 CREATE VIEW v AS SELECT id FROM base_v;
                 ALTER VIEW v SET (security_invoker = true);",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|v| v.reason.contains("unrecognized parameter")),
        "an unknown version cannot justify rejecting a name: {v:?}"
    );
}

#[test]
fn a_reloption_added_in_a_later_release_is_rejected_before_it() {
    use crate::_internal::analysis::mutations::ReloptionTarget;
    use crate::_internal::analysis::state::PgVersion;
    use crate::_internal::model::reloption::{ReloptionNamespace, ReloptionOutcome, evaluate};

    let target = ReloptionTarget::View;
    assert_eq!(
        evaluate(
            "security_invoker",
            ReloptionNamespace::Main,
            Some("true"),
            target,
            PgVersion::Observed(140_000)
        ),
        ReloptionOutcome::Unrecognized {
            name: "security_invoker".to_string()
        }
    );
    assert_eq!(
        evaluate(
            "security_invoker",
            ReloptionNamespace::Main,
            Some("true"),
            target,
            PgVersion::Observed(150_000)
        ),
        ReloptionOutcome::Accepted
    );
}

#[test]
fn vacuum_index_cleanup_accepts_the_boolean_spellings() {
    use crate::_internal::analysis::mutations::ReloptionTarget;
    use crate::_internal::analysis::state::PgVersion;
    use crate::_internal::model::reloption::{ReloptionNamespace, ReloptionOutcome, evaluate};

    // Verified live on PostgreSQL 18.6: `vacuum_index_cleanup` is an enum
    // option, and an enum option also accepts `parse_bool` spellings.
    let heap = ReloptionTarget::MaterializedView;
    let version = PgVersion::Observed(180_000);
    for value in [
        "auto", "on", "off", "true", "false", "yes", "no", "1", "0", "AUTO",
    ] {
        assert_eq!(
            evaluate(
                "vacuum_index_cleanup",
                ReloptionNamespace::Main,
                Some(value),
                heap,
                version
            ),
            ReloptionOutcome::Accepted,
            "{value}"
        );
    }
    // PostgreSQL lists only on/off/auto, and rejects anything else.
    for value in ["bogus", "2", "always"] {
        assert!(
            matches!(
                evaluate(
                    "vacuum_index_cleanup",
                    ReloptionNamespace::Main,
                    Some(value),
                    heap,
                    version
                ),
                ReloptionOutcome::BadValue { .. }
            ),
            "{value} must be rejected"
        );
    }
}

#[test]
fn toast_reloptions_depend_on_the_namespace_and_the_toast_table() {
    use crate::_internal::analysis::mutations::ReloptionTarget;
    use crate::_internal::analysis::state::PgVersion;
    use crate::_internal::model::reloption::{
        ReloptionNamespace, ReloptionOutcome, ToastOptions, evaluate,
    };

    let version = PgVersion::Observed(180_000);
    let matview = ReloptionTarget::MaterializedView;
    let toast = ReloptionNamespace::Toast;
    // `autovacuum_enabled` is one of the options the TOAST table takes;
    // `fillfactor` and `autovacuum_analyze_threshold` are heap options it
    // does not, which is why a matview accepts them but its toast table
    // cannot.
    assert_eq!(
        evaluate(
            "autovacuum_enabled",
            toast(ToastOptions::Validated),
            Some("false"),
            matview,
            version
        ),
        ReloptionOutcome::Accepted
    );
    for name in ["fillfactor", "autovacuum_analyze_threshold"] {
        assert_eq!(
            evaluate(
                name,
                toast(ToastOptions::Validated),
                Some("70"),
                matview,
                version
            ),
            ReloptionOutcome::Unrecognized {
                name: name.to_string()
            },
            "{name} is not a TOAST option"
        );
    }
    // Without a TOAST table PostgreSQL drops the option without parsing it,
    // so even an out-of-set or ill-formed value is accepted.
    for name in ["autovacuum_enabled", "fillfactor", "not_a_thing"] {
        assert_eq!(
            evaluate(
                name,
                toast(ToastOptions::Ignored),
                Some("banana"),
                matview,
                version
            ),
            ReloptionOutcome::Accepted
        );
    }
    // When presence is unknown only a cleanly valid option is certain.
    assert_eq!(
        evaluate(
            "autovacuum_enabled",
            toast(ToastOptions::Unknown),
            Some("false"),
            matview,
            version
        ),
        ReloptionOutcome::Accepted
    );
    assert_eq!(
        evaluate(
            "fillfactor",
            toast(ToastOptions::Unknown),
            Some("70"),
            matview,
            version
        ),
        ReloptionOutcome::Unplaced
    );
}

#[test]
fn a_toast_option_is_not_stored_on_the_relation() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    // A `toast.` option configures the TOAST relation, so PostgreSQL keeps
    // it out of the relation's own `reloptions` for every relation kind.
    engine
            .analyze(
                "CREATE TABLE base (id int);
                 CREATE VIEW v WITH (toast.autovacuum_enabled = false) AS SELECT id FROM base;
                 ALTER VIEW v SET (toast.fillfactor = 70, security_barrier = true);
                 CREATE MATERIALIZED VIEW mv WITH (fillfactor = 70, toast.autovacuum_enabled = false) AS SELECT id FROM base;
                 ALTER TABLE base SET (fillfactor = 70, toast.autovacuum_enabled = false);",
                &mut state,
            )
            .unwrap();

    for (name, main, value) in [
        ("v", "security_barrier", "true"),
        ("mv", "fillfactor", "70"),
        ("base", "fillfactor", "70"),
    ] {
        let relation = state
            .get_relation(&object_id("public", name))
            .unwrap_or_else(|| panic!("{name} must exist"));
        assert!(
            matches!(relation, RelationOverlay::Present(r)
                    if r.table_options.get(main) == Some(&value.to_string())
                        && !r.table_options.keys().any(|key| key.starts_with("toast."))),
            "{name} must keep {main} and drop every toast. option: {relation:?}"
        );
    }
}

#[test]
fn an_unknown_reloption_namespace_is_a_conflict() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    let v = engine
        .analyze(
            "CREATE TABLE base (id int);
                 CREATE VIEW v AS SELECT id FROM base;
                 ALTER VIEW v SET (foo.bar = 1);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.reason.contains("unrecognized parameter namespace")),
        "only the toast namespace exists: {v:?}"
    );
}

#[test]
fn repeated_toast_options_are_rejected_within_their_namespace() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    let duplicate = engine
            .analyze(
                "CREATE TABLE base (id int);
                 CREATE MATERIALIZED VIEW mv WITH (toast.autovacuum_enabled = true, toast.autovacuum_enabled = false) AS SELECT id FROM base;",
                &mut state,
            )
            .unwrap();
    assert!(
        duplicate
            .iter()
            .any(|v| v.reason.contains("specified more than once")),
        "a repeated option within one namespace is a conflict: {duplicate:?}"
    );

    // The same bare name in two namespaces is not a repetition.
    let distinct = engine
            .analyze(
                "CREATE TABLE base2 (id int);
                 CREATE MATERIALIZED VIEW mv2 WITH (autovacuum_enabled = true, toast.autovacuum_enabled = false) AS SELECT id FROM base2;",
                &mut state,
            )
            .unwrap();
    assert!(
        !distinct
            .iter()
            .any(|v| v.reason.contains("specified more than once")),
        "different namespaces are different parameters: {distinct:?}"
    );
}

#[test]
fn resetting_a_toast_option_leaves_the_main_option() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE base (id int);
                 CREATE MATERIALIZED VIEW mv WITH (fillfactor = 70, toast.autovacuum_enabled = false) AS SELECT id FROM base;
                 ALTER MATERIALIZED VIEW mv RESET (toast.autovacuum_enabled);",
                &mut state,
            )
            .unwrap();

    let relation = state
        .get_relation(&object_id("public", "mv"))
        .expect("matview must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.table_options.get("fillfactor") == Some(&"70".to_string())
                    && !r.table_options.contains_key("toast.autovacuum_enabled")),
        "RESET must only clear the namespaced option: {relation:?}"
    );
}

#[test]
fn alter_table_set_options_validate_against_the_table_option_set() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    // The view-only option is not a heap option, so the table rejects it;
    // the heap option is stored and the statement is exact.
    let v = engine
        .analyze(
            "CREATE TABLE base (id int);
                 ALTER TABLE base SET (security_barrier = true);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter().any(|v| v
            .reason
            .contains("unrecognized parameter \"security_barrier\"")),
        "a table must reject a view-only option: {v:?}"
    );

    engine
        .analyze(
            "CREATE TABLE base2 (id int);
                 ALTER TABLE base2 SET (fillfactor = 70);",
            &mut state,
        )
        .unwrap();
    let relation = state
        .get_relation(&object_id("public", "base2"))
        .expect("table must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.table_options.get("fillfactor") == Some(&"70".to_string())),
        "a heap option must be stored: {relation:?}"
    );
}

#[test]
fn alter_table_set_options_reject_storage_parameters_on_a_partitioned_table() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    let v = engine
        .analyze(
            "CREATE TABLE part (id int) PARTITION BY RANGE (id);
                 ALTER TABLE part SET (fillfactor = 70);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.reason.contains("cannot specify storage parameters")),
        "a partitioned table takes no storage parameter: {v:?}"
    );

    // A toast option is dropped, and an unknown namespace is still rejected
    // before the storage-parameter rule.
    let accepted = engine
        .analyze(
            "CREATE TABLE part2 (id int) PARTITION BY RANGE (id);
                 ALTER TABLE part2 SET (toast.autovacuum_enabled = false);",
            &mut state,
        )
        .unwrap();
    assert!(
        !accepted
            .iter()
            .any(|v| v.reason.contains("storage parameters")),
        "a partitioned table silently drops toast options: {accepted:?}"
    );
    let namespace = engine
        .analyze("ALTER TABLE part2 SET (foo.bar = 1);", &mut state)
        .unwrap();
    assert!(
        namespace
            .iter()
            .any(|v| v.reason.contains("unrecognized parameter namespace")),
        "the namespace is checked before the kind: {namespace:?}"
    );
}

#[test]
fn alter_table_toast_option_depends_on_the_toast_table() {
    let analyze = |has_toast: bool| {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        cache.pg_version_num = Some(180_000);
        let mut table = RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            None,
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        table.has_toast_table = Some(has_toast);
        cache.insert_baseline(object_id("public", "t"), table);
        let mut state = AnalysisState::new(cache);
        state.baseline_available = true;
        engine
            .analyze("ALTER TABLE t SET (toast.fillfactor = 70);", &mut state)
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
fn repeated_toast_options_are_not_checked_without_a_toast_table() {
    let analyze = |has_toast: bool| {
        let engine = setup_engine();
        let mut cache = crate::common::synced_cache();
        cache.pg_version_num = Some(180_000);
        let mut table = RelationState::new(
            object_id("public", "t"),
            ObjectId::new("public", "postgres"),
            0,
            None,
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        table.has_toast_table = Some(has_toast);
        cache.insert_baseline(object_id("public", "t"), table);
        let mut state = AnalysisState::new(cache);
        state.baseline_available = true;
        engine
                .analyze(
                    "ALTER TABLE t SET (toast.autovacuum_enabled = true, toast.autovacuum_enabled = false);",
                    &mut state,
                )
                .unwrap()
    };

    // A repeated name is only parsed into an option array when the toast
    // table exists; otherwise PostgreSQL drops the whole set.
    assert!(
        analyze(true)
            .iter()
            .any(|v| v.reason.contains("specified more than once")),
        "a toast table parses the set and repeats are rejected"
    );
    assert!(
        !analyze(false)
            .iter()
            .any(|v| v.reason.contains("specified more than once")),
        "no toast table means the repeated set is never parsed"
    );
}

#[test]
fn alter_table_reloptions_are_refused_on_a_foreign_table() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let foreign = RelationState::new(
        object_id("public", "ft"),
        ObjectId::new("public", "postgres"),
        0,
        None,
        RelationKind::ForeignTable,
        Persistence::Permanent,
        0,
    );
    cache.insert_baseline(object_id("public", "ft"), foreign);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    let set = engine
        .analyze("ALTER TABLE ft SET (fillfactor = 70);", &mut state)
        .unwrap();
    assert!(
        set.iter()
            .any(|v| v.reason.contains("ALTER action cannot be performed")),
        "a foreign table cannot take SET options: {set:?}"
    );
    let reset = engine
        .analyze("ALTER TABLE ft RESET (fillfactor);", &mut state)
        .unwrap();
    assert!(
        reset
            .iter()
            .any(|v| v.reason.contains("ALTER action cannot be performed")),
        "a foreign table cannot take RESET options: {reset:?}"
    );
}

#[test]
fn alter_table_reloptions_follow_the_target_relation_kind() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    // `ALTER TABLE` is overloaded for a view, and its options come from the
    // view set rather than the heap set.
    let v = engine
        .analyze(
            "CREATE TABLE base_target (id int);
                 CREATE VIEW target_view AS SELECT id FROM base_target;
                 ALTER TABLE target_view SET (security_barrier = true);",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "a view accepts the actions its relkind admits: {v:?}"
    );
    let view = state
        .get_relation(&object_id("public", "target_view"))
        .expect("view must exist");
    assert!(
        matches!(view, RelationOverlay::Present(r)
                if r.table_options.get("security_barrier") == Some(&"true".to_string())),
        "the view option must be stored: {view:?}"
    );

    let v = engine
        .analyze("ALTER TABLE target_view ADD COLUMN extra int;", &mut state)
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.reason.contains("ALTER action cannot be performed")),
        "a view cannot gain a column: {v:?}"
    );

    let v = engine
        .analyze(
            "ALTER TABLE target_view RENAME COLUMN id TO renamed;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "a view column can be renamed: {v:?}"
    );

    let v = engine
        .analyze(
            "ALTER TABLE target_view ALTER COLUMN renamed SET STATISTICS 100;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.reason.contains("ALTER action cannot be performed")),
        "a view column cannot take statistics: {v:?}"
    );

    // A materialized view takes the heap set.
    engine
        .analyze(
            "CREATE MATERIALIZED VIEW target_mat AS SELECT id FROM base_target;
                 ALTER TABLE target_mat SET (fillfactor = 70);",
            &mut state,
        )
        .unwrap();
    let mat = state
        .get_relation(&object_id("public", "target_mat"))
        .expect("materialized view must exist");
    assert!(
        matches!(mat, RelationOverlay::Present(r)
                if r.table_options.get("fillfactor") == Some(&"70".to_string())),
        "a materialized view stores a heap option: {mat:?}"
    );
}

#[test]
fn alter_table_reloptions_read_the_value_as_the_server_does() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    // An option name folds like any identifier and a string literal is the
    // value it spells, so these are the statements PostgreSQL accepts.
    let v = engine
        .analyze(
            "CREATE TABLE opt_target (id int);
                 ALTER TABLE opt_target SET (FILLFACTOR = 70, autovacuum_enabled = 'on');",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "a folded name and a quoted value are valid: {v:?}"
    );
    let relation = state
        .get_relation(&object_id("public", "opt_target"))
        .expect("table must exist");
    assert!(
        matches!(relation, RelationOverlay::Present(r)
                if r.table_options.get("fillfactor") == Some(&"70".to_string())
                    && r.table_options.get("autovacuum_enabled") == Some(&"on".to_string())),
        "the options must be stored under their folded names: {relation:?}"
    );

    // `RESET` refuses an option that carries a value, empty or not.
    let v = engine
        .analyze(
            "ALTER TABLE opt_target RESET (fillfactor = '');",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("must not include values")),
        "a RESET carrying a value is refused: {v:?}"
    );
}

#[test]
fn alter_table_permissions_distinguish_partitioned_tables() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    let v = engine
            .analyze(
                "CREATE TABLE plain_attach (id int);
                 CREATE TABLE partitioned_child (id int) PARTITION BY RANGE (id);
                 ALTER TABLE plain_attach ATTACH PARTITION partitioned_child FOR VALUES FROM (1) TO (2);",
                &mut state,
            )
            .unwrap();
    assert!(
        v.iter()
            .any(|v| v.reason.contains("ALTER action cannot be performed")),
        "only a partitioned table can attach a partition: {v:?}"
    );

    let v = engine
        .analyze(
            "CREATE TABLE partitioned_persist (id int) PARTITION BY RANGE (id);
                 ALTER TABLE partitioned_persist SET UNLOGGED;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.reason.contains("ALTER action cannot be performed")),
        "a partitioned table cannot change persistence: {v:?}"
    );
}

#[test]
fn column_options_use_the_attribute_option_set() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;
    engine
        .analyze("CREATE TABLE base_col (id int);", &mut state)
        .unwrap();

    let accepted = engine
            .analyze(
                "ALTER TABLE base_col ALTER COLUMN id SET (n_distinct = 100, n_distinct_inherited = -1);",
                &mut state,
            )
            .unwrap();
    assert!(
        !accepted.iter().any(|v| v.rule_id == "chain-conflict"),
        "valid attribute options: {accepted:?}"
    );

    for (sql, message) in [
        (
            "ALTER TABLE base_col ALTER COLUMN id SET (n_distinct = -2);",
            "invalid value for parameter \"n_distinct\"",
        ),
        (
            "ALTER TABLE base_col ALTER COLUMN id SET (fillfactor = 70);",
            "unrecognized parameter \"fillfactor\"",
        ),
        (
            "ALTER TABLE base_col ALTER COLUMN id SET (toast.n_distinct = 1);",
            "unrecognized parameter namespace \"toast\"",
        ),
        (
            "ALTER TABLE base_col ALTER COLUMN id SET (n_distinct = 1, n_distinct = 2);",
            "specified more than once",
        ),
    ] {
        let v = engine.analyze(sql, &mut state).unwrap();
        assert!(
            v.iter().any(|v| v.reason.contains(message)),
            "{sql} must be rejected: {v:?}"
        );
    }
}

#[test]
fn index_options_follow_the_access_method() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;
    engine
        .analyze(
            "CREATE TABLE base_idx (id int, arr int[], r int4range);
                 CREATE INDEX idx_btree ON base_idx (id);
                 CREATE INDEX idx_hash ON base_idx USING hash (id);
                 CREATE INDEX idx_gin ON base_idx USING gin (arr);
                 CREATE INDEX idx_gist ON base_idx USING gist (r);
                 CREATE INDEX idx_brin ON base_idx USING brin (id);",
            &mut state,
        )
        .unwrap();

    let accepted = engine
        .analyze(
            "ALTER INDEX idx_btree SET (fillfactor = 70);
                 ALTER INDEX idx_hash SET (fillfactor = 70);
                 ALTER INDEX idx_gin SET (fastupdate = off);
                 ALTER INDEX idx_gist SET (buffering = on);
                 ALTER INDEX idx_brin SET (pages_per_range = 32);",
            &mut state,
        )
        .unwrap();
    assert!(
        !accepted.iter().any(|v| v.rule_id == "chain-conflict"),
        "each method takes its own options: {accepted:?}"
    );

    for (sql, message) in [
        (
            "ALTER INDEX idx_btree SET (fastupdate = on);",
            "unrecognized parameter \"fastupdate\"",
        ),
        (
            "ALTER INDEX idx_gin SET (fillfactor = 70);",
            "unrecognized parameter \"fillfactor\"",
        ),
        (
            "ALTER INDEX idx_brin SET (autosummarize = on, autosummarize = off);",
            "specified more than once",
        ),
        (
            "ALTER INDEX idx_btree RESET (fillfactor = 70);",
            "RESET must not include values",
        ),
    ] {
        let v = engine.analyze(sql, &mut state).unwrap();
        assert!(
            v.iter().any(|v| v.reason.contains(message)),
            "{sql} must be rejected: {v:?}"
        );
    }
}

#[test]
fn a_repeated_reloption_is_rejected() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE base_v (id int);
                 CREATE VIEW v AS SELECT id FROM base_v;
                 ALTER VIEW v SET (security_barrier = true, security_barrier = false);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|violation| violation.reason.contains("specified more than once")),
        "a repeated option must be rejected: {v:?}"
    );
}

#[test]
fn reindex_follows_postgresql_legality() {
    let engine = setup_engine();
    let reason = |sql: &str| {
        let mut state = setup_state();
        engine
            .analyze(sql, &mut state)
            .expect("the statement should analyze")
            .into_iter()
            .filter(|violation| violation.rule_id == "chain-conflict")
            .map(|violation| violation.reason)
            .next()
            .unwrap_or_default()
    };

    // System catalogs have no concurrent reindex form at any scope.
    assert_eq!(
        reason("REINDEX SYSTEM CONCURRENTLY;"),
        "Migration chain conflict: cannot reindex system catalogs concurrently"
    );
    // Each of these takes its own commit point per relation.
    for (sql, form) in [
        ("BEGIN; REINDEX SYSTEM; COMMIT;", "REINDEX SYSTEM"),
        ("BEGIN; REINDEX SCHEMA public; COMMIT;", "REINDEX SCHEMA"),
        ("BEGIN; REINDEX DATABASE; COMMIT;", "REINDEX DATABASE"),
    ] {
        assert_eq!(
            reason(sql),
            format!("Migration chain conflict: {form} cannot run inside a transaction block"),
            "{form} inside a transaction block"
        );
    }
    assert_eq!(
        reason("REINDEX TABLE CONCURRENTLY pg_catalog.pg_class;"),
        "Migration chain conflict: cannot reindex system catalogs concurrently"
    );
    // Verified live on PostgreSQL 18.6: only a `pg_catalog` relation has no
    // concurrent form. A user table whose name merely begins with
    // `pg_toast_` reindexes concurrently, in any schema.
    assert_eq!(
        reason(
            "CREATE TABLE public.pg_toast_archive (a int);
                 REINDEX TABLE CONCURRENTLY public.pg_toast_archive;"
        ),
        "",
        "a user table is not a TOAST table"
    );
    assert!(
        reason("CREATE TABLE t (a int); CREATE VIEW v AS SELECT a FROM t; REINDEX TABLE v;")
            .contains("is not a table or materialized view"),
        "REINDEX TABLE must reject a view"
    );
    assert_eq!(
        reason(
            "CREATE TABLE p (a int) PARTITION BY RANGE (a);
                 BEGIN; REINDEX TABLE p; COMMIT;"
        ),
        "Migration chain conflict: REINDEX TABLE cannot run inside a transaction block"
    );
}

#[test]
fn a_named_reindex_target_must_be_the_migration_target() {
    let engine_for =
        |database: &str| SafeMigrateEngine::new(Config::default().with_target_database(database));
    let reason = |engine: &SafeMigrateEngine, sql: &str| {
        let mut state = setup_state();
        engine
            .analyze(sql, &mut state)
            .expect("the statement should analyze")
            .into_iter()
            .find(|violation| violation.rule_id == "chain-conflict")
            .map(|violation| violation.reason)
            .unwrap_or_default()
    };
    let app = engine_for("app");

    // `ReindexMultipleTables` resolves both forms against `MyDatabaseId`,
    // so a name that is not the current database is refused for either.
    for form in ["DATABASE", "SYSTEM"] {
        assert!(
            reason(&app, &format!("REINDEX {form} other;"))
                .contains("can only reindex the currently open database"),
            "REINDEX {form} must reject a database that is not the target"
        );
        assert_eq!(
            reason(&app, &format!("REINDEX {form} app;")),
            "",
            "REINDEX {form} naming the target is legal"
        );
    }
    // An omitted name is the current database by the grammar.
    assert_eq!(reason(&app, "REINDEX DATABASE;"), "");
    assert_eq!(reason(&app, "REINDEX SYSTEM;"), "");
}

#[test]
fn an_unchecked_reindex_target_name_is_reported_as_unknown() {
    // Without a configured target the name cannot be checked, and saying
    // nothing would claim an exactness the analysis does not have.
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = setup_state();
    engine
        .analyze("REINDEX DATABASE other;", &mut state)
        .expect("the statement should analyze");
    assert!(
        state
            .evidence()
            .iter()
            .any(|record| record.code == EvidenceCode::UnknownObjectState),
        "an unresolvable target name must not pass silently"
    );
}

#[test]
fn legal_reindex_statements_stay_clean() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE t (a int);
                 CREATE INDEX t_idx ON t (a);
                 REINDEX SYSTEM;
                 REINDEX (CONCURRENTLY) TABLE t;
                 REINDEX INDEX CONCURRENTLY t_idx;
                 REINDEX TABLE CONCURRENTLY t;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|violation| violation.rule_id == "chain-conflict"),
        "a legal REINDEX form must not conflict: {v:?}"
    );
}

#[test]
fn a_permanent_index_is_still_reported_as_needing_concurrency() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE TABLE bookings (id int);
                 CREATE INDEX bookings_idx ON bookings(id);
                 REINDEX INDEX bookings_idx;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|violation| violation.rule_id == "require-concurrent-reindex"),
        "the temporary exemption must not leak to permanent relations: {v:?}"
    );
}

#[test]
fn test_rule_require_concurrent_reindex() {
    let sql = "
            CREATE TABLE t1 (id int);
            CREATE INDEX idx1 ON t1(id);
            REINDEX TABLE t1; -- blocks, flagged
            REINDEX INDEX idx1; -- blocks, flagged
            REINDEX SCHEMA public; -- blocks, flagged
            REINDEX DATABASE mydb; -- blocks, flagged
            REINDEX (CONCURRENTLY) TABLE t1; -- safe
            REINDEX TABLE CONCURRENTLY t1; -- safe
            REINDEX SYSTEM mydb; -- system doesn't support concurrently, not flagged
        ";
    let engine = setup_engine();
    let mut state = setup_state();
    let violations = engine.analyze(sql, &mut state).unwrap();

    let reindex_table = violations
        .iter()
        .find(|v| v.rule_id == "require-concurrent-reindex" && v.object_name == "public.t1")
        .expect("should flag synchronous table reindex");
    assert_eq!(reindex_table.tier, ViolationTier::Tier1);

    let reindex_index = violations
        .iter()
        .find(|v| v.rule_id == "require-concurrent-reindex" && v.object_name == "public.idx1")
        .expect("should flag synchronous index reindex");
    assert_eq!(reindex_index.tier, ViolationTier::Tier1);

    let reindex_schema = violations
        .iter()
        .find(|v| v.rule_id == "require-concurrent-reindex" && v.object_name == "public")
        .expect("should flag synchronous schema reindex");
    assert_eq!(reindex_schema.tier, ViolationTier::Tier1);

    let reindex_database = violations
        .iter()
        .find(|v| v.rule_id == "require-concurrent-reindex" && v.object_name == "mydb")
        .expect("should flag synchronous database reindex");
    assert_eq!(reindex_database.tier, ViolationTier::Tier1);

    assert_eq!(
        violations
            .iter()
            .filter(|v| v.rule_id == "require-concurrent-reindex")
            .count(),
        4,
        "should not flag CONCURRENTLY or SYSTEM"
    );
}

#[test]
fn reindex_of_temporary_table_is_not_flagged() {
    // PostgreSQL rejects REINDEX ... CONCURRENTLY on a temporary relation, so
    // the synchronous form is the only legal statement. Demanding CONCURRENTLY
    // here would be a false positive with no correct alternative.
    let engine = setup_engine();
    let mut state = setup_state();
    let violations = engine
        .analyze(
            "CREATE TEMP TABLE scratch (id int); REINDEX TABLE scratch;",
            &mut state,
        )
        .unwrap();

    assert!(
            !violations
                .iter()
                .any(|v| v.rule_id == "require-concurrent-reindex"
                    && v.object_name == "public.scratch"),
            "temporary table reindex must not be flagged: {violations:?}"
        );
}

#[test]
fn alter_index_variants_are_modeled_not_opaque() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
            CREATE TABLE t_alter (id int);
            CREATE INDEX idx_tablespace ON t_alter(id);
            CREATE INDEX idx_options ON t_alter(id);
            CREATE INDEX idx_depends ON t_alter(id);
            CREATE TABLE part_parent (id int) PARTITION BY RANGE (id);
            CREATE TABLE part_child (id int);
            CREATE INDEX part_parent_idx ON part_parent(id);
            CREATE INDEX part_child_idx ON part_child(id);
            ALTER INDEX idx_tablespace SET TABLESPACE pg_default;
            ALTER INDEX idx_options SET (fillfactor = 70);
            ALTER INDEX idx_options RESET (fillfactor);
            ALTER INDEX idx_depends DEPENDS ON EXTENSION my_ext;
            ALTER INDEX idx_depends NO DEPENDS ON EXTENSION my_ext;
            ALTER INDEX part_parent_idx ATTACH PARTITION part_child_idx;
        ";
    let violations = engine.analyze(sql, &mut state).unwrap();

    assert!(
        !violations.iter().any(|v| v.rule_id == "opaque-dynamic-sql"),
        "ALTER INDEX actions must be modeled, not opaque: {violations:?}"
    );
    assert!(
        !violations.iter().any(|v| v.rule_id == "schema-drift"),
        "no schema-drift conflicts expected: {violations:?}"
    );
}

#[test]
fn alter_index_rename_updates_state() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE t_rename_index (id int);
                 CREATE INDEX idx_old ON t_rename_index(id);
                 ALTER INDEX idx_old RENAME TO idx_new;",
            &mut state,
        )
        .unwrap();
    assert!(state.index_is_present(&object_id("public", "idx_new")));
    assert!(!state.index_is_present(&object_id("public", "idx_old")));
}

#[test]
fn alter_index_if_exists_missing_is_safe() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE t_missing (id int);
                 ALTER INDEX IF EXISTS idx_missing RENAME TO idx_also_missing;",
            &mut state,
        )
        .unwrap();
    assert!(!state.index_is_present(&object_id("public", "idx_also_missing")));
}

#[test]
fn set_persistence_and_stored_set_expression_predict_table_rewrite() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "CREATE TABLE public.big_rewrite_t (
                 id int,
                 computed int GENERATED ALWAYS AS (id + 1) STORED
             );",
            &mut state,
        )
        .unwrap();
    if let Some(RelationOverlay::Present(rel)) = state
        .local
        .relations
        .get_mut(&object_id("public", "big_rewrite_t"))
    {
        rel.estimated_rows = Some(1_000_000);
        rel.relpages = Some(200_000);
    }
    let violations = engine
        .analyze(
            "ALTER TABLE public.big_rewrite_t SET UNLOGGED;
             ALTER TABLE public.big_rewrite_t ALTER COLUMN computed SET EXPRESSION AS (id + 2);",
            &mut state,
        )
        .unwrap();
    let rewrites: Vec<_> = violations
        .iter()
        .filter(|v| v.rule_id == "lock-risk" && v.reason.contains("rewriting the table"))
        .collect();
    assert_eq!(
        rewrites.len(),
        2,
        "both SET UNLOGGED and stored SET EXPRESSION on large table must emit lock-risk table rewrite findings: {violations:?}"
    );
}

#[test]
fn static_validation_rejects_invalid_reloptions_tablespaces_constraints_comments_and_defaults() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    cache.database_default_tablespace = Some("pg_default".to_string());

    let setup_sql = "
        CREATE TABLE users (id bigint PRIMARY KEY, email text);
        CREATE TABLE orders (id bigint PRIMARY KEY, user_id bigint, amount numeric);
        CREATE INDEX idx_users_email ON users (email);
    ";

    let assert_conflicts = |sql: &str, needle: &str| {
        let mut state = AnalysisState::new(cache.clone());
        state.baseline_available = true;
        let full = format!("{setup_sql}\n{sql}");
        let violations = engine.analyze(&full, &mut state).unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "chain-conflict" && v.reason.contains(needle)),
            "expected chain-conflict containing {needle:?} for `{sql}`, got: {violations:?}"
        );
    };

    // Reloptions on CREATE TABLE, CREATE INDEX, CREATE VIEW (PG 18)
    assert_conflicts(
        "CREATE TABLE bad_relopt (a int) WITH (fillfactor = 5);",
        "invalid value for parameter",
    );
    assert_conflicts(
        "CREATE INDEX bad_idx_ff ON users (id) WITH (fillfactor = 5);",
        "invalid value for parameter",
    );
    assert_conflicts(
        "CREATE INDEX bad_idx_opt ON users (id) WITH (no_such_opt = 1);",
        "unrecognized parameter",
    );
    assert_conflicts(
        "CREATE VIEW bad_view_opt WITH (no_such_opt = true) AS SELECT id FROM users;",
        "unrecognized parameter",
    );

    // Unknown tablespace on CREATE INDEX and ALTER INDEX
    assert_conflicts(
        "CREATE INDEX bad_idx_ts ON users (id) TABLESPACE no_such_ts;",
        "tablespace 'no_such_ts' does not exist",
    );
    assert_conflicts(
        "ALTER INDEX idx_users_email SET TABLESPACE no_such_ts;",
        "tablespace 'no_such_ts' does not exist",
    );

    // CHECK constraint subquery, DEFERRABLE, and ALTER CONSTRAINT ... ENFORCED on CHECK
    assert_conflicts(
        "ALTER TABLE orders ADD CONSTRAINT ck_sub CHECK (user_id IN (SELECT id FROM users));",
        "cannot use subquery in check constraint",
    );
    {
        let mut state = AnalysisState::new(cache.clone());
        state.baseline_available = true;
        engine
            .analyze(setup_sql, &mut state)
            .expect("setup_sql must parse and analyze cleanly");
        let err = engine
            .analyze(
                "ALTER TABLE orders ADD CONSTRAINT ck_def CHECK (amount >= 0) DEFERRABLE;",
                &mut state,
            )
            .expect_err("expected parse error for DEFERRABLE CHECK constraint");
        assert!(
            err.iter().any(|m| {
                let lower = m.to_ascii_lowercase();
                lower.contains("deferrable") || lower.contains("check")
            }),
            "expected DEFERRABLE CHECK parse error message, got: {err:#?}"
        );
    }
    assert_conflicts(
        "ALTER TABLE orders ADD CONSTRAINT ck_ne CHECK (amount > 0) NOT ENFORCED;
         ALTER TABLE orders ALTER CONSTRAINT ck_ne ENFORCED;",
        "cannot alter enforceability of constraint",
    );

    // ADD COLUMN DEFAULT nextval() missing sequence and unknown function
    assert_conflicts(
        "ALTER TABLE users ADD COLUMN seq_col bigint DEFAULT nextval('no_such_seq');",
        "does not exist",
    );
    assert_conflicts(
        "ALTER TABLE users ADD COLUMN fn_col int DEFAULT no_such_func_xyz();",
        "function no_such_func_xyz() does not exist",
    );

    // COMMENT ON missing column and missing schema
    assert_conflicts(
        "COMMENT ON COLUMN users.no_such_col IS 'bad';",
        "column \"no_such_col\"",
    );
    assert_conflicts(
        "COMMENT ON SCHEMA no_such_schema IS 'bad';",
        "schema \"no_such_schema\" does not exist",
    );

    // Composite type duplicate attribute and CREATE FUNCTION unknown parameter type
    assert_conflicts(
        "CREATE TYPE dup_comp AS (a int, a text);",
        "specified more than once",
    );
    assert_conflicts(
        "CREATE FUNCTION bad_fn(no_such_type) RETURNS int LANGUAGE sql AS 'SELECT 1';",
        "type \"no_such_type\" does not exist",
    );

    // ARRAY[...] default must not false-positive as an unknown function
    let mut state = AnalysisState::new(cache.clone());
    state.baseline_available = true;
    let ok_violations = engine
        .analyze(
            &format!("{setup_sql}\nALTER TABLE users ADD COLUMN tags int[] DEFAULT ARRAY[1,2,3];"),
            &mut state,
        )
        .unwrap();
    assert!(
        !ok_violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "ARRAY[...] default must not trigger chain-conflict: {ok_violations:?}"
    );
}

#[test]
fn domain_rewrite_rls_gin_and_partition_edge_guards() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(180_000);
    cache.database_default_tablespace = Some("pg_default".to_string());

    let setup = "
        CREATE DOMAIN nn_dom AS text NOT NULL;
        CREATE TABLE users (id bigint PRIMARY KEY, email text, bio text DEFAULT 'hi', meta jsonb);
        CREATE INDEX idx_users_meta_gin ON users USING gin (meta);
        CREATE TABLE orders (id bigint PRIMARY KEY, amount numeric, CONSTRAINT orders_amt_ck CHECK (amount >= 0));
        CREATE TABLE part_list (id int NOT NULL, region text NOT NULL) PARTITION BY LIST (region);
        CREATE TABLE part_list_us PARTITION OF part_list FOR VALUES IN ('us');
        ALTER TABLE users ENABLE ROW LEVEL SECURITY;
        CREATE POLICY p_perm ON users FOR SELECT USING (true);
        CREATE POLICY p_rest ON users AS RESTRICTIVE FOR SELECT USING (id > 0);
    ";

    // Adding a column typed as a NOT NULL domain triggers a full-table rewrite.
    {
        let mut state = AnalysisState::new(cache.clone());
        state.baseline_available = true;
        let v = engine
            .analyze(
                &format!("{setup}\nALTER TABLE users ADD COLUMN c nn_dom DEFAULT 'ok';"),
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "size-aware-add-column"),
            "NOT NULL domain ADD COLUMN must flag rewrite: {v:?}"
        );
    }

    // Dropping a policy on an RLS-enabled table still warns when remaining policies may be RESTRICTIVE-only.
    {
        let mut state = AnalysisState::new(cache.clone());
        state.baseline_available = true;
        let v = engine
            .analyze(
                &format!("{setup}\nDROP POLICY p_perm ON users;"),
                &mut state,
            )
            .unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "overbroad-grant"),
            "DROP POLICY on RLS-enabled table must warn: {v:?}"
        );
    }

    // Catalog and DDL conflict checks (incompatible casts, unknown types/opclasses, partition/matview rules).
    let assert_conflict = |sql: &str, needle: &str| {
        let mut state = AnalysisState::new(cache.clone());
        state.baseline_available = true;
        state.local.access_methods_authoritative = true;
        let v = engine
            .analyze(&format!("{setup}\n{sql}"), &mut state)
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "chain-conflict" && x.reason.contains(needle)),
            "expected chain-conflict containing {needle:?} for `{sql}`, got: {v:?}"
        );
    };
    assert_conflict(
        "ALTER TABLE users ALTER COLUMN bio TYPE int USING 1;",
        "cannot be cast automatically",
    );
    assert_conflict(
        "ALTER TABLE users ADD COLUMN bad no_such_type_xyz;",
        "does not exist",
    );
    assert_conflict(
        "ALTER TABLE users ALTER COLUMN meta TYPE json;",
        "no default operator class",
    );
    assert_conflict(
        "ALTER TABLE users ADD COLUMN c int DEFAULT id;",
        "column reference",
    );
    assert_conflict(
        "ALTER TABLE users ADD COLUMN c int DEFAULT (SELECT max(id) FROM orders);",
        "subquery",
    );
    assert_conflict(
        "ALTER TABLE part_list_us ALTER COLUMN region TYPE varchar(10);",
        "cannot alter inherited column",
    );
    assert_conflict(
        "ALTER TABLE part_list ADD CONSTRAINT ck CHECK (id > 0) NO INHERIT;",
        "NO INHERIT",
    );
    assert_conflict(
        "CREATE TEMP TABLE tp PARTITION OF part_list FOR VALUES IN ('eu');",
        "temporary relation as partition",
    );
    assert_conflict(
        "ALTER TABLE orders ALTER CONSTRAINT orders_amt_ck DEFERRABLE;",
        "not a foreign key constraint",
    );
    assert_conflict(
        "CREATE MATERIALIZED VIEW mv USING no_such_am AS SELECT 1;",
        "access method",
    );
    assert_conflict(
        "CREATE MATERIALIZED VIEW mv TABLESPACE no_such_ts AS SELECT 1;",
        "tablespace",
    );
    assert_conflict(
        "COMMENT ON TYPE no_such_type_xyz IS 'bad';",
        "does not exist",
    );

    // Qualified built-in `interval day` is valid and must not emit a conflict.
    {
        let mut state = AnalysisState::new(cache.clone());
        state.baseline_available = true;
        let v = engine
            .analyze(
                "CREATE TABLE iv (c interval); ALTER TABLE iv ALTER COLUMN c TYPE interval day;",
                &mut state,
            )
            .unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "interval day must not conflict: {v:?}"
        );
    }

    // STABLE `pg_backend_pid()` does not require a volatile-default table rewrite.
    {
        let mut state = AnalysisState::new(cache.clone());
        state.baseline_available = true;
        let v = engine
            .analyze(
                &format!("{setup}\nALTER TABLE users ADD COLUMN pid int DEFAULT pg_backend_pid();"),
                &mut state,
            )
            .unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "volatile-default"),
            "pg_backend_pid() is STABLE and must not trigger volatile-default: {v:?}"
        );
    }

    // Wave 4: PG 14 version gates for UNIQUE NULLS NOT DISTINCT and PUBLICATION col list
    {
        let mut cache14 = cache.clone();
        cache14.pg_version_num = Some(140_000);
        let mut state = AnalysisState::new(cache14.clone());
        state.baseline_available = true;
        let v = engine
            .analyze(&format!("{setup}\nALTER TABLE users ADD CONSTRAINT uq UNIQUE NULLS NOT DISTINCT (email);"), &mut state)
            .unwrap();
        assert!(
            v.iter()
                .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("PostgreSQL 15")),
            "PG 14 must reject ADD CONSTRAINT UNIQUE NULLS NOT DISTINCT: {v:?}"
        );

        let mut state2 = AnalysisState::new(cache14);
        state2.baseline_available = true;
        let v2 = engine
            .analyze(
                &format!("{setup}\nCREATE PUBLICATION p1 FOR TABLE users (id, email);"),
                &mut state2,
            )
            .unwrap();
        assert!(
            v2.iter()
                .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("PostgreSQL 15")),
            "PG 14 must reject publication column list: {v2:?}"
        );
    }
}

#[test]
fn merge_returning_requires_pg17() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(160_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;
    let v = engine
        .analyze(
            "CREATE TABLE t_m (id int PRIMARY KEY, val text);
             MERGE INTO t_m AS d USING (SELECT 1 AS id) AS s ON d.id = s.id
             WHEN MATCHED THEN UPDATE SET val = 'x' RETURNING d.id;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "chain-conflict" && x.reason.contains("PostgreSQL 17")),
        "PG 16 must reject MERGE ... RETURNING: {v:?}"
    );
}

fn large_table_with_cols(name: &str, rows: u64, cols: &[(&str, &str, bool)]) -> RelationState {
    let mut rel = RelationState::new(
        object_id("public", name),
        object_id("public", "postgres"),
        0,
        Some(rows),
        RelationKind::Table,
        Persistence::Permanent,
        1_700_000_000,
    );
    for (col_name, data_type, nullable) in cols {
        rel.columns.push(Column::migration_created(
            (*col_name).into(),
            Some((*data_type).into()),
            *nullable,
            None,
        ));
    }
    rel
}

#[test]
fn validate_constraint_standalone_is_safe_and_escalated_halts() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "orders"),
        large_table_with_cols(
            "orders",
            2_000_000,
            &[("id", "bigint", false), ("amount", "integer", false)],
        ),
    );
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    engine
        .analyze(
            "ALTER TABLE orders ADD CONSTRAINT orders_amount_pos CHECK (amount > 0) NOT VALID;",
            &mut state,
        )
        .unwrap();

    // Standalone VALIDATE CONSTRAINT acquires SHARE UPDATE EXCLUSIVE (non-blocking) -> Tier3 (SAFE).
    let standalone = engine
        .analyze(
            "ALTER TABLE orders VALIDATE CONSTRAINT orders_amount_pos;",
            &mut state,
        )
        .unwrap();
    assert!(
        !standalone
            .iter()
            .any(|v| v.tier == ViolationTier::Tier1 || v.tier == ViolationTier::Tier2),
        "standalone VALIDATE CONSTRAINT must not be HALT or WARN: {standalone:#?}"
    );

    // Escalated VALIDATE CONSTRAINT inside a transaction after an ACCESS EXCLUSIVE lock MUST still HALT.
    engine
        .analyze(
            "ALTER TABLE orders ADD CONSTRAINT orders_amount_max CHECK (amount < 1000000) NOT VALID;",
            &mut state,
        )
        .unwrap();
    let escalated = engine
        .analyze(
            "BEGIN;
             ALTER TABLE orders ADD COLUMN note text;
             ALTER TABLE orders VALIDATE CONSTRAINT orders_amount_max;
             COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        escalated
            .iter()
            .any(|v| v.rule_id == "blocking-constraint" && v.tier == ViolationTier::Tier1),
        "VALIDATE CONSTRAINT escalated by prior ACCESS EXCLUSIVE lock must still HALT: {escalated:#?}"
    );
}

#[test]
fn detach_partition_concurrently_does_not_fire_blocking_partition_mutation() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let mut parent = large_table_with_cols("logs", 2_000_000, &[("id", "bigint", false)]);
    parent.partition_type = Some("RANGE".into());
    cache.insert_baseline(object_id("public", "logs"), parent);
    let child = large_table_with_cols("logs_2025", 500_000, &[("id", "bigint", false)]);
    cache.insert_baseline(object_id("public", "logs_2025"), child);
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();
    state.local.graph.add_edge(DependencyEdge {
        dependent: object_id("public", "logs_2025"),
        referenced: object_id("public", "logs"),
        kind: DependencyKind::PartitionOf,
    });

    let violations = engine
        .analyze(
            "ALTER TABLE logs DETACH PARTITION logs_2025 CONCURRENTLY;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "blocking-partition-mutation"),
        "DETACH PARTITION CONCURRENTLY must not fire blocking-partition-mutation: {violations:#?}"
    );
    assert!(
        !violations
            .iter()
            .any(|v| v.tier == ViolationTier::Tier1 || v.tier == ViolationTier::Tier2),
        "DETACH PARTITION CONCURRENTLY outside a transaction must be SAFE: {violations:#?}"
    );
}

#[test]
fn autovacuum_enabled_false_escalates_by_table_size() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "archive_events"),
        large_table_with_cols("archive_events", 500_000, &[("id", "bigint", false)]),
    );
    cache.insert_baseline(
        object_id("public", "tiny_events"),
        large_table_with_cols("tiny_events", 10, &[("id", "bigint", false)]),
    );
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    let large_violations = engine
        .analyze(
            "ALTER TABLE archive_events SET (autovacuum_enabled = false);",
            &mut state,
        )
        .unwrap();
    assert!(
        large_violations
            .iter()
            .any(|v| v.rule_id == "disable-autovacuum" && v.tier == ViolationTier::Tier1),
        "autovacuum_enabled = false on large table must be Tier1: {large_violations:#?}"
    );

    let small_violations = engine
        .analyze(
            "ALTER TABLE tiny_events SET (autovacuum_enabled = false);",
            &mut state,
        )
        .unwrap();
    assert!(
        small_violations
            .iter()
            .any(|v| v.rule_id == "disable-autovacuum" && v.tier == ViolationTier::Tier2),
        "autovacuum_enabled = false on small table must be Tier2: {small_violations:#?}"
    );
}

#[test]
fn disable_autovacuum_respects_rule_config_and_rollback() {
    let mut cfg = Config::default();
    cfg.rules.insert(
        "disable-autovacuum".to_string(),
        RuleConfig {
            disabled: Some(true),
            tier1_threshold_rows: None,
            tier2_threshold_rows: None,
        },
    );
    let disabled_engine = SafeMigrateEngine::new(cfg);
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "archive_events"),
        large_table_with_cols("archive_events", 500_000, &[("id", "bigint", false)]),
    );
    let mut state = AnalysisState::new(cache.clone());
    let suppressed = disabled_engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s'; ALTER TABLE archive_events SET (autovacuum_enabled = false);",
            &mut state,
        )
        .unwrap();
    assert!(
        !suppressed
            .iter()
            .any(|v| v.rule_id == "disable-autovacuum" || v.rule_id == "destructive-object-drop"),
        "disabling disable-autovacuum must suppress it cleanly: {suppressed:#?}"
    );

    let engine = setup_engine();
    let mut rb_state = AnalysisState::new(cache);
    let rolled_back = engine
        .analyze(
            "BEGIN; ALTER TABLE archive_events SET (autovacuum_enabled = false); ROLLBACK;",
            &mut rb_state,
        )
        .unwrap();
    assert!(
        !rolled_back
            .iter()
            .any(|v| v.rule_id == "disable-autovacuum"),
        "rolled-back autovacuum_enabled = false must be stripped: {rolled_back:#?}"
    );
}

#[test]
fn attach_partition_with_validated_timestamptz_check_across_timezones_is_safe() {
    use safe_migrate::_internal::model::column::Column;
    use safe_migrate::_internal::model::constraint::{ConstraintKind, ConstraintState};
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};

    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    let mut parent = RelationState::new(
        object_id("public", "events"),
        object_id("public", "postgres"),
        0,
        Some(500_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    parent.partition_type = Some("RANGE".to_string());
    parent.partition_keys = vec![("created_at".to_string(), "created_at".to_string())];
    parent.columns = vec![Column::migration_created(
        "created_at".to_string(),
        Some("timestamp with time zone".to_string()),
        false,
        None,
    )];
    cache.insert_baseline(object_id("public", "events"), parent);

    let mut child = RelationState::new(
        object_id("public", "events_2026_12"),
        object_id("public", "postgres"),
        0,
        Some(100_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    child.columns = vec![Column::migration_created(
        "created_at".to_string(),
        Some("timestamp with time zone".to_string()),
        false,
        None,
    )];
    cache.insert_baseline(object_id("public", "events_2026_12"), child);

    // Server in -08 renders the UTC +00 bounds shifted by 8 hours.
    cache.constraints.push(ConstraintState {
        table_id: object_id("public", "events_2026_12"),
        name: "chk_events_2026_12".to_string(),
        kind: ConstraintKind::Check,
        validated: true,
        enforced: true,
        definition: Some(
            "((created_at >= '2026-11-30 16:00:00-08'::timestamp with time zone) AND (created_at < '2026-12-31 16:00:00-08'::timestamp with time zone))"
                .to_string(),
        ),
        backing_index: None,
    });

    let mut state = AnalysisState::new(cache);
    let sql = "
        SET lock_timeout = '2s';
        SET statement_timeout = '30s';
        ALTER TABLE public.events ATTACH PARTITION public.events_2026_12
            FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
    ";
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "blocking-partition-mutation"),
        "pre-validated timestamptz CHECK constraint implying partition bounds must suppress blocking-partition-mutation: {violations:#?}"
    );
}

#[test]
fn unbounded_merge_into_flags_large_source_and_allows_small_values() {
    use safe_migrate::_internal::model::column::Column;
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};

    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(160_000);

    let mut orders = RelationState::new(
        object_id("public", "orders"),
        object_id("public", "postgres"),
        0,
        Some(250_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    orders.columns = vec![
        Column::migration_created("id".to_string(), Some("bigint".to_string()), false, None),
        Column::migration_created("status".to_string(), Some("text".to_string()), false, None),
    ];
    cache.insert_baseline(object_id("public", "orders"), orders);

    let mut payments = RelationState::new(
        object_id("public", "payments"),
        object_id("public", "postgres"),
        0,
        Some(250_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    payments.columns = vec![Column::migration_created(
        "order_id".to_string(),
        Some("bigint".to_string()),
        false,
        None,
    )];
    cache.insert_baseline(object_id("public", "payments"), payments);

    let mut state = AnalysisState::new(cache.clone());
    let large_sql = "
        MERGE INTO public.orders o
        USING public.payments p ON o.id = p.order_id
        WHEN MATCHED THEN UPDATE SET status = 'settled';
    ";
    let large_violations = engine.analyze(large_sql, &mut state).unwrap();
    assert!(
        large_violations
            .iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "large MERGE INTO must emit Tier1 unbounded-dml: {large_violations:#?}"
    );

    let mut small_state = AnalysisState::new(cache);
    let small_sql = "
        MERGE INTO public.orders o
        USING (VALUES (1::bigint, 'settled'::text)) AS v(order_id, status)
        ON o.id = v.order_id
        WHEN MATCHED THEN UPDATE SET status = v.status;
    ";
    let small_violations = engine.analyze(small_sql, &mut small_state).unwrap();
    assert!(
        !small_violations
            .iter()
            .any(|v| v.rule_id == "unbounded-dml"),
        "single-row VALUES MERGE must not emit unbounded-dml: {small_violations:#?}"
    );
}

#[test]
fn unbounded_dml_evaluates_now_and_interval_against_timestamp_histogram() {
    use safe_migrate::_internal::model::column::{Column, ColumnStatsCache};
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};

    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    // Baseline synced at 2026-12-14 00:00:00 UTC (1797206400).
    cache.metadata.created_at_unix_secs = Some(1_797_206_400);

    let mut orders = RelationState::new(
        object_id("public", "orders"),
        object_id("public", "postgres"),
        0,
        Some(250_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    orders.columns = vec![
        Column::migration_created("id".to_string(), Some("bigint".to_string()), false, None),
        Column::migration_created(
            "total".to_string(),
            Some("numeric".to_string()),
            false,
            None,
        ),
        Column::migration_created(
            "created_at".to_string(),
            Some("timestamp with time zone".to_string()),
            false,
            None,
        ),
    ];
    orders.column_stats.insert(
        "created_at".to_string(),
        ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(-1.0),
            most_common_vals: Vec::new(),
            most_common_freqs: Vec::new(),
            histogram_bounds: vec![
                "2025-12-14 00:00:00+00".to_string(),
                "2026-06-14 00:00:00+00".to_string(),
                "2026-12-14 00:00:00+00".to_string(),
            ],
        },
    );
    cache.insert_baseline(object_id("public", "orders"), orders);

    let mut state1 = AnalysisState::new(cache.clone());
    let v_all = engine
        .analyze(
            "UPDATE public.orders SET total = total * 1.05 WHERE created_at < now();",
            &mut state1,
        )
        .unwrap();
    assert!(
        v_all
            .iter()
            .any(|v| v.rule_id == "unbounded-dml" && v.tier == ViolationTier::Tier1),
        "WHERE created_at < now() matching 100% of 250k rows must emit Tier1 unbounded-dml: {v_all:#?}"
    );

    let mut state2 = AnalysisState::new(cache);
    let v_recent = engine
        .analyze(
            "UPDATE public.orders SET total = total * 1.05 WHERE created_at >= now() - interval '1 day';",
            &mut state2,
        )
        .unwrap();
    assert!(
        !v_recent.iter().any(|v| v.rule_id == "unbounded-dml"),
        "selective 1-day window (~0.3% of 250k rows) must not emit unbounded-dml: {v_recent:#?}"
    );
}

#[test]
fn alter_table_set_tablespace_custom_cluster_tablespace_scales_by_size_without_conflict() {
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};

    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.database_default_tablespace = Some("pg_default".to_string());
    cache.insert_baseline(
        object_id("public", "orders"),
        RelationState::new(
            object_id("public", "orders"),
            object_id("public", "postgres"),
            0,
            Some(250_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    cache.insert_baseline(
        object_id("public", "empty_staging"),
        RelationState::new(
            object_id("public", "empty_staging"),
            object_id("public", "postgres"),
            0,
            Some(0),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );

    let mut state1 = AnalysisState::new(cache.clone());
    let v_big = engine
        .analyze(
            "ALTER TABLE public.orders SET TABLESPACE fast_nvme_ssd;",
            &mut state1,
        )
        .unwrap();
    assert!(
        !v_big.iter().any(|v| v.rule_id == "chain-conflict"),
        "custom cluster tablespace must not emit chain-conflict on ALTER TABLE SET TABLESPACE: {v_big:#?}"
    );
    assert!(
        v_big
            .iter()
            .any(|v| v.rule_id == "table-rewrite-access-method" && v.tier == ViolationTier::Tier1),
        "SET TABLESPACE on 250k-row table must emit Tier1 table-rewrite-access-method: {v_big:#?}"
    );

    let mut state2 = AnalysisState::new(cache);
    let v_empty = engine
        .analyze(
            "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.empty_staging SET TABLESPACE fast_nvme_ssd;",
            &mut state2,
        )
        .unwrap();
    assert!(
        !v_empty
            .iter()
            .any(|v| matches!(v.tier, ViolationTier::Tier1)),
        "SET TABLESPACE on empty table with timeouts must not HALT: {v_empty:#?}"
    );
}

#[test]
fn require_concurrent_reindex_scales_tier_on_synced_empty_and_tiny_tables() {
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};

    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.insert_baseline(
        object_id("public", "empty_staging"),
        RelationState::new(
            object_id("public", "empty_staging"),
            object_id("public", "postgres"),
            0,
            Some(0),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    cache.insert_baseline(
        object_id("public", "orders"),
        RelationState::new(
            object_id("public", "orders"),
            object_id("public", "postgres"),
            0,
            Some(250_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );

    let mut state1 = AnalysisState::new(cache.clone());
    let v_empty = engine
        .analyze(
            "SET lock_timeout = '2s'; SET statement_timeout = '30s'; REINDEX TABLE public.empty_staging;",
            &mut state1,
        )
        .unwrap();
    let reidx_empty = v_empty
        .iter()
        .find(|v| v.rule_id == "require-concurrent-reindex")
        .expect("should still report require-concurrent-reindex on empty table");
    assert_eq!(reidx_empty.tier, ViolationTier::Tier3);

    let mut state2 = AnalysisState::new(cache);
    let v_big = engine
        .analyze("REINDEX TABLE public.orders;", &mut state2)
        .unwrap();
    let reidx_big = v_big
        .iter()
        .find(|v| v.rule_id == "require-concurrent-reindex")
        .expect("should report require-concurrent-reindex on large table");
    assert_eq!(reidx_big.tier, ViolationTier::Tier1);
}

#[test]
fn inet_and_cidr_gist_indexes_do_not_require_btree_gist() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "net_logs"),
        large_table_with_cols(
            "net_logs",
            250_000,
            &[("ip", "inet", false), ("net", "cidr", false)],
        ),
    );
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "CREATE INDEX CONCURRENTLY idx_net_ip ON public.net_logs USING gist (ip);
             CREATE INDEX CONCURRENTLY idx_net_cidr ON public.net_logs USING gist (net);",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|x| x.rule_id == "require-btree-gist-extension"),
        "inet and cidr have built-in inet_ops and must not trigger require-btree-gist-extension: {v:#?}"
    );
}

#[test]
fn partitioned_create_index_recipe_and_leaf_locks() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_cache());
    engine
        .analyze(
            "CREATE TABLE public.events (id bigint, created_at timestamptz) PARTITION BY RANGE (created_at);
             CREATE TABLE public.events_2025 PARTITION OF public.events FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');",
            &mut state,
        )
        .unwrap();
    if let Some(safe_migrate::_internal::model::relation::RelationOverlay::Present(rel)) = state
        .local
        .relations
        .get_mut(&object_id("public", "events_2025"))
    {
        rel.estimated_rows = Some(250_000);
    }
    state
        .baseline_relations
        .insert(object_id("public", "events"));
    state
        .baseline_relations
        .insert(object_id("public", "events_2025"));
    let v = engine
        .analyze(
            "CREATE INDEX idx_events_created ON public.events (created_at);",
            &mut state,
        )
        .unwrap();
    let concurrent = v
        .iter()
        .find(|x| x.rule_id == "require-concurrent-index")
        .expect("partitioned CREATE INDEX must fire require-concurrent-index");
    assert!(
        concurrent.recipe.contains("ON ONLY") && concurrent.recipe.contains("ATTACH PARTITION"),
        "partitioned CREATE INDEX recipe must recommend ON ONLY + ATTACH PARTITION workflow: {}",
        concurrent.recipe
    );
    let lock = v
        .iter()
        .find(|x| x.rule_id == "lock-risk")
        .expect("partitioned CREATE INDEX must fire lock-risk");
    assert!(
        lock.reason.contains("events_2025"),
        "partitioned CREATE INDEX lock-risk must include leaf partition lock target: {}",
        lock.reason
    );
}

#[test]
fn citext_transition_and_expression_index_collation_trigger_rewrite() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "accounts"),
        large_table_with_cols(
            "accounts",
            250_000,
            &[("email", "citext", false), ("code", "text", false)],
        ),
    );
    let mut state1 = AnalysisState::new(cache.clone());
    engine
        .analyze(
            "CREATE INDEX CONCURRENTLY idx_accounts_email ON public.accounts (email);",
            &mut state1,
        )
        .unwrap();
    let v1 = engine
        .analyze(
            "ALTER TABLE public.accounts ALTER COLUMN email TYPE text;",
            &mut state1,
        )
        .unwrap();
    assert!(
        v1.iter().any(|x| x.rule_id == "indexed-collation-rebuild"),
        "citext -> text on indexed column must trigger indexed-collation-rebuild: {v1:#?}"
    );

    let mut state2 = AnalysisState::new(cache);
    engine
        .analyze(
            "CREATE INDEX CONCURRENTLY idx_accounts_lower_code ON public.accounts (lower(code));",
            &mut state2,
        )
        .unwrap();
    let v2 = engine
        .analyze(
            "ALTER TABLE public.accounts ALTER COLUMN code TYPE text COLLATE \"C\";",
            &mut state2,
        )
        .unwrap();
    assert!(
        v2.iter().any(|x| x.rule_id == "indexed-collation-rebuild"),
        "collation change on expression-indexed column must trigger indexed-collation-rebuild: {v2:#?}"
    );
}

#[test]
fn fk_index_rejects_brin_and_unknown_pk_using_index_warns() {
    let mut config = Config::default();
    config
        .rules
        .entry("missing-fk-index".into())
        .or_default()
        .disabled = Some(false);
    let engine = safe_migrate::_internal::engine::engine::SafeMigrateEngine::new(config);
    let mut cache = synced_cache();
    cache.insert_baseline(
        object_id("public", "parents"),
        large_table_with_cols("parents", 10_000, &[("id", "bigint", false)]),
    );
    cache.insert_baseline(
        object_id("public", "children"),
        large_table_with_cols(
            "children",
            250_000,
            &[("id", "bigint", false), ("parent_id", "bigint", false)],
        ),
    );
    let mut state = AnalysisState::new(cache.clone());
    engine
        .analyze(
            "ALTER TABLE public.parents ADD CONSTRAINT parents_pkey PRIMARY KEY (id);
             CREATE INDEX CONCURRENTLY idx_children_parent_brin ON public.children USING brin (parent_id);",
            &mut state,
        )
        .unwrap();
    let v = engine
        .analyze(
            "ALTER TABLE public.children ADD CONSTRAINT fk_parent FOREIGN KEY (parent_id) REFERENCES public.parents (id) NOT VALID;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "missing-fk-index"),
        "BRIN index must not satisfy missing-fk-index: {v:#?}"
    );

    let mut state2 = AnalysisState::new(DbCache::new());
    let v2 = engine
        .analyze(
            "ALTER TABLE public.children ADD PRIMARY KEY USING INDEX idx_untracked_pk;",
            &mut state2,
        )
        .unwrap();
    assert!(
        v2.iter().any(|x| x.rule_id == "blocking-constraint"),
        "ADD PRIMARY KEY USING INDEX with unknown index columns must emit conservative blocking-constraint warning: {v2:#?}"
    );
}

#[test]
fn partition_detach_concurrently_with_default_and_numeric_bound_and_default_strategy() {
    let engine = setup_engine();
    let mut state1 = AnalysisState::new(synced_cache());
    engine
        .analyze(
            "CREATE TABLE public.metrics (id bigint) PARTITION BY RANGE (id);
             CREATE TABLE public.metrics_0 PARTITION OF public.metrics FOR VALUES FROM (0) TO (100);
             CREATE TABLE public.metrics_default PARTITION OF public.metrics DEFAULT;",
            &mut state1,
        )
        .unwrap();
    for name in ["metrics_0", "metrics_default"] {
        if let Some(safe_migrate::_internal::model::relation::RelationOverlay::Present(rel)) =
            state1.local.relations.get_mut(&object_id("public", name))
        {
            rel.estimated_rows = Some(250_000);
        }
    }
    for name in ["metrics", "metrics_0", "metrics_default"] {
        state1.baseline_relations.insert(object_id("public", name));
    }
    let v_detach = engine
        .analyze(
            "ALTER TABLE public.metrics DETACH PARTITION public.metrics_0 CONCURRENTLY;",
            &mut state1,
        )
        .unwrap();
    assert!(
        v_detach
            .iter()
            .any(|x| x.rule_id == "blocking-partition-mutation" && x.tier == ViolationTier::Tier1),
        "DETACH PARTITION CONCURRENTLY when DEFAULT partition exists must emit Tier1 blocking-partition-mutation: {v_detach:#?}"
    );

    let mut state2 = AnalysisState::new(synced_cache());
    engine
        .analyze(
            "CREATE TABLE public.metrics (id bigint) PARTITION BY RANGE (id);
             CREATE TABLE public.metrics_100 (id bigint NOT NULL);
             ALTER TABLE public.metrics_100 ADD CONSTRAINT chk_m100 CHECK (metrics_100.id >= 110 AND metrics_100.id < 190);",
            &mut state2,
        )
        .unwrap();
    if let Some(safe_migrate::_internal::model::relation::RelationOverlay::Present(rel)) = state2
        .local
        .relations
        .get_mut(&object_id("public", "metrics_100"))
    {
        rel.estimated_rows = Some(250_000);
    }
    for name in ["metrics", "metrics_100"] {
        state2.baseline_relations.insert(object_id("public", name));
    }
    let v_attach = engine
        .analyze(
            "ALTER TABLE public.metrics ATTACH PARTITION public.metrics_100 FOR VALUES FROM (100) TO (200);",
            &mut state2,
        )
        .unwrap();
    assert!(
        !v_attach
            .iter()
            .any(|x| x.rule_id == "blocking-partition-mutation" && x.tier == ViolationTier::Tier1),
        "validated table-qualified numeric CHECK implying partition bound must skip Tier1 scan: {v_attach:#?}"
    );

    let mut state3 = AnalysisState::new(synced_cache());
    engine
        .analyze(
            "CREATE TABLE public.metrics (id bigint) PARTITION BY RANGE (id);
             CREATE TABLE public.metrics_def (id bigint);",
            &mut state3,
        )
        .unwrap();
    let v_def = engine
        .analyze(
            "ALTER TABLE public.metrics ATTACH PARTITION public.metrics_def DEFAULT;",
            &mut state3,
        )
        .unwrap();
    assert!(
        !v_def
            .iter()
            .any(|x| x.rule_id == "partition-strategy-mismatch"),
        "DEFAULT partition attachment must not trigger partition-strategy-mismatch: {v_def:#?}"
    );

    // High-precision numeric CHECK that is 1e-17 looser than the partition bound must NOT skip Tier1 scan.
    let mut state4 = AnalysisState::new(synced_cache());
    engine
        .analyze(
            "CREATE TABLE public.prices (amount numeric) PARTITION BY RANGE (amount);
             CREATE TABLE public.prices_100 (amount numeric NOT NULL);
             ALTER TABLE public.prices_100 ADD CONSTRAINT chk_p100 CHECK (amount >= 100.00000000000000000 AND amount < 200.00000000000000000);",
            &mut state4,
        )
        .unwrap();
    if let Some(safe_migrate::_internal::model::relation::RelationOverlay::Present(rel)) = state4
        .local
        .relations
        .get_mut(&object_id("public", "prices_100"))
    {
        rel.estimated_rows = Some(250_000);
    }
    for name in ["prices", "prices_100"] {
        state4.baseline_relations.insert(object_id("public", name));
    }
    let v_prec = engine
        .analyze(
            "ALTER TABLE public.prices ATTACH PARTITION public.prices_100 FOR VALUES FROM (100.00000000000000001) TO (200.00000000000000000);",
            &mut state4,
        )
        .unwrap();
    assert!(
        v_prec
            .iter()
            .any(|x| x.rule_id == "blocking-partition-mutation" && x.tier == ViolationTier::Tier1),
        "high-precision numeric CHECK looser by 1e-17 must NOT suppress Tier1 partition scan: {v_prec:#?}"
    );
}

#[test]
fn vacuum_full_sums_partition_rows_and_qualifies_repack_recipe() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(190_000);
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "CREATE TABLE public.logs (id bigint) PARTITION BY RANGE (id);
             CREATE TABLE public.logs_p1 PARTITION OF public.logs FOR VALUES FROM (0) TO (100);
             CREATE TABLE public.logs_p2 PARTITION OF public.logs FOR VALUES FROM (100) TO (200);",
            &mut state,
        )
        .unwrap();
    for name in ["logs_p1", "logs_p2"] {
        if let Some(safe_migrate::_internal::model::relation::RelationOverlay::Present(rel)) =
            state.local.relations.get_mut(&object_id("public", name))
        {
            rel.estimated_rows = Some(60_000);
        }
    }
    let v = engine
        .analyze("VACUUM FULL public.logs;", &mut state)
        .unwrap();
    let vf = v
        .iter()
        .find(|x| x.rule_id == "vacuum-full")
        .expect("VACUUM FULL on partitioned table must emit vacuum-full");
    assert_eq!(
        vf.tier,
        ViolationTier::Tier1,
        "summed leaf rows (120k) must cross Tier1 threshold: {vf:#?}"
    );
    let v_repack = engine.analyze("REPACK public.logs;", &mut state).unwrap();
    let rp = v_repack
        .iter()
        .find(|x| x.rule_id == "vacuum-full")
        .expect("REPACK on partitioned table must emit vacuum-full");
    assert_eq!(rp.tier, ViolationTier::Tier1);
    assert!(
        rp.recipe.contains("forbids REPACK (CONCURRENTLY)") && rp.recipe.contains("leaf table"),
        "PG 19 partitioned REPACK recipe must note per-leaf REPACK (CONCURRENTLY): {}",
        rp.recipe
    );
}

#[test]
fn refresh_matview_concurrently_on_unpopulated_view_emits_tier1() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let mut mv = RelationState::new(
        object_id("public", "mv_summary"),
        object_id("public", "postgres"),
        0,
        Some(0),
        RelationKind::MaterializedView,
        Persistence::Permanent,
        0,
    );
    mv.is_populated = Some(false);
    cache.insert_baseline(object_id("public", "mv_summary"), mv);
    let mut uniq_def = safe_migrate::_internal::model::index::IndexDefinition::new(vec![
        safe_migrate::_internal::model::index::IndexKey::column("id"),
    ]);
    uniq_def.unique = true;
    cache
        .indexes
        .push(safe_migrate::_internal::db::cache::IndexCache {
            index_id: object_id("public", "mv_summary_id_uidx"),
            table_id: object_id("public", "mv_summary"),
            definition: uniq_def,
            dependency_columns: vec!["id".into()],
            dependency_columns_known: true,
            is_immediate: true,
        });
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "REFRESH MATERIALIZED VIEW CONCURRENTLY public.mv_summary;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "blocking-mat-view-refresh"
            && x.tier == ViolationTier::Tier1
            && x.reason.contains("unpopulated")),
        "REFRESH MATERIALIZED VIEW CONCURRENTLY on unpopulated view with a unique index must emit Tier1 for unpopulated status: {v:#?}"
    );
}
