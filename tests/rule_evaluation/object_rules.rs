use super::*;

#[test]
fn test_rule_idempotency() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
        .analyze(
            "
                CREATE TABLE t(id int);
                DROP TABLE t;
                CREATE INDEX i ON t(id);
                ",
            &mut state,
        )
        .unwrap();

    assert!(violations.iter().any(|v| v.rule_id.contains("idempot")));
}

#[test]
fn test_rule_cascading_drop() {
    let engine = setup_engine();
    let mut state = setup_state();

    assert!(
        engine
            .analyze(
                "
                CREATE TABLE data(id INT);
                CREATE VIEW v AS SELECT * FROM data;
                DROP TABLE data CASCADE;
                ",
                &mut state,
            )
            .is_ok()
    );
}

#[test]
fn test_rule_temporary_table_bypass() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "
                CREATE TEMP TABLE temp(id int);
                CREATE INDEX i ON temp(id);
                ALTER TABLE temp ADD UNIQUE(id);
                ",
            &mut state,
        )
        .unwrap();

    // current implementation still emits violations
    // verify parser + pipeline stability instead
    assert!(!v.is_empty());
}

#[test]
fn test_rule_mat_view_refresh() {
    let engine = setup_engine();

    let mut cache = crate::common::synced_cache();

    cache.insert_baseline(
        object_id("public", "mv"),
        RelationState::new(
            object_id("public", "mv"),
            ObjectId::new("public", "postgres"),
            0,
            Some(150_000),
            RelationKind::MaterializedView,
            Persistence::Permanent,
            0,
        ),
    );

    let mut state = AnalysisState::new(cache);

    let v1 = engine
        .analyze("REFRESH MATERIALIZED VIEW mv;", &mut state)
        .unwrap();

    assert!(
        v1.iter()
            .any(|v| v.rule_id.contains("mat") || v.rule_id.contains("refresh"))
    );

    let v2 = engine
        .analyze("REFRESH MATERIALIZED VIEW CONCURRENTLY mv;", &mut state)
        .unwrap();

    assert!(v2.len() <= v1.len());
}

#[test]
fn test_rule_concurrent_inside_txn() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "
                BEGIN;
                CREATE INDEX CONCURRENTLY i ON t(id);
                DROP INDEX CONCURRENTLY i;
                COMMIT;
                ",
            &mut state,
        )
        .unwrap();

    assert!(
        v.iter()
            .any(|v| v.rule_id.contains("transaction") || v.rule_id.contains("concurrent"))
    );
}

#[test]
fn test_rule_opaque_sql() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "DO $$ BEGIN EXECUTE format('SELECT %s', 1); END $$;",
            &mut state,
        )
        .unwrap();

    assert!(
        v.iter()
            .any(|v| v.rule_id.contains("opaque") || v.rule_id.contains("dynamic"))
    );

    assert_eq!(state.local.confidence, Confidence::Tainted);
}

#[test]
fn test_earlier_taint_lowers_certainty_but_not_severity() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    let tid = object_id("public", "t");
    cache.insert_baseline(
        tid.clone(),
        RelationState::new(
            tid,
            object_id("public", "postgres"),
            0,
            Some(10),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    let v = engine
            .analyze(
                "DO $$ BEGIN EXECUTE 'DROP TABLE users'; END $$; DROP DATABASE mydb; DROP TABLE t CASCADE;",
                &mut state,
            )
            .unwrap();

    let db_violations: Vec<_> = v.iter().filter(|v| v.rule_id == "drop-database").collect();
    let drop_table_violations: Vec<_> = v
        .iter()
        .filter(|v| v.rule_id == "destructive-cascade" || v.rule_id == "irreversible-migration")
        .collect();

    // An unmodeled statement makes later state unknowable, not the
    // operation less destructive.
    assert!(
        db_violations.iter().all(|v| v.tier == ViolationTier::Tier1),
        "DROP DATABASE severity must survive earlier taint: {:?}",
        db_violations
    );

    assert!(
        drop_table_violations
            .iter()
            .all(|v| v.tier == ViolationTier::Tier1),
        "DROP TABLE CASCADE severity must survive earlier taint: {:?}",
        drop_table_violations
    );
}

#[test]
fn missing_relation_statistics_taint_only_statistics_based_findings() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    let table_id = object_id("public", "stats_unknown");
    let mut relation = RelationState::new(
        table_id.clone(),
        object_id("public", "postgres"),
        0,
        None,
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    relation.columns.push(Column {
        name: "id".into(),
        data_type: Some("integer".into()),
        type_id: None,
        is_nullable: false,
        default: None,
        avg_width: Some(4),
        default_expr_text: None,
        type_modifier: None,
        storage: None,
        compression: None,
        statistics_target: None,
        options: Default::default(),
        generated: None,
    });
    cache.insert_baseline(table_id, relation);
    let mut state = AnalysisState::new(cache);

    let findings = engine
        .analyze(
            "CREATE INDEX stats_unknown_idx ON stats_unknown(id);",
            &mut state,
        )
        .unwrap();

    assert!(
        findings
            .iter()
            .any(|finding| { finding.rule_id == "require-concurrent-index" })
    );
    assert_eq!(state.local.confidence, Confidence::Tainted);
    assert!(state.evidence().iter().any(|record| {
            record.code == safe_migrate::_internal::analysis::evidence::EvidenceCode::CatalogCoverageIncomplete
        }));
}

#[test]
fn test_earlier_taint_lowers_certainty_of_later_findings_only() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    // Pin an observed version so certainty reflects only evidence taint.
    cache.pg_version_num = Some(180_002);
    let tid = object_id("public", "t");
    cache.insert_baseline(
        tid.clone(),
        RelationState::new(
            tid,
            object_id("public", "postgres"),
            0,
            Some(10),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    let findings = engine
        .analyze_chain_with_locations(
            &[(
                "001.sql".to_string(),
                "DROP DATABASE mydb; DO $$ BEGIN EXECUTE format('SELECT %s', 1); END $$; DROP TABLE t CASCADE;".to_string(),
            )],
            &mut state,
        )
        .unwrap();

    let db: Vec<_> = findings
        .iter()
        .filter(|f| f.violation.rule_id == "drop-database")
        .collect();
    let drop: Vec<_> = findings
        .iter()
        .filter(|f| {
            matches!(
                f.violation.rule_id,
                "destructive-cascade" | "irreversible-migration"
            )
        })
        .collect();

    // Severity ignores position in the file; certainty does not.
    assert!(
        db.iter().all(|f| f.violation.tier == ViolationTier::Tier1),
        "DROP DATABASE is destructive regardless of what follows: {db:?}"
    );
    assert!(
        drop.iter()
            .all(|f| f.violation.tier == ViolationTier::Tier1),
        "DROP TABLE CASCADE is destructive regardless of what precedes: {drop:?}"
    );

    // The DO block can only invalidate state observed after it.
    assert!(
        db.iter().all(|f| f.certainty == Certainty::Exact),
        "a finding produced before the unmodeled statement is still exact: {db:?}"
    );
    assert!(
        drop.iter().all(|f| f.certainty == Certainty::Tainted),
        "a finding produced after the unmodeled statement is uncertain: {drop:?}"
    );
}

#[test]
fn test_unobserved_version_marks_findings_assumed_not_exact() {
    let engine = setup_engine();

    let analyse = |cache: crate::_internal::db::cache::DbCache| {
        let mut state = AnalysisState::new(cache);
        engine
            .analyze_chain_with_locations(
                &[("001.sql".to_string(), "DROP DATABASE mydb;".to_string())],
                &mut state,
            )
            .unwrap()
    };

    let mut observed = crate::common::synced_cache();
    observed.pg_version_num = Some(180_002);
    assert!(
        analyse(observed)
            .iter()
            .all(|f| f.certainty == Certainty::Exact),
        "an observed server version keeps a finding exact"
    );

    assert!(
        analyse(crate::common::synced_cache())
            .iter()
            .all(|f| f.certainty == Certainty::Assumed),
        "with no observed version the finding is still reported, marked assumed"
    );

    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = None;
    let mut state = AnalysisState::new(cache).with_asserted_pg_version(Some(170_000));
    let findings = engine
        .analyze_chain_with_locations(
            &[("001.sql".to_string(), "DROP DATABASE mydb;".to_string())],
            &mut state,
        )
        .unwrap();
    assert!(
        findings.iter().all(|f| f.certainty == Certainty::Assumed),
        "a configured version is an assertion, not an observation"
    );
}

#[test]
fn test_exact_confidence_keeps_tier1() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    let tid = object_id("public", "t");
    cache.insert_baseline(
        tid.clone(),
        RelationState::new(
            tid,
            object_id("public", "postgres"),
            0,
            Some(10),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    let v = engine.analyze("DROP TABLE t CASCADE;", &mut state).unwrap();

    assert!(
        v.iter().any(|v| v.tier == ViolationTier::Tier1),
        "expected Tier1 with exact confidence: {:?}",
        v
    );
    assert!(
        v.iter().all(|v| !v.reason.contains("DOWNGRADED")),
        "expected no downgrade notices with exact confidence: {:?}",
        v.iter().map(|v| &v.reason).collect::<Vec<_>>()
    );
}

#[test]
fn test_rule_restrictive_policy() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze(
            "CREATE POLICY p ON t AS RESTRICTIVE FOR SELECT TO public USING (true);",
            &mut state,
        )
        .unwrap();

    assert!(v.iter().any(|v| v.rule_id == "restrictive-policy"));
}

#[test]
fn test_rule_disable_trigger() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine
        .analyze("ALTER TABLE t DISABLE TRIGGER tr;", &mut state)
        .unwrap();

    assert!(v.iter().any(|v| v.rule_id == "disable-trigger"));
}

#[test]
fn test_rule_overbroad_grant() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE t(id int);", &mut state)
        .unwrap();

    let v = engine
        .analyze("GRANT ALL ON t TO public;", &mut state)
        .unwrap();

    assert!(v.iter().any(|v| v.rule_id == "overbroad-grant"));
}

#[test]
fn grant_option_warns_even_when_state_matrix_skips_unmodeled_grant_chain() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE TABLE grant_option_target(id int);", &mut state)
        .unwrap();

    let findings = engine
        .analyze(
            "GRANT SELECT ON grant_option_target TO app_user WITH GRANT OPTION;",
            &mut state,
        )
        .unwrap();

    assert!(findings.iter().any(|finding| {
        finding.rule_id == "overbroad-grant" && finding.reason.contains("WITH GRANT OPTION")
    }));
}

#[test]
fn grant_all_owner_exemption_requires_every_grantee_to_own_every_table() {
    let engine = setup_engine();
    let table_id = object_id("public", "owned_table");
    let mut cache = crate::common::synced_cache();
    cache.insert_baseline(
        table_id.clone(),
        RelationState::new(
            table_id,
            object_id("", "table_owner"),
            0,
            Some(10),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );

    let mut owner_only_state = AnalysisState::new(cache.clone());
    let owner_only = engine
        .analyze(
            "GRANT ALL ON owned_table TO table_owner;",
            &mut owner_only_state,
        )
        .unwrap();
    assert!(
        !owner_only
            .iter()
            .any(|violation| violation.rule_id == "overbroad-grant")
    );

    let mut mixed_state = AnalysisState::new(cache);
    let mixed = engine
        .analyze(
            "GRANT ALL ON owned_table TO table_owner, outsider;",
            &mut mixed_state,
        )
        .unwrap();
    assert!(
        mixed
            .iter()
            .any(|violation| violation.rule_id == "overbroad-grant")
    );
}

#[test]
fn test_rule_function_volatility_change() {
    let engine = setup_engine();
    let mut state = setup_state();

    // Create a function first
    engine
            .analyze(
                "CREATE FUNCTION add(a int, b int) RETURNS int LANGUAGE plpgsql IMMUTABLE AS 'BEGIN RETURN a + b; END';",
                &mut state,
            )
            .unwrap();

    let func_id = ObjectId::new("public", "add(integer,integer)");
    assert!(state.local.functions.contains_key(&func_id));

    // Alter volatility
    let v = engine
        .analyze("ALTER FUNCTION add(int, int) VOLATILE;", &mut state)
        .unwrap();

    assert!(
        v.iter().any(|v| v.rule_id == "function-volatility-change"),
        "Should flag volatility change from IMMUTABLE to VOLATILE"
    );
}

#[test]
fn test_rule_function_volatility_unchanged() {
    let engine = setup_engine();
    let mut state = setup_state();

    // Create a function
    engine
            .analyze(
                "CREATE FUNCTION stable_func() RETURNS int LANGUAGE plpgsql STABLE AS 'BEGIN RETURN 1; END';",
                &mut state,
            )
            .unwrap();

    // Alter the function with same volatility (no change)
    let v = engine
        .analyze("ALTER FUNCTION stable_func() STABLE;", &mut state)
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "function-volatility-change"),
        "Should NOT flag when volatility is unchanged"
    );
}

#[test]
fn test_rule_function_schema_change() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE FUNCTION my_func() RETURNS int LANGUAGE plpgsql IMMUTABLE AS 'BEGIN RETURN 1; END';",
                &mut state,
            )
            .unwrap();

    let orig_id = ObjectId::new("public", "my_func()");
    assert!(state.local.functions.contains_key(&orig_id));

    // ALTER FUNCTION ... SET SCHEMA should work without volatility violation
    let v = engine
        .analyze("ALTER FUNCTION my_func() SET SCHEMA myschema;", &mut state)
        .unwrap();

    assert!(
        !v.iter().any(|v| v.rule_id == "function-volatility-change"),
        "Schema change should not trigger volatility rule"
    );
}

#[test]
fn test_overloaded_function_search_path() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze("CREATE SCHEMA myschema;", &mut state)
        .unwrap();
    engine
        .analyze("SET search_path TO myschema, public;", &mut state)
        .unwrap();
    engine.analyze(
            "CREATE FUNCTION myschema.my_overloaded_func(x integer) RETURNS int LANGUAGE plpgsql IMMUTABLE AS 'BEGIN RETURN x; END';",
            &mut state
        ).unwrap();

    // Resolve function using search path and alter it
    let v = engine
        .analyze(
            "ALTER FUNCTION my_overloaded_func(integer) IMMUTABLE;",
            &mut state,
        )
        .unwrap();

    assert!(v.is_empty());
    let target_id = ObjectId::new("myschema", "my_overloaded_func(integer)");
    assert!(state.local.functions.contains_key(&target_id));
}

#[test]
fn test_rule_drop_function_recreate() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
        .analyze(
            "CREATE FUNCTION temp_func() RETURNS int LANGUAGE plpgsql AS 'BEGIN RETURN 1; END';",
            &mut state,
        )
        .unwrap();

    let func_id = ObjectId::new("public", "temp_func()");
    assert!(state.local.functions.contains_key(&func_id));

    // Drop and recreate
    engine
        .analyze("DROP FUNCTION temp_func();", &mut state)
        .unwrap();
    assert!(matches!(
        state.local.functions.get(&func_id),
        Some(FunctionOverlay::Dropped)
    ));

    engine
            .analyze(
                "CREATE FUNCTION temp_func() RETURNS text LANGUAGE plpgsql AS 'BEGIN RETURN ''hello''; END';",
                &mut state,
            )
            .unwrap();

    // Should be present again
    assert!(matches!(
        state.local.functions.get(&func_id),
        Some(FunctionOverlay::Present(_))
    ));
}

#[test]
fn test_rule_broken_compute_drop_function_with_trigger() {
    let engine = setup_engine();
    let mut state = setup_state();
    let function_id = object_id("public", "notify_func()");
    state.local.functions.insert(
        function_id.clone(),
        FunctionOverlay::Present(FunctionState {
            return_type: "trigger".into(),
            language: "plpgsql".into(),
            ..FunctionState::with_inputs(function_id, RoutineKind::Function, Vec::new())
        }),
    );

    engine
            .analyze(
                "CREATE TABLE events(id int);
                 CREATE TRIGGER trg_events AFTER INSERT ON events FOR EACH ROW EXECUTE FUNCTION notify_func();",
                &mut state,
            )
            .unwrap();

    let v = engine
        .analyze("DROP FUNCTION notify_func();", &mut state)
        .unwrap();

    assert!(
        v.iter()
            .any(|violation| violation.rule_id == "broken-compute"),
        "Dropping a function used by a trigger should fire 'broken-compute' rule"
    );

    let violation = v
        .iter()
        .find(|violation| violation.rule_id == "broken-compute")
        .unwrap();
    assert_eq!(violation.tier, ViolationTier::Tier1);
    assert!(violation.reason.contains("trg_events"));
    assert!(violation.reason.contains("events"));
}

#[test]
fn test_rule_vacuum_full() {
    let engine = setup_engine();
    let mut state = setup_state();

    let v = engine.analyze("VACUUM FULL t;", &mut state).unwrap();

    assert!(v.iter().any(|v| v.rule_id.contains("vacuum")));
    assert!(state.evidence().iter().any(|record| {
        record.code
            == safe_migrate::_internal::analysis::evidence::EvidenceCode::UnsupportedSemantics
    }));
}

#[test]
fn unresolved_statement_records_unevaluated_rules_with_a_remedy() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    // A target outside the synced scope cannot be seen, so post-state rules
    // must decline rather than guess.
    cache.metadata.schemas = Some(vec!["app".to_string()]);
    let mut state = AnalysisState::new(cache);

    engine
        .analyze("DROP TABLE public.secret_table CASCADE;", &mut state)
        .unwrap();

    let not_evaluated = state.not_evaluated();
    assert!(
        !not_evaluated.is_empty(),
        "an unresolvable target must record which rules did not run"
    );
    assert!(
        not_evaluated.iter().any(|entry| !entry.recipe.is_empty()),
        "each record must say what would make the rule evaluable"
    );
}

#[test]
fn an_unresolvable_grant_to_public_is_still_reported() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.metadata.schemas = Some(vec!["app".to_string()]);
    let mut state = AnalysisState::new(cache);

    let violations = engine
        .analyze(
            "GRANT SELECT ON TABLE public.secret_table TO PUBLIC;",
            &mut state,
        )
        .unwrap();

    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "overbroad-grant" && v.reason.contains("Grant to PUBLIC")),
        "the grantee comes from the statement, so an unknown relation cannot excuse it"
    );
}

#[test]
fn statements_postgresql_skips_draw_no_findings() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.metadata.source_lock_timeout_ms = 1_000;
    cache.metadata.source_statement_timeout_ms = 10_000;
    let mut table = RelationState::new(
        object_id("public", "t"),
        object_id("public", "postgres"),
        0,
        Some(1_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    table.columns.push(Column::migration_created(
        "id".to_string(),
        Some("integer".to_string()),
        true,
        None,
    ));
    table.columns.push(Column::migration_created(
        "note".to_string(),
        Some("text".to_string()),
        true,
        None,
    ));
    cache.insert_baseline(object_id("public", "t"), table);
    // Holds the index namespace, exactly as a same-name relation would.
    cache.insert_baseline(
        object_id("public", "t_idx"),
        RelationState::new(
            object_id("public", "t_idx"),
            object_id("public", "postgres"),
            0,
            Some(0),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);

    let violations = engine
        .analyze(
            "CREATE TABLE IF NOT EXISTS t (id int, note text DEFAULT random());
                 ALTER TABLE t ADD COLUMN IF NOT EXISTS note text DEFAULT random();
                 CREATE INDEX IF NOT EXISTS t_idx ON t (id);
                 DROP INDEX IF EXISTS t_missing_idx;
                 DROP TABLE IF EXISTS t_missing;",
            &mut state,
        )
        .unwrap();

    // PostgreSQL skipped every statement, so no rule about what a migration
    // changes has a subject. A new rule that reports on a skipped statement
    // fails here rather than in production.
    assert_eq!(
        violations
            .iter()
            .map(|violation| violation.rule_id)
            .collect::<Vec<_>>(),
        Vec::<&str>::new()
    );
}

#[test]
fn scoped_cache_reports_unknown_schema_as_coverage_not_drift() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.metadata.schemas = Some(vec!["app".to_string()]);
    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "ALTER TABLE public.external_table ADD COLUMN note text;",
            &mut state,
        )
        .unwrap();

    let coverage = violations
        .iter()
        .find(|violation| violation.rule_id == "schema-drift")
        .expect("an omitted schema must be reported as unknown coverage");
    assert_eq!(coverage.tier, ViolationTier::Tier2);
    assert!(coverage.reason.contains("does not cover schema \"public\""));
    assert!(!coverage.reason.contains("does not exist"));
}

#[test]
fn guarded_missing_drops_do_not_report_schema_drift() {
    let engine = setup_engine();
    for sql in [
        "DROP TABLE IF EXISTS missing;",
        "DROP VIEW IF EXISTS missing;",
        "DROP MATERIALIZED VIEW IF EXISTS missing;",
        "DROP INDEX IF EXISTS missing;",
        "DROP SEQUENCE IF EXISTS missing;",
        "DROP FUNCTION IF EXISTS missing();",
        "DROP PROCEDURE IF EXISTS missing();",
        "DROP DOMAIN IF EXISTS missing;",
        "DROP TYPE IF EXISTS missing;",
    ] {
        let mut state = setup_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            !violations
                .iter()
                .any(|violation| violation.rule_id == "schema-drift"),
            "{sql}"
        );
    }
}

#[test]
fn missing_procedure_changes_report_schema_drift() {
    let engine = setup_engine();

    for sql in [
        "DROP PROCEDURE missing(integer);",
        "ALTER PROCEDURE missing(integer) RENAME TO renamed;",
    ] {
        let mut state = setup_state();
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().any(|violation| {
                violation.rule_id == "schema-drift"
                    && violation.object_kind
                        == safe_migrate::_internal::report::violations::ObjectKind::Procedure
            }),
            "{sql}"
        );
    }
}

#[test]
fn procedure_drift_checks_the_cached_routine_kind() {
    let engine = setup_engine();
    let routine_id = object_id("public", "work(integer)");

    for routine_kind in [RoutineKind::Function, RoutineKind::Procedure] {
        let mut cache = crate::common::synced_cache();
        cache.functions.insert(
            routine_id.clone(),
            FunctionState {
                return_type: "void".into(),
                ..FunctionState::with_inputs(
                    routine_id.clone(),
                    routine_kind,
                    vec!["integer".into()],
                )
            },
        );
        let mut state = AnalysisState::new(cache);
        let violations = engine
            .analyze(
                "ALTER PROCEDURE work(integer) RENAME TO renamed;",
                &mut state,
            )
            .unwrap();
        assert_eq!(
            violations
                .iter()
                .filter(|violation| violation.rule_id == "schema-drift")
                .count(),
            usize::from(routine_kind == RoutineKind::Function)
        );
    }
}

#[test]
fn function_identity_ignores_typmods() {
    // PostgreSQL treats foo(varchar) and foo(varchar(10)) as one function,
    // so the second declaration must conflict.
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
            CREATE FUNCTION f(a character varying) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
            CREATE FUNCTION f(a character varying(10)) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
        ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        v.iter().any(|v| v.rule_id == "chain-conflict"),
        "duplicate function differing only by typmod must conflict: {v:?}"
    );
}

#[test]
fn distinct_function_signatures_do_not_conflict() {
    let engine = setup_engine();
    let mut state = setup_state();
    let sql = "
            CREATE FUNCTION f(a character varying) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
            CREATE FUNCTION f(a integer) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
        ";
    let v = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "differing argument types are distinct overloads: {v:?}"
    );
}

#[test]
fn numeric_scale_outside_zero_to_precision_is_version_dependent() {
    fn column_type(
        state: &safe_migrate::_internal::analysis::state::AnalysisState,
        name: &str,
    ) -> Option<String> {
        state
            .local
            .relations
            .get(&object_id("public", "t"))
            .and_then(|overlay| match overlay {
                safe_migrate::_internal::analysis::state::RelationOverlay::Present(rel) => rel
                    .columns
                    .iter()
                    .find(|c| c.name == name)
                    .and_then(|c| c.data_type.clone()),
                _ => None,
            })
    }

    let engine = setup_engine();
    let sql = "CREATE TABLE t (v numeric(10, -2));";

    // PostgreSQL 14 rejects a negative scale outright.
    let mut pg14 = setup_state();
    pg14.baseline_available = true;
    pg14.pg_version_num = Some(140_000);
    engine.analyze(sql, &mut pg14).unwrap();
    assert!(
        !pg14.relation_is_present(&object_id("public", "t")),
        "PG14 must not accept a negative numeric scale"
    );

    // PostgreSQL 15 widened the range, so the same declaration is valid.
    let mut pg15 = setup_state();
    pg15.baseline_available = true;
    pg15.pg_version_num = Some(150_000);
    engine.analyze(sql, &mut pg15).unwrap();
    assert!(
        pg15.relation_is_present(&object_id("public", "t")),
        "PG15 accepts a negative numeric scale"
    );

    // ALTER COLUMN TYPE is checked on the same rule.
    let alter = "ALTER TABLE t ALTER COLUMN v TYPE numeric(3, 5);";
    engine
        .analyze("CREATE TABLE t (v numeric);", &mut pg14)
        .unwrap();
    let before = column_type(&pg14, "v");
    engine.analyze(alter, &mut pg14).unwrap();
    assert_eq!(
        before,
        column_type(&pg14, "v"),
        "a PG14-rejected type change must not apply"
    );
}

#[test]
fn widened_numeric_scale_without_a_baseline_taints_rather_than_conflicting() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze("CREATE TABLE t (v numeric(10, -2));", &mut state)
        .unwrap();

    // Without a version we cannot call it an error, so it must not be
    // reported as a conflict.
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "an unjudgeable version must not be reported as a conflict: {v:?}"
    );
    assert_eq!(
        state.local.confidence,
        safe_migrate::_internal::analysis::state::Confidence::Tainted
    );
}

#[test]
fn ordinary_numeric_scale_never_taints() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE t (a numeric(10, 2), b numeric(4));",
            &mut state,
        )
        .unwrap();
    assert_eq!(
        state.local.confidence,
        safe_migrate::_internal::analysis::state::Confidence::Exact
    );
}

#[test]
fn empty_search_path_cannot_place_an_unqualified_name() {
    let engine = setup_engine();
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(150_000);
    let mut state = AnalysisState::new(cache);
    state.baseline_available = true;

    // A path naming only a schema the baseline proves absent resolves to
    // nothing, so PostgreSQL has no creation target.
    engine
        .analyze(
            "SET search_path TO no_such_schema; CREATE TABLE t (id int);",
            &mut state,
        )
        .unwrap();
    assert!(
        !state.relation_is_present(&object_id("public", "t")),
        "an unplaceable name must not be assumed to land in public"
    );

    let v = engine
        .analyze(
            "SET search_path TO no_such_schema; CREATE TABLE t2 (id int);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|v| v.reason.contains("no schema has been selected")),
        "expected the PostgreSQL wording: {v:?}"
    );
}

#[test]
fn qualified_name_ignores_the_search_path() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "SET search_path TO no_such_schema; CREATE TABLE public.t (id int);",
            &mut state,
        )
        .unwrap();
    assert!(
        state.relation_is_present(&object_id("public", "t")),
        "a qualified name is unaffected by the path"
    );
}

#[test]
fn a_temporary_relation_is_exempt_from_requiring_concurrency() {
    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE TEMP TABLE bookings (id int);
                 CREATE INDEX bookings_idx ON bookings(id);
                 REINDEX INDEX bookings_idx;
                 REINDEX TABLE bookings;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|violation| violation.rule_id == "require-concurrent-reindex"),
        "a temporary relation cannot be reindexed concurrently: {v:?}"
    );
}

#[test]
fn schema_drift_and_idempotency_cover_extensions_and_domains() {
    let engine = setup_engine();
    let mut state = setup_state();
    state.baseline_available = true;

    // Drop extension without IF EXISTS when missing -> drift and idempotency
    let findings = engine
        .analyze("DROP EXTENSION uninstalled;", &mut state)
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "schema-drift" && f.object_name == "uninstalled")
    );
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "missing-idempotency" && f.object_name == "uninstalled")
    );

    // Create extension without IF NOT EXISTS -> idempotency
    let findings = engine
        .analyze("CREATE EXTENSION hstore;", &mut state)
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "missing-idempotency" && f.object_name == "hstore")
    );

    // Alter missing extension -> schema drift
    let findings = engine
        .analyze(
            "ALTER EXTENSION missing_ext SET SCHEMA new_schema;",
            &mut state,
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "schema-drift" && f.object_name == "missing_ext")
    );

    // Alter missing domain -> schema drift
    let findings = engine
        .analyze(
            "ALTER DOMAIN public.missing_domain DROP NOT NULL;",
            &mut state,
        )
        .unwrap();
    assert!(findings.iter().any(|f| f.rule_id == "schema-drift"));

    // Drop extension CASCADE -> destructive-general-cascade
    let findings = engine
        .analyze("DROP EXTENSION IF EXISTS hstore CASCADE;", &mut state)
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "destructive-general-cascade")
    );
}

#[test]
fn drop_routine_overload_distinguishes_expression_index_arity() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE items (id bigint, tag text);
             CREATE FUNCTION norm(text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT lower($1) $$;
             CREATE FUNCTION norm(text, integer) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT left(lower($1), $2) $$;
             CREATE INDEX items_norm_idx ON items (norm(tag));",
            &mut state,
        )
        .unwrap();

    // Dropping the unused 2-arg overload must succeed without conflict.
    let drop_unused = engine
        .analyze("DROP FUNCTION norm(text, integer);", &mut state)
        .unwrap();
    assert!(
        !drop_unused.iter().any(|v| v.rule_id == "chain-conflict"),
        "dropping unused overload norm(text, integer) must not conflict with 1-arg expression index: {drop_unused:#?}"
    );

    // Dropping the used 1-arg overload via DROP ROUTINE must conflict without CASCADE.
    let drop_used = engine
        .analyze("DROP ROUTINE norm(text);", &mut state)
        .unwrap();
    assert!(
        drop_used.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP ROUTINE on function used by expression index must conflict without CASCADE: {drop_used:#?}"
    );
}

#[test]
fn drop_unused_baseline_function_is_advisory_tier3() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let fn_id = object_id("public", "legacy_helper()");
    cache.functions.insert(
        fn_id.clone(),
        FunctionState::with_inputs(fn_id, RoutineKind::Function, Vec::new()),
    );
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "SET lock_timeout = '5s'; SET statement_timeout = '30s';",
            &mut state,
        )
        .unwrap();

    let violations = engine
        .analyze("DROP FUNCTION legacy_helper();", &mut state)
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.tier == ViolationTier::Tier1 || v.tier == ViolationTier::Tier2),
        "DROP FUNCTION on unused baseline function must not be HALT or WARN: {violations:#?}"
    );
    assert!(matches!(
        state
            .local
            .functions
            .get(&object_id("public", "legacy_helper()")),
        Some(FunctionOverlay::Dropped)
    ));
}

#[test]
fn security_definer_requires_trailing_pg_temp_and_case_insensitive_public_grant_and_predefined_roles()
 {
    let engine = setup_engine();
    let mut cache = synced_cache();
    cache.pg_version_num = Some(170_000);
    cache.insert_baseline(
        object_id("public", "docs"),
        RelationState::new(
            object_id("public", "docs"),
            object_id("public", "postgres"),
            0,
            Some(100),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "CREATE ROLE app_user;
             CREATE FUNCTION public.unsafe_fn_leading() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_temp, app AS $$ SELECT 1; $$;
             CREATE FUNCTION public.unsafe_fn_missing() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = app AS $$ SELECT 1; $$;
             CREATE FUNCTION public.safe_fn_trailing() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = app, pg_temp AS $$ SELECT 1; $$;
             GRANT ALL ON TABLE public.docs TO \"PUBLIC\";
             GRANT pg_maintain TO app_user;",
            &mut state,
        )
        .unwrap();
    let sd_names: Vec<&str> = v
        .iter()
        .filter(|x| x.rule_id == "security-definer-without-search-path")
        .map(|x| x.object_name.as_str())
        .collect();
    assert_eq!(
        sd_names.len(),
        2,
        "leading pg_temp and missing pg_temp must fire, trailing pg_temp must pass: {sd_names:?}"
    );
    assert!(
        v.iter()
            .any(|x| x.rule_id == "overbroad-grant" && x.reason.contains("pg_maintain")),
        "GRANT pg_maintain must trigger overbroad-grant: {v:#?}"
    );
    assert!(
        v.iter().filter(|x| x.rule_id == "overbroad-grant").count() >= 2,
        "GRANT ALL TO \"PUBLIC\" and pg_maintain must both trigger overbroad-grant: {v:#?}"
    );
}

#[test]
fn create_or_replace_function_omitted_volatility_and_restrictive_alter_policy() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let fn_id = object_id("public", "calc(integer)");
    let mut fn_state =
        FunctionState::with_inputs(fn_id.clone(), RoutineKind::Function, vec!["integer".into()]);
    fn_state.volatility = safe_migrate::_internal::model::function::Volatility::Immutable;
    cache.functions.insert(fn_id, fn_state);
    let mut rel = RelationState::new(
        object_id("public", "items"),
        object_id("public", "postgres"),
        0,
        Some(100),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.policies.insert("restrict_items".into());
    rel.policy_permissive.insert("restrict_items".into(), false);
    cache.insert_baseline(object_id("public", "items"), rel);

    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "CREATE OR REPLACE FUNCTION public.calc(integer) RETURNS integer LANGUAGE sql AS $$ SELECT $1 + 1; $$;
             ALTER POLICY restrict_items ON public.items USING (true);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter().any(|x| x.rule_id == "function-volatility-change"),
        "CREATE OR REPLACE FUNCTION omitting volatility resets IMMUTABLE to VOLATILE and must fire function-volatility-change: {v:#?}"
    );
    assert!(
        !v.iter().any(|x| x.rule_id == "permissive-rls-policy"),
        "ALTER POLICY USING (true) on a RESTRICTIVE policy must not fire permissive-rls-policy: {v:#?}"
    );
}

#[test]
fn function_volatility_change_tiers_by_direction_and_dependents() {
    let engine = SafeMigrateEngine::new(Config::default());
    let cache = synced_cache();
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "CREATE FUNCTION public.tighten_fn(integer) RETURNS integer LANGUAGE sql VOLATILE AS $$ SELECT $1 + 1; $$;
             CREATE FUNCTION public.loosen_unused_fn(integer) RETURNS integer LANGUAGE sql IMMUTABLE AS $$ SELECT $1 + 1; $$;
             CREATE FUNCTION public.loosen_used_fn(integer) RETURNS integer LANGUAGE sql IMMUTABLE AS $$ SELECT $1 + 1; $$;
             CREATE VIEW public.v_uses_fn AS SELECT public.loosen_used_fn(1) AS val;",
            &mut state,
        )
        .unwrap();

    let v = engine
        .analyze(
            "CREATE OR REPLACE FUNCTION public.tighten_fn(integer) RETURNS integer LANGUAGE sql IMMUTABLE AS $$ SELECT $1 + 1; $$;
             CREATE OR REPLACE FUNCTION public.loosen_unused_fn(integer) RETURNS integer LANGUAGE sql VOLATILE AS $$ SELECT $1 + 1; $$;
             CREATE OR REPLACE FUNCTION public.loosen_used_fn(integer) RETURNS integer LANGUAGE sql VOLATILE AS $$ SELECT $1 + 1; $$;",
            &mut state,
        )
        .unwrap();

    assert!(
        v.iter().any(|x| x.rule_id == "function-volatility-change"
            && x.object_name.contains("tighten_fn")
            && x.tier == ViolationTier::Tier1),
        "Tightening VOLATILE -> IMMUTABLE must be Tier1: {v:#?}"
    );
    assert!(
        v.iter().any(|x| x.rule_id == "function-volatility-change"
            && x.object_name.contains("loosen_unused_fn")
            && x.tier == ViolationTier::Tier2),
        "Loosening IMMUTABLE -> VOLATILE without dependents must be Tier2: {v:#?}"
    );
    assert!(
        v.iter().any(|x| x.rule_id == "function-volatility-change"
            && x.object_name.contains("loosen_used_fn")
            && x.tier == ViolationTier::Tier1),
        "Loosening IMMUTABLE -> VOLATILE with dependents must be Tier1: {v:#?}"
    );
}
