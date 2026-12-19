use super::*;

#[test]
fn drop_trigger_if_exists_is_a_no_op_when_missing() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
            .analyze(
                "CREATE TABLE t (id int); DROP TRIGGER IF EXISTS missing ON t; ALTER TABLE t ADD COLUMN later int;",
                &mut state,
            )
            .unwrap();

    assert!(
        !violations
            .iter()
            .any(|violation| violation.rule_id == "chain-conflict")
    );
    let Some(RelationOverlay::Present(table)) = state.get_relation(&object_id("public", "t"))
    else {
        panic!("table should remain present");
    };
    assert!(table.has_column("later"));
}

#[test]
fn test_topology_trigger_and_policy() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE t(id int); CREATE POLICY p ON t FOR SELECT USING(true); CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$; CREATE TRIGGER tr BEFORE INSERT ON t EXECUTE FUNCTION f();",
                &mut state,
            )
            .unwrap();

    assert_eq!(
        state.local.confidence,
        Confidence::Tainted,
        "policy expressions are retained for rule evaluation but are not modeled in relation state"
    );

    if let Some(RelationOverlay::Present(r)) = state.get_relation(&object_id("public", "t")) {
        assert!(r.policies.contains("p"));
        assert!(r.triggers.contains("tr"));
    }

    engine
        .analyze("DROP POLICY p ON t; DROP TRIGGER tr ON t;", &mut state)
        .unwrap();

    if let Some(RelationOverlay::Present(r)) = state.get_relation(&object_id("public", "t")) {
        assert!(!r.policies.contains("p"));
        assert!(!r.triggers.contains("tr"));
    }
}

#[test]
fn rename_trigger_updates_identity_and_rolls_back() {
    let engine = setup_engine();
    let mut state = setup_state();

    engine
            .analyze(
                "CREATE TABLE t(id int);
                 CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
                 CREATE TRIGGER old_trigger BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f();
                 BEGIN;
                 ALTER TRIGGER old_trigger ON t RENAME TO new_trigger;",
                &mut state,
            )
            .unwrap();

    let RelationOverlay::Present(relation) = state.get_relation(&object_id("public", "t")).unwrap()
    else {
        panic!("table missing");
    };
    assert!(!relation.triggers.contains("old_trigger"));
    assert!(relation.triggers.contains("new_trigger"));
    assert!(state.local.triggers.values().any(|overlay| matches!(overlay,
            safe_migrate::_internal::model::trigger::TriggerOverlay::Present(trigger) if trigger.name == "new_trigger"
        )));

    engine.analyze("ROLLBACK;", &mut state).unwrap();
    let RelationOverlay::Present(relation) = state.get_relation(&object_id("public", "t")).unwrap()
    else {
        panic!("table missing");
    };
    assert!(relation.triggers.contains("old_trigger"));
    assert!(!relation.triggers.contains("new_trigger"));
}

#[test]
fn rename_trigger_rejects_an_existing_target() {
    let engine = setup_engine();
    let mut state = setup_state();

    let violations = engine
            .analyze(
                "CREATE TABLE t(id int);
                 CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
                 CREATE TRIGGER first_trigger BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f();
                 CREATE TRIGGER second_trigger BEFORE UPDATE ON t FOR EACH ROW EXECUTE FUNCTION f();
                 ALTER TRIGGER first_trigger ON t RENAME TO second_trigger;",
                &mut state,
            )
            .unwrap();

    assert!(violations.iter().any(|violation| {
        violation.rule_id == "chain-conflict" && violation.reason.contains("second_trigger")
    }));
}

#[test]
fn test_state_hydrates_and_disables_trigger() {
    use safe_migrate::_internal::db::cache::TriggerCache;
    use safe_migrate::_internal::model::trigger::{TriggerEnableMode, TriggerOverlay};

    let engine = setup_engine();
    let mut cache = cache_with_table("public", "test_table", None);
    cache.triggers.push(TriggerCache {
        trigger_id: object_id("public", "check_trigger"),
        table_id: object_id("public", "test_table"),
        function_id: object_id("public", "check_row()"),
        row_level: true,
        parent_trigger_id: None,
        enabled_mode: TriggerEnableMode::Origin,
        update_of_columns: Vec::new(),
        when_columns: Vec::new(),
    });
    let mut state = crate::_internal::analysis::state::AnalysisState::new(cache);

    engine
        .analyze(
            "ALTER TABLE test_table DISABLE TRIGGER check_trigger;",
            &mut state,
        )
        .unwrap();

    let Some(TriggerOverlay::Present(trigger)) = state
            .local
            .triggers
            .values()
            .find(|overlay| matches!(overlay, TriggerOverlay::Present(trigger) if trigger.name == "check_trigger"))
        else {
            panic!("baseline trigger should be hydrated");
        };
    assert_eq!(trigger.enabled_mode, TriggerEnableMode::Disabled);
}

#[test]
fn same_named_triggers_on_different_tables_remain_independent() {
    use safe_migrate::_internal::model::trigger::{TriggerEnableMode, TriggerOverlay};

    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "
                CREATE TABLE first_table (id integer);
                CREATE TABLE second_table (id integer);
                CREATE FUNCTION audit_trigger() RETURNS trigger
                    LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
                CREATE TRIGGER audit AFTER INSERT ON first_table
                    EXECUTE FUNCTION audit_trigger();
                CREATE TRIGGER audit AFTER INSERT ON second_table
                    EXECUTE FUNCTION audit_trigger();
                ALTER TABLE first_table DISABLE TRIGGER audit;
                ",
            &mut state,
        )
        .unwrap();

    let modes: Vec<_> = state
        .local
        .triggers
        .values()
        .filter_map(|overlay| match overlay {
            TriggerOverlay::Present(trigger) if trigger.name == "audit" => {
                Some((trigger.table_id.name.as_str(), trigger.enabled_mode))
            }
            _ => None,
        })
        .collect();
    assert_eq!(modes.len(), 2);
    assert!(modes.contains(&("first_table", TriggerEnableMode::Disabled)));
    assert!(modes.contains(&("second_table", TriggerEnableMode::Origin)));
}

#[test]
fn alter_rule_modes_validate_catalog_identity_and_rollback() {
    let engine = setup_engine();
    let mut state = setup_state();
    let table_id = object_id("public", "events");
    engine
        .analyze("CREATE TABLE events (id integer);", &mut state)
        .unwrap();
    let Some(RelationOverlay::Present(relation)) = state.local.relations.get_mut(&table_id) else {
        panic!("created relation missing from state")
    };
    relation.rules.insert(
        "rewrite_rule".to_string(),
        safe_migrate::_internal::model::relation::RuleEnableMode::Origin,
    );

    let findings = engine
        .analyze(
            "ALTER TABLE events ENABLE REPLICA RULE rewrite_rule;
                 ALTER TABLE events ENABLE ALWAYS RULE rewrite_rule;
                 BEGIN;
                 ALTER TABLE events DISABLE RULE rewrite_rule;
                 ROLLBACK;",
            &mut state,
        )
        .unwrap();
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule_id == "chain-conflict"),
        "valid rule mode changes unexpectedly conflicted: {findings:?}"
    );
    let Some(RelationOverlay::Present(relation)) = state.local.relations.get(&table_id) else {
        panic!("relation missing after rule mode rollback")
    };
    assert_eq!(
        relation.rules.get("rewrite_rule"),
        Some(&safe_migrate::_internal::model::relation::RuleEnableMode::Always)
    );

    let findings = engine
        .analyze("ALTER TABLE events ENABLE RULE missing_rule;", &mut state)
        .unwrap();
    assert!(findings.iter().any(|finding| {
        finding.rule_id == "chain-conflict"
            && finding
                .reason
                .contains("rule 'missing_rule' does not exist")
    }));
}

#[test]
fn rls_policy_and_rewrite_rule_lifecycle_and_validation() {
    let engine = setup_engine();
    let mut state = setup_state();
    state.local.roles_known = true;
    state.local.roles.insert(
        ObjectId::new("", "app_reader"),
        safe_migrate::_internal::model::role::RoleOverlay::Present(
            safe_migrate::_internal::model::role::RoleState {
                id: ObjectId::new("", "app_reader"),
                can_login: true,
                is_superuser: false,
                inherits: true,
                member_of: Vec::new(),
                can_administer_membership: Vec::new(),
                can_inherit_from: Vec::new(),
                can_set_role_to: Vec::new(),
            },
        ),
    );

    let ok = engine
        .analyze(
            "CREATE TABLE docs (id int, owner_id int);
             CREATE POLICY p_read ON docs FOR SELECT TO app_reader USING (owner_id > 0);
             ALTER POLICY p_read ON docs RENAME TO p_read_v2;
             ALTER POLICY p_read_v2 ON docs TO PUBLIC USING (id > 0);
             CREATE RULE r_ins AS ON INSERT TO docs DO ALSO NOTHING;
             ALTER RULE r_ins ON docs RENAME TO r_ins_v2;
             ALTER TABLE docs DISABLE RULE r_ins_v2;
             DROP RULE r_ins_v2 ON docs;",
            &mut state,
        )
        .unwrap();
    assert!(
        !ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected valid RLS policy and rule lifecycle to succeed: {ok:?}"
    );

    // SELECT policy with WITH CHECK must be rejected
    let bad_select_policy = engine
        .analyze(
            "CREATE POLICY bad_sel ON docs FOR SELECT WITH CHECK (id > 0);",
            &mut state,
        )
        .unwrap();
    assert!(
        bad_select_policy
            .iter()
            .any(|v| v.rule_id == "chain-conflict"),
        "expected SELECT policy with WITH CHECK to conflict: {bad_select_policy:?}"
    );

    // INSERT policy with USING must be rejected
    let bad_insert_policy = engine
        .analyze(
            "CREATE POLICY bad_ins ON docs FOR INSERT USING (id > 0);",
            &mut state,
        )
        .unwrap();
    assert!(
        bad_insert_policy
            .iter()
            .any(|v| v.rule_id == "chain-conflict"),
        "expected INSERT policy with USING to conflict: {bad_insert_policy:?}"
    );

    // Policy referencing non-existent column must be rejected
    let bad_col_policy = engine
        .analyze(
            "CREATE POLICY bad_col ON docs FOR SELECT USING (nonexistent_col > 0);",
            &mut state,
        )
        .unwrap();
    assert!(
        bad_col_policy.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected policy referencing missing column to conflict: {bad_col_policy:?}"
    );
}

#[test]
fn trigger_column_validation_or_replace_and_extension_dependency() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE large_events (id integer NOT NULL, payload text);",
            &mut state,
        )
        .unwrap();

    let trig_ok = engine
        .analyze(
            "CREATE FUNCTION tr_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
             CREATE TRIGGER tr_upd BEFORE UPDATE OF payload ON large_events FOR EACH ROW WHEN (NEW.id > 0) EXECUTE FUNCTION tr_fn();
             CREATE OR REPLACE TRIGGER tr_upd BEFORE UPDATE OF id, payload ON large_events FOR EACH ROW EXECUTE FUNCTION tr_fn();
             CREATE EXTENSION pg_trgm;
             ALTER TRIGGER tr_upd ON large_events DEPENDS ON EXTENSION pg_trgm;
             ALTER TRIGGER tr_upd ON large_events NO DEPENDS ON EXTENSION pg_trgm;",
            &mut state,
        )
        .unwrap();
    assert!(
        !trig_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected trigger lifecycle to succeed: {trig_ok:?}"
    );

    let trig_bad_col = engine
        .analyze(
            "CREATE TRIGGER tr_bad BEFORE UPDATE OF missing_col ON large_events FOR EACH ROW EXECUTE FUNCTION tr_fn();",
            &mut state,
        )
        .unwrap();
    assert!(
        trig_bad_col.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected trigger UPDATE OF missing_col to conflict: {trig_bad_col:?}"
    );
}

#[test]
fn event_trigger_and_access_method_handler_validation() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE FUNCTION tr_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;",
            &mut state,
        )
        .unwrap();

    let evt_ok = engine
        .analyze(
            "CREATE FUNCTION evt_fn() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN END; $$;
             CREATE EVENT TRIGGER evt_ddl ON ddl_command_end EXECUTE FUNCTION evt_fn();
             ALTER EVENT TRIGGER evt_ddl DISABLE;
             ALTER EVENT TRIGGER evt_ddl RENAME TO evt_ddl_v2;
             DROP EVENT TRIGGER evt_ddl_v2;",
            &mut state,
        )
        .unwrap();
    assert!(
        !evt_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected event trigger lifecycle to succeed: {evt_ok:?}"
    );

    let evt_bad_ret = engine
        .analyze(
            "CREATE EVENT TRIGGER evt_bad ON ddl_command_start EXECUTE FUNCTION tr_fn();",
            &mut state,
        )
        .unwrap();
    assert!(
        evt_bad_ret.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected event trigger with non-event_trigger function to conflict: {evt_bad_ret:?}"
    );

    let am_ok = engine
        .analyze(
            "CREATE FUNCTION custom_idx_handler(internal) RETURNS index_am_handler LANGUAGE internal AS 'bthandler';
             CREATE ACCESS METHOD custom_btree TYPE INDEX HANDLER custom_idx_handler;
             DROP ACCESS METHOD custom_btree;",
            &mut state,
        )
        .unwrap();
    assert!(
        !am_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected access method lifecycle to succeed: {am_ok:?}"
    );

    let am_bad = engine
        .analyze(
            "CREATE ACCESS METHOD bad_am TYPE TABLE HANDLER custom_idx_handler;",
            &mut state,
        )
        .unwrap();
    assert!(
        am_bad.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected table AM with index_am_handler to conflict: {am_bad:?}"
    );
}

#[test]
fn tablespace_cluster_and_alter_system_rewrite_and_transaction_guards() {
    let engine = setup_engine();
    let mut state = setup_state();
    engine
        .analyze(
            "CREATE TABLE large_events (id integer NOT NULL, payload text);",
            &mut state,
        )
        .unwrap();
    if let Some(RelationOverlay::Present(rel)) = state
        .local
        .relations
        .get_mut(&object_id("public", "large_events"))
    {
        rel.estimated_rows = Some(500_000);
    }

    let ts_violations = engine
        .analyze(
            "ALTER TABLE large_events SET TABLESPACE fast_ssd;",
            &mut state,
        )
        .unwrap();
    assert!(
        ts_violations
            .iter()
            .any(|v| v.rule_id == "table-rewrite-access-method"
                && v.tier == safe_migrate::_internal::report::violations::ViolationTier::Tier1),
        "expected SET TABLESPACE on 500k-row table to emit Tier1 table-rewrite-access-method: {ts_violations:?}"
    );

    let cluster_no_idx = engine.analyze("CLUSTER large_events;", &mut state).unwrap();
    assert!(
        cluster_no_idx.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected CLUSTER on table without cluster_index to conflict: {cluster_no_idx:?}"
    );

    let cluster_ok = engine
        .analyze(
            "CREATE INDEX CONCURRENTLY large_events_id_idx ON large_events (id);
             CLUSTER large_events USING large_events_id_idx;",
            &mut state,
        )
        .unwrap();
    assert!(
        !cluster_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected CLUSTER USING valid index to succeed: {cluster_ok:?}"
    );
    assert!(
        cluster_ok.iter().any(|v| v.rule_id == "vacuum-full"
            && v.tier == safe_migrate::_internal::report::violations::ViolationTier::Tier1),
        "expected CLUSTER on 500k-row table to emit Tier1 vacuum-full rewrite finding: {cluster_ok:?}"
    );

    let ts_in_tx = engine
        .analyze(
            "BEGIN; CREATE TABLESPACE fast_ts LOCATION '/data/fast'; COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        ts_in_tx.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected CREATE TABLESPACE inside transaction to conflict: {ts_in_tx:?}"
    );

    let sys_in_tx = engine
        .analyze(
            "BEGIN; ALTER SYSTEM SET work_mem = '64MB'; COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        sys_in_tx.iter().any(|v| v.rule_id == "chain-conflict"),
        "expected ALTER SYSTEM inside transaction to conflict: {sys_in_tx:?}"
    );

    let parse = squawk_syntax::SourceFile::parse(
        "ALTER SYSTEM SET work_mem = '64MB'; ALTER SYSTEM RESET ALL;",
    );
    assert!(
        parse.errors().is_empty(),
        "parse errors: {:?}",
        parse.errors()
    );
    let extracted: Vec<_> = parse
        .tree()
        .stmts()
        .flat_map(|stmt| safe_migrate::_internal::ast::visitor::AstVisitor::extract(&stmt))
        .collect();
    assert!(
        matches!(
            extracted.first(),
            Some(safe_migrate::_internal::analysis::facts::StatementFact::AlterSystem(f))
                if matches!(
                    &f.action,
                    safe_migrate::_internal::analysis::facts::AlterRoleConfigActionFact::Set {
                        param,
                        value: Some(v),
                        from_current: false,
                    } if param == "work_mem" && v == "64MB"
                )
        ),
        "expected ALTER SYSTEM SET to extract param and value: {extracted:?}"
    );
    assert!(
        matches!(
            extracted.get(1),
            Some(safe_migrate::_internal::analysis::facts::StatementFact::AlterSystem(f))
                if matches!(
                    &f.action,
                    safe_migrate::_internal::analysis::facts::AlterRoleConfigActionFact::Reset {
                        param: None,
                    }
                )
        ),
        "expected ALTER SYSTEM RESET ALL to extract Reset(None): {extracted:?}"
    );

    let mut clean_state = setup_state();
    let sys_ok = engine
        .analyze("ALTER SYSTEM SET work_mem = '64MB';", &mut clean_state)
        .unwrap();
    assert!(
        !sys_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER SYSTEM outside transaction must not conflict: {sys_ok:?}"
    );
    assert_eq!(
        clean_state.confidence(),
        &safe_migrate::_internal::analysis::state::Confidence::Tainted,
        "ALTER SYSTEM must taint unmodeled cluster state"
    );
    assert!(
        clean_state.evidence().iter().any(|e| {
            e.code == safe_migrate::_internal::analysis::evidence::EvidenceCode::UnmodeledState
        }),
        "ALTER SYSTEM must record UnmodeledState evidence: {:?}",
        clean_state.evidence()
    );
}

#[test]
fn create_trigger_enforces_relation_kind_timing_and_level_matrix() {
    let engine = setup_engine();

    let mut state1 = setup_state();
    let v_instead_table = engine
        .analyze(
            "CREATE TABLE t (id int);
             CREATE FUNCTION trg_noop() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END;';
             CREATE TRIGGER tr_bad INSTEAD OF INSERT ON t FOR EACH ROW EXECUTE FUNCTION trg_noop();",
            &mut state1,
        )
        .unwrap();
    assert!(
        v_instead_table
            .iter()
            .any(|v| v.rule_id == "chain-conflict"),
        "INSTEAD OF trigger on a table must conflict: {v_instead_table:?}"
    );

    let mut state2 = setup_state();
    let v_before_view = engine
        .analyze(
            "CREATE TABLE t (id int);
             CREATE VIEW v AS SELECT id FROM t;
             CREATE FUNCTION trg_noop() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END;';
             CREATE TRIGGER tr_bad BEFORE INSERT ON v FOR EACH ROW EXECUTE FUNCTION trg_noop();",
            &mut state2,
        )
        .unwrap();
    assert!(
        v_before_view.iter().any(|v| v.rule_id == "chain-conflict"),
        "row-level BEFORE trigger on a view must conflict: {v_before_view:?}"
    );
}

#[test]
fn dml_after_trigger_or_policy_in_transaction_flags_access_exclusive_hold() {
    let engine = setup_engine();
    let mut cache = synced_cache();
    let uid = object_id("public", "users");
    let mut rel = RelationState::new(
        uid.clone(),
        object_id("public", "postgres"),
        0,
        Some(250_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.apply_column_action(
        &safe_migrate::_internal::model::relation::ColumnAction::Add {
            name: "id".to_string(),
            data_type: Some("bigint".to_string()),
            not_null: true,
            default: None,
        },
    );
    rel.triggers.insert("trg_touch".to_string());
    cache.insert_baseline(uid, rel);
    let mut state = AnalysisState::new(cache);

    let v = engine
        .analyze(
            "CREATE FUNCTION trg_noop() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END;';
             CREATE TRIGGER trg_touch BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION trg_noop();
             BEGIN;
             DROP TRIGGER trg_touch ON users;
             UPDATE users SET id = 2 WHERE id = 1;
             COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|viol| viol.rule_id == "dml-after-access-exclusive-lock"),
        "DML in same transaction after DROP TRIGGER on a 250k-row table must trigger dml-after-access-exclusive-lock: {v:?}"
    );
}
