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

#[test]
fn v14_access_method_tablespace_and_event_trigger_lifecycles_and_rollback() {
    use safe_migrate::_internal::db::cache::{
        AccessMethodCache, AccessMethodKind, CAPABILITY_ACCESS_METHODS, CAPABILITY_EVENT_TRIGGERS,
        CAPABILITY_TABLESPACES, EventTriggerCache, TablespaceCache,
    };

    let engine = setup_engine();

    // 1. Access methods: wrong kind rejected; synced custom TABLE AM accepted; unknown rejected when authoritative.
    let mut cache = synced_cache();
    cache.capability_bits |=
        CAPABILITY_ACCESS_METHODS | CAPABILITY_TABLESPACES | CAPABILITY_EVENT_TRIGGERS;
    let mut ams = std::collections::BTreeMap::new();
    for (name, kind) in [
        ("heap", AccessMethodKind::Table),
        ("btree", AccessMethodKind::Index),
        ("hash", AccessMethodKind::Index),
        ("gin", AccessMethodKind::Index),
        ("orioledb", AccessMethodKind::Table),
    ] {
        ams.insert(
            name.to_string(),
            AccessMethodCache {
                name: name.to_string(),
                kind,
                handler: None,
            },
        );
    }
    cache.access_methods = Some(ams);

    let mut tbs = std::collections::BTreeMap::new();
    for name in ["pg_default", "pg_global", "fast_ssd"] {
        tbs.insert(
            name.to_string(),
            TablespaceCache {
                name: name.to_string(),
                owner: Some("postgres".to_string()),
            },
        );
    }
    cache.tablespaces = Some(tbs);
    cache.event_triggers = Some(std::collections::BTreeMap::from([(
        "existing_evt".to_string(),
        EventTriggerCache {
            name: "existing_evt".to_string(),
            event: "ddl_command_start".to_string(),
            function_id: object_id("public", "evt_fn()"),
            owner: Some("postgres".to_string()),
            enabled: 'O',
        },
    )]));

    let mut state = AnalysisState::new(cache);

    // Valid custom synced TABLE AM and custom synced TABLESPACE
    let ok = engine
        .analyze(
            "CREATE TABLE items (id int, tags jsonb) USING orioledb TABLESPACE fast_ssd;
             ALTER TABLE items SET ACCESS METHOD heap;
             ALTER TABLE items SET TABLESPACE pg_default;",
            &mut state,
        )
        .unwrap();
    assert!(
        !ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "synced custom AM and tablespace must succeed: {ok:?}"
    );

    // Unquoted uppercase index AM folds to lowercase and succeeds against authoritative pg_am
    let upper_idx_am = engine
        .analyze(
            "CREATE INDEX idx_gin_upper ON items USING GIN (tags);",
            &mut state,
        )
        .unwrap();
    assert!(
        !upper_idx_am.iter().any(|v| v.rule_id == "chain-conflict"),
        "unquoted USING GIN must fold to lowercase 'gin': {upper_idx_am:?}"
    );

    // Quoted uppercase index AM preserves case and is rejected when only lowercase 'gin' exists
    let quoted_idx_am = engine
        .analyze(
            "CREATE INDEX idx_gin_quoted ON items USING \"GIN\" (tags);",
            &mut state,
        )
        .unwrap();
    assert!(
        quoted_idx_am
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("does not exist")),
        "quoted USING \"GIN\" must be rejected as nonexistent: {quoted_idx_am:?}"
    );

    // Wrong AM kind: CREATE INDEX ... USING heap must conflict
    let wrong_idx_am = engine
        .analyze("CREATE INDEX idx_bad ON items USING heap (id);", &mut state)
        .unwrap();
    assert!(
        wrong_idx_am
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("not of type INDEX")),
        "table access method 'heap' must be rejected for CREATE INDEX: {wrong_idx_am:?}"
    );

    // Wrong AM kind: ALTER TABLE ... SET ACCESS METHOD btree must conflict
    let wrong_tbl_am = engine
        .analyze("ALTER TABLE items SET ACCESS METHOD btree;", &mut state)
        .unwrap();
    assert!(
        wrong_tbl_am.iter().any(|v| v.rule_id == "chain-conflict"),
        "index access method 'btree' must be rejected for ALTER TABLE SET ACCESS METHOD: {wrong_tbl_am:?}"
    );

    // Unknown AM rejected when authoritative
    let unknown_am = engine
        .analyze(
            "CREATE TABLE t_bad (id int) USING nonexistent_am;",
            &mut state,
        )
        .unwrap();
    assert!(
        unknown_am.iter().any(|v| v.rule_id == "chain-conflict"),
        "unknown AM must conflict when access_methods is authoritative: {unknown_am:?}"
    );

    // Unknown tablespace rejected when authoritative
    let unknown_ts = engine
        .analyze(
            "ALTER TABLE items SET TABLESPACE nonexistent_ts;",
            &mut state,
        )
        .unwrap();
    assert!(
        unknown_ts.iter().any(|v| v.rule_id == "chain-conflict"),
        "unknown tablespace must conflict when tablespaces is authoritative: {unknown_ts:?}"
    );

    // Tablespace lifecycle: CREATE, duplicate conflict, RENAME, DROP + rollback
    let ts_life = engine
        .analyze(
            "CREATE TABLESPACE cold_archive LOCATION '/tmp/cold_archive';
             ALTER TABLESPACE cold_archive RENAME TO warm_archive;
             DROP TABLESPACE warm_archive;",
            &mut state,
        )
        .unwrap();
    assert!(
        !ts_life.iter().any(|v| v.rule_id == "chain-conflict"),
        "tablespace create/rename/drop lifecycle must succeed: {ts_life:?}"
    );
    assert!(!state.local.tablespaces.contains_key("warm_archive"));

    // Event trigger lifecycle + DROP FUNCTION dependency + CASCADE + rollback
    let evt_setup = engine
        .analyze(
            "CREATE FUNCTION on_ddl() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END;';
             CREATE EVENT TRIGGER track_ddl ON ddl_command_end EXECUTE FUNCTION on_ddl();
             ALTER EVENT TRIGGER track_ddl DISABLE;
             ALTER EVENT TRIGGER track_ddl RENAME TO track_ddl_v2;",
            &mut state,
        )
        .unwrap();
    assert!(
        !evt_setup.iter().any(|v| v.rule_id == "chain-conflict"),
        "event trigger create/alter/rename must succeed: {evt_setup:?}"
    );
    assert!(state.local.event_triggers.contains_key("track_ddl_v2"));

    // DROP FUNCTION without CASCADE must conflict because track_ddl_v2 depends on on_ddl()
    let drop_blocked = engine
        .analyze("DROP FUNCTION on_ddl();", &mut state)
        .unwrap();
    assert!(
        drop_blocked.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP FUNCTION without CASCADE must conflict when event trigger depends on it: {drop_blocked:?}"
    );

    // Rollback restores event trigger dropped by DROP FUNCTION ... CASCADE
    let cascade_rollback = engine
        .analyze(
            "BEGIN;
             DROP FUNCTION on_ddl() CASCADE;
             ROLLBACK;",
            &mut state,
        )
        .unwrap();
    assert!(
        !cascade_rollback
            .iter()
            .any(|v| v.rule_id == "chain-conflict"),
        "DROP FUNCTION CASCADE + ROLLBACK must succeed: {cascade_rollback:?}"
    );
    assert!(
        state.local.event_triggers.contains_key("track_ddl_v2"),
        "ROLLBACK must restore cascade-dropped event trigger"
    );

    // Permanent DROP FUNCTION CASCADE removes track_ddl_v2
    let cascade_ok = engine
        .analyze("DROP FUNCTION on_ddl() CASCADE;", &mut state)
        .unwrap();
    assert!(
        !cascade_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP FUNCTION CASCADE must succeed: {cascade_ok:?}"
    );
    assert!(!state.local.event_triggers.contains_key("track_ddl_v2"));

    // Access method DROP FUNCTION dependency + CASCADE
    let am_dep = engine
        .analyze(
            "CREATE FUNCTION my_am_handler(internal) RETURNS table_am_handler LANGUAGE c AS 'my_am';
             CREATE ACCESS METHOD my_custom_am TYPE TABLE HANDLER my_am_handler;",
            &mut state,
        )
        .unwrap();
    assert!(
        !am_dep.iter().any(|v| v.rule_id == "chain-conflict"),
        "CREATE ACCESS METHOD must succeed: {am_dep:?}"
    );
    assert!(state.local.access_methods.contains_key("my_custom_am"));

    let am_fn_blocked = engine
        .analyze("DROP FUNCTION my_am_handler(internal);", &mut state)
        .unwrap();
    assert!(
        am_fn_blocked.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP FUNCTION without CASCADE must conflict when access method depends on handler: {am_fn_blocked:?}"
    );

    let am_fn_cascade = engine
        .analyze("DROP FUNCTION my_am_handler(internal) CASCADE;", &mut state)
        .unwrap();
    assert!(
        !am_fn_cascade.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP FUNCTION CASCADE must drop dependent access method: {am_fn_cascade:?}"
    );
    assert!(!state.local.access_methods.contains_key("my_custom_am"));
}

#[test]
fn v14_create_table_persists_tablespace_and_access_method_for_drop_checks() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_cache());

    let setup = engine
        .analyze(
            "CREATE TABLESPACE hot_nvme LOCATION '/tmp/hot_nvme';
             CREATE FUNCTION custom_am_h(internal) RETURNS table_am_handler LANGUAGE c AS 'custom_am';
             CREATE ACCESS METHOD custom_tbl_am TYPE TABLE HANDLER custom_am_h;
             CREATE TABLE placed_tbl (id int) USING custom_tbl_am TABLESPACE hot_nvme;",
            &mut state,
        )
        .unwrap();
    assert!(
        !setup.iter().any(|v| v.rule_id == "chain-conflict"),
        "setup must succeed: {setup:?}"
    );

    let drop_ts = engine
        .analyze("DROP TABLESPACE hot_nvme;", &mut state)
        .unwrap();
    assert!(
        drop_ts.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP TABLESPACE must conflict while placed_tbl resides in it: {drop_ts:?}"
    );

    let drop_am = engine
        .analyze("DROP ACCESS METHOD custom_tbl_am;", &mut state)
        .unwrap();
    assert!(
        drop_am.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP ACCESS METHOD must conflict while placed_tbl uses it: {drop_am:?}"
    );
}

#[test]
fn trigger_or_replace_version_gate_constraint_guard_and_foreign_table_rules() {
    let engine = setup_engine();

    // PG 13 rejects CREATE OR REPLACE TRIGGER
    let mut pg13_cache = synced_cache();
    pg13_cache.pg_version_num = Some(130_005);
    let mut pg13_state = AnalysisState::new(pg13_cache);
    let pg13_res = engine
        .analyze(
            "CREATE TABLE t13 (id int);
             CREATE FUNCTION tf13() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
             CREATE OR REPLACE TRIGGER tr13 BEFORE INSERT ON t13 FOR EACH ROW EXECUTE FUNCTION tf13();",
            &mut pg13_state,
        )
        .unwrap();
    assert!(
        pg13_res
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("PostgreSQL 14")),
        "CREATE OR REPLACE TRIGGER must conflict on PG < 14: {pg13_res:?}"
    );

    // Replacing a constraint trigger is forbidden
    let mut state = setup_state();
    let replace_ct = engine
        .analyze(
            "CREATE TABLE tc (id int);
             CREATE FUNCTION tfc() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
             CREATE CONSTRAINT TRIGGER ctr AFTER INSERT ON tc FOR EACH ROW EXECUTE FUNCTION tfc();
             CREATE OR REPLACE TRIGGER ctr AFTER INSERT ON tc FOR EACH ROW EXECUTE FUNCTION tfc();",
            &mut state,
        )
        .unwrap();
    assert!(
        replace_ct
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("constraint trigger")),
        "CREATE OR REPLACE TRIGGER cannot replace an existing constraint trigger: {replace_ct:?}"
    );

    // Foreign tables accept BEFORE/AFTER row triggers but reject TRUNCATE and CONSTRAINT triggers
    let mut ft_state = setup_state();
    let ft_ok = engine
        .analyze(
            "CREATE FOREIGN DATA WRAPPER ft_fdw;
             CREATE SERVER ft_srv FOREIGN DATA WRAPPER ft_fdw;
             CREATE FOREIGN TABLE ft (id int) SERVER ft_srv;
             CREATE FUNCTION tff() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
             CREATE TRIGGER ft_ins BEFORE INSERT ON ft FOR EACH ROW EXECUTE FUNCTION tff();",
            &mut ft_state,
        )
        .unwrap();
    assert!(
        !ft_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "BEFORE INSERT trigger on foreign table must be allowed: {ft_ok:?}"
    );

    let ft_trunc = engine
        .analyze(
            "CREATE TRIGGER ft_tr BEFORE TRUNCATE ON ft FOR EACH STATEMENT EXECUTE FUNCTION tff();",
            &mut ft_state,
        )
        .unwrap();
    assert!(
        ft_trunc
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("TRUNCATE")),
        "TRUNCATE trigger on foreign table must conflict: {ft_trunc:?}"
    );

    let ft_constraint = engine
        .analyze(
            "CREATE CONSTRAINT TRIGGER ft_ct AFTER INSERT ON ft FOR EACH ROW EXECUTE FUNCTION tff();",
            &mut ft_state,
        )
        .unwrap();
    assert!(
        ft_constraint
            .iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("CONSTRAINT")),
        "CONSTRAINT trigger on foreign table must conflict: {ft_constraint:?}"
    );
}

#[test]
fn renaming_parent_table_remaps_child_partition_trigger_parent_id() {
    use safe_migrate::_internal::model::trigger::TriggerOverlay;

    let engine = setup_engine();
    let mut state = setup_state();
    let v = engine
        .analyze(
            "CREATE FUNCTION trg_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
             CREATE TABLE trg_parent (a int) PARTITION BY RANGE (a);
             CREATE TRIGGER t_ins BEFORE INSERT ON trg_parent FOR EACH ROW EXECUTE FUNCTION trg_fn();
             CREATE TABLE trg_child PARTITION OF trg_parent FOR VALUES FROM (0) TO (10);
             ALTER TABLE trg_parent RENAME TO trg_parent_v2;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "renaming parent table with partition trigger should succeed: {v:#?}"
    );
    let child_trigger = state
        .local
        .triggers
        .values()
        .find_map(|ov| match ov {
            TriggerOverlay::Present(t) if t.table_id == object_id("public", "trg_child") => Some(t),
            _ => None,
        })
        .expect("child partition trigger must exist");
    let expected_parent_trigger = state
        .local
        .triggers
        .iter()
        .find_map(|(id, ov)| match ov {
            TriggerOverlay::Present(t) if t.table_id == object_id("public", "trg_parent_v2") => {
                Some(id.clone())
            }
            _ => None,
        })
        .expect("renamed parent trigger must exist");
    assert_eq!(
        child_trigger.parent_trigger_id.as_ref(),
        Some(&expected_parent_trigger),
        "child partition trigger parent_trigger_id must be remapped to the renamed parent trigger"
    );
}

#[test]
fn create_event_trigger_gates_login_on_pg17_and_rejects_parameterized_handler() {
    let engine = setup_engine();

    let mut cache16 = synced_cache();
    cache16.pg_version_num = Some(160_000);
    let mut state16 = AnalysisState::new(cache16);
    let v16 = engine
        .analyze(
            "CREATE FUNCTION on_login_fn() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN END; $$;
             CREATE EVENT TRIGGER trg_login ON login EXECUTE FUNCTION on_login_fn();",
            &mut state16,
        )
        .unwrap();
    assert!(
        v16.iter()
            .any(|v| v.rule_id == "chain-conflict" && v.reason.contains("PostgreSQL 17")),
        "ON login event trigger must conflict on PG 16: {v16:#?}"
    );

    let mut state17 = setup_state();
    let v_arg = engine
        .analyze(
            "CREATE FUNCTION bad_et_fn(x int DEFAULT 1) RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN END; $$;
             CREATE EVENT TRIGGER trg_bad ON ddl_command_start EXECUTE FUNCTION bad_et_fn();",
            &mut state17,
        )
        .unwrap();
    assert!(
        v_arg.iter().any(|v| v.rule_id == "chain-conflict"),
        "event trigger handler taking arguments must conflict: {v_arg:#?}"
    );
}
