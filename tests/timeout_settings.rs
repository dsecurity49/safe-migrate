use safe_migrate::_internal::report::violations::ObjectKind;
use std::collections::BTreeMap;

use safe_migrate::_internal::analysis::state::{AnalysisState, Confidence};
use safe_migrate::_internal::db::cache::DbCache;
use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
use safe_migrate::_internal::report::violations::{Violation, ViolationTier};
use safe_migrate::api::{Config, RuleConfig};

fn cache_with_timeouts(lock_timeout_ms: u64, statement_timeout_ms: u64) -> DbCache {
    let mut cache = crate::common::synced_cache();
    cache.metadata.source_lock_timeout_ms = lock_timeout_ms;
    cache.metadata.source_statement_timeout_ms = statement_timeout_ms;
    cache
}

fn timeout_findings(violations: &[Violation]) -> Vec<&Violation> {
    violations
        .iter()
        .filter(|violation| {
            matches!(
                violation.rule_id,
                "require-lock-timeout" | "require-statement-timeout"
            )
        })
        .collect()
}

fn analyze_slow_statement(state: &mut AnalysisState) -> Vec<Violation> {
    SafeMigrateEngine::new(Config::default())
        .analyze("COMMENT ON SCHEMA public IS 'timeout rule probe';", state)
        .expect("Squawk should parse COMMENT ON")
}

#[test]
fn synchronized_timeout_values_control_timeout_findings() {
    let mut safe_state = AnalysisState::new(cache_with_timeouts(1_000, 10_000));
    assert!(timeout_findings(&analyze_slow_statement(&mut safe_state)).is_empty());

    let mut disabled_state = AnalysisState::new(cache_with_timeouts(0, 0));
    let disabled = analyze_slow_statement(&mut disabled_state);
    let disabled_ids: Vec<_> = timeout_findings(&disabled)
        .iter()
        .map(|violation| violation.rule_id)
        .collect();
    assert_eq!(
        disabled_ids,
        ["require-lock-timeout", "require-statement-timeout"]
    );

    let mut ineffective_lock_state = AnalysisState::new(cache_with_timeouts(5_000, 5_000));
    let ineffective = analyze_slow_statement(&mut ineffective_lock_state);
    let timeout_findings = timeout_findings(&ineffective);
    assert_eq!(timeout_findings.len(), 1);
    assert_eq!(timeout_findings[0].rule_id, "require-lock-timeout");
    assert!(
        timeout_findings[0]
            .reason
            .contains("PostgreSQL reaches statement_timeout first")
    );
}

#[test]
fn unavailable_baseline_reports_unknown_timeout_evidence() {
    let mut state = AnalysisState::with_baseline(crate::common::synced_cache(), false);
    let violations = analyze_slow_statement(&mut state);
    let timeout_findings = timeout_findings(&violations);

    assert_eq!(state.local.lock_timeout.effective, None);
    assert_eq!(state.local.statement_timeout.effective, None);
    assert_eq!(timeout_findings.len(), 2);
    assert!(timeout_findings.iter().any(|violation| {
        violation.rule_id == "require-lock-timeout"
            && violation.reason.contains("No lock_timeout is known")
    }));
    assert!(timeout_findings.iter().any(|violation| {
        violation.rule_id == "require-statement-timeout"
            && violation.reason.contains("No statement_timeout is known")
    }));
}

#[test]
fn sql_set_and_reset_update_effective_timeout_rules_in_order() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache_with_timeouts(0, 0));

    let safe = engine
        .analyze(
            "SET lock_timeout = '1s';
             SET statement_timeout = '5s';
             COMMENT ON SCHEMA public IS 'safe timeout pair';",
            &mut state,
        )
        .unwrap();
    assert!(timeout_findings(&safe).is_empty());
    assert_eq!(state.local.lock_timeout.effective, Some(1_000));
    assert_eq!(state.local.statement_timeout.effective, Some(5_000));

    let statement_reset = engine
        .analyze(
            "RESET statement_timeout;
             COMMENT ON SCHEMA public IS 'statement timeout reset';",
            &mut state,
        )
        .unwrap();
    let timeout_findings = timeout_findings(&statement_reset);
    assert_eq!(timeout_findings.len(), 1);
    assert_eq!(timeout_findings[0].rule_id, "require-statement-timeout");

    engine.analyze("RESET ALL;", &mut state).unwrap();
    assert_eq!(state.local.lock_timeout.effective, Some(0));
    assert_eq!(state.local.statement_timeout.effective, Some(0));
    assert_eq!(state.local.search_path_template, ["public"]);
}

#[test]
fn transaction_local_timeout_and_search_path_restore_session_values() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache_with_timeouts(500, 5_000));

    engine
        .analyze(
            "BEGIN;
             SET lock_timeout = '2s';
             SET LOCAL lock_timeout = '1s';
             SET search_path TO session_schema;
             SET LOCAL search_path TO local_schema;
             COMMIT;",
            &mut state,
        )
        .unwrap();

    assert!(state.local.transactions.is_empty());
    assert_eq!(state.local.lock_timeout.session, Some(2_000));
    assert_eq!(state.local.lock_timeout.effective, Some(2_000));
    assert_eq!(state.local.search_path_template, ["session_schema"]);
    assert_eq!(state.local.session_search_path_template, ["session_schema"]);

    engine
        .analyze(
            "BEGIN;
             SET LOCAL lock_timeout = '3s';
             SET LOCAL search_path TO rolled_back_schema;
             ROLLBACK;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.lock_timeout.effective, Some(2_000));
    assert_eq!(state.local.search_path_template, ["session_schema"]);

    engine
        .analyze(
            "SET LOCAL lock_timeout = '4s';
             SET LOCAL search_path TO ignored_schema;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.lock_timeout.effective, Some(2_000));
    assert_eq!(state.local.search_path_template, ["session_schema"]);
}

#[test]
fn set_from_current_copies_the_effective_timeout_at_each_scope() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache_with_timeouts(500, 5_000));

    engine
        .analyze(
            "SET lock_timeout = '1s';
             BEGIN;
             SET LOCAL lock_timeout = '2s';
             SET lock_timeout FROM CURRENT;
             COMMIT;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.lock_timeout.session, Some(2_000));
    assert_eq!(state.local.lock_timeout.effective, Some(2_000));
    assert_eq!(state.local.confidence, Confidence::Exact);

    engine
        .analyze(
            "BEGIN;
             SET LOCAL lock_timeout = '3s';
             SET LOCAL lock_timeout FROM CURRENT;
             COMMIT;",
            &mut state,
        )
        .unwrap();
    assert_eq!(state.local.lock_timeout.session, Some(2_000));
    assert_eq!(state.local.lock_timeout.effective, Some(2_000));
    assert_eq!(state.local.confidence, Confidence::Exact);
}

#[test]
fn savepoint_rollback_restores_settings_and_reset_all_is_transactional() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache_with_timeouts(500, 5_000));

    engine
        .analyze(
            "SET lock_timeout = '2s';
             SET statement_timeout = '20s';
             SET search_path TO session_schema;
             BEGIN;
             SAVEPOINT before_reset;
             RESET ALL;
             ROLLBACK TO before_reset;
             COMMIT;",
            &mut state,
        )
        .unwrap();

    assert_eq!(state.local.lock_timeout.effective, Some(2_000));
    assert_eq!(state.local.statement_timeout.effective, Some(20_000));
    assert_eq!(state.local.search_path_template, ["session_schema"]);

    engine.analyze("RESET ALL;", &mut state).unwrap();
    assert_eq!(state.local.lock_timeout.effective, Some(500));
    assert_eq!(state.local.statement_timeout.effective, Some(5_000));
    assert_eq!(state.local.search_path_template, ["public"]);
}

#[test]
fn rollback_restores_confidence_tainted_by_a_lookup_after_reset_search_path() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut cache = cache_with_timeouts(500, 5_000);
    cache.metadata.schemas = Some(vec!["public".to_string()]);
    cache.search_path = vec!["public".to_string()];
    let mut state = AnalysisState::new(cache);
    state.local.default_search_path_template = vec!["outside_sync_scope".to_string()];

    engine
        .analyze(
            "BEGIN; RESET search_path; ALTER TABLE shadowed ADD COLUMN x int;",
            &mut state,
        )
        .unwrap();
    assert_eq!(
        state.local.confidence,
        Confidence::Tainted,
        "the reset path cannot prove which schema answered the lookup"
    );

    engine.analyze("ROLLBACK;", &mut state).unwrap();
    assert_eq!(state.local.confidence, Confidence::Exact);
    assert_eq!(state.local.search_path_template, ["public"]);
}

#[test]
fn timeout_findings_deduplicate_once_per_file_and_can_be_disabled() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache_with_timeouts(0, 0));
    let violations = engine
        .analyze(
            "COMMENT ON SCHEMA public IS 'first';
             COMMENT ON SCHEMA public IS 'second';",
            &mut state,
        )
        .unwrap();
    assert_eq!(timeout_findings(&violations).len(), 2);

    let config = Config {
        rules: BTreeMap::from([
            (
                "require-lock-timeout".to_string(),
                RuleConfig {
                    disabled: Some(true),
                    ..RuleConfig::default()
                },
            ),
            (
                "require-statement-timeout".to_string(),
                RuleConfig {
                    disabled: Some(true),
                    ..RuleConfig::default()
                },
            ),
        ]),
        ..Config::default()
    };
    let mut state = AnalysisState::new(cache_with_timeouts(0, 0));
    let disabled = SafeMigrateEngine::new(config)
        .analyze(
            "COMMENT ON SCHEMA public IS 'disabled timeout rules';",
            &mut state,
        )
        .unwrap();
    assert!(timeout_findings(&disabled).is_empty());
}

#[test]
fn invalid_timeout_value_is_an_exact_chain_conflict() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache_with_timeouts(500, 5_000));
    let violations = engine
        .analyze("SET lock_timeout = 'forever';", &mut state)
        .unwrap();

    assert!(violations.iter().any(|violation| {
        violation.rule_id == "chain-conflict"
            && violation.reason.contains("invalid timeout value 'forever'")
    }));
    assert_eq!(state.local.lock_timeout.effective, Some(500));
    assert_eq!(state.local.confidence, Confidence::Exact);
}

#[test]
fn timeout_findings_name_the_object_the_statement_acts_on() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(crate::common::synced_cache());
    let violations = engine
        .analyze(
            "CREATE TABLE victims (id int);
             CREATE INDEX slow_idx ON victims (id);",
            &mut state,
        )
        .unwrap();

    let timeout = violations
        .iter()
        .find(|violation| violation.rule_id == "require-lock-timeout")
        .unwrap_or_else(|| {
            panic!(
                "a CREATE INDEX without a lock_timeout must be reported, got: {:?}",
                violations
                    .iter()
                    .map(|violation| (&violation.rule_id, &violation.object_name))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(timeout.object_kind, ObjectKind::Index);
    assert_eq!(timeout.object_name, "public.slow_idx");
}

#[test]
fn timeout_finding_reports_an_unknown_subject_when_there_is_none() {
    // LOCK names two relations, so there is no single subject.
    let engine = SafeMigrateEngine::new(Config::default());
    let mut cache = crate::common::synced_cache();
    for name in ["a", "b"] {
        let id = safe_migrate::_internal::ast::identifiers::ObjectId::new("public", name);
        cache.relations.insert(
            id.clone(),
            safe_migrate::_internal::model::relation::RelationState::new(
                id,
                safe_migrate::_internal::ast::identifiers::ObjectId::new("", "postgres"),
                0,
                Some(100),
                safe_migrate::_internal::model::relation::RelationKind::Table,
                safe_migrate::_internal::model::relation::Persistence::Permanent,
                0,
            ),
        );
    }
    let mut state = AnalysisState::with_baseline(cache, true);
    let violations = engine.analyze("LOCK TABLE a, b;", &mut state).unwrap();

    let timeout = violations
        .iter()
        .find(|violation| violation.rule_id == "require-lock-timeout")
        .expect("LOCK without a lock_timeout must be reported");
    assert_eq!(timeout.object_kind, ObjectKind::Unknown);
    assert_eq!(timeout.object_name, "unknown statement");
}

#[test]
fn strict_lock_timeout_escalates_access_exclusive_ddl_to_tier1_only() {
    use safe_migrate::_internal::report::violations::ViolationTier;

    // Default config keeps require-lock-timeout at Tier 2 even on ACCESS EXCLUSIVE DDL.
    let mut default_state = AnalysisState::with_baseline(crate::common::synced_cache(), false);
    let default_findings = SafeMigrateEngine::new(Config::default())
        .analyze("ALTER TABLE users ADD COLUMN bio text;", &mut default_state)
        .unwrap();
    let default_timeout = default_findings
        .iter()
        .find(|v| v.rule_id == "require-lock-timeout")
        .expect("require-lock-timeout must fire");
    assert_eq!(default_timeout.tier, ViolationTier::Tier2);

    // Opt-in strict_lock_timeout escalates ACCESS EXCLUSIVE DDL to Tier 1.
    let strict_engine = SafeMigrateEngine::new(Config::default().with_strict_lock_timeout(true));
    for sql in [
        "ALTER TABLE users ADD COLUMN bio text;",
        "DROP TABLE users;",
        "TRUNCATE TABLE users;",
        "VACUUM FULL users;",
    ] {
        let mut state = AnalysisState::with_baseline(crate::common::synced_cache(), false);
        let findings = strict_engine.analyze(sql, &mut state).unwrap();
        let timeout = findings
            .iter()
            .find(|v| v.rule_id == "require-lock-timeout")
            .unwrap_or_else(|| panic!("expected require-lock-timeout for `{sql}`"));
        assert_eq!(
            timeout.tier,
            ViolationTier::Tier1,
            "expected Tier 1 escalation for `{sql}`, got {timeout:?}"
        );
        assert!(timeout.reason.contains("strict_lock_timeout"));
    }

    // Non-ACCESS EXCLUSIVE statements remain Tier 2 even under strict_lock_timeout.
    for sql in [
        "CREATE INDEX idx_users_bio ON users (bio);",
        "CREATE INDEX CONCURRENTLY idx_users_bio ON users (bio);",
        "CREATE TABLE fresh_table (id bigint);",
        "COMMENT ON SCHEMA public IS 'non-table lock';",
    ] {
        let mut state = AnalysisState::with_baseline(crate::common::synced_cache(), false);
        let findings = strict_engine.analyze(sql, &mut state).unwrap();
        for timeout in findings
            .iter()
            .filter(|v| v.rule_id == "require-lock-timeout")
        {
            assert_eq!(
                timeout.tier,
                ViolationTier::Tier2,
                "non-ACCESS EXCLUSIVE `{sql}` must stay Tier 2, got {timeout:?}"
            );
        }
    }

    // Setting a valid lock_timeout satisfies strict_lock_timeout.
    let mut bounded_state = AnalysisState::with_baseline(crate::common::synced_cache(), false);
    let bounded = strict_engine
        .analyze(
            "SET lock_timeout = '2s'; ALTER TABLE users ADD COLUMN bio text;",
            &mut bounded_state,
        )
        .unwrap();
    assert!(
        !bounded.iter().any(|v| v.rule_id == "require-lock-timeout"),
        "bounded lock_timeout must satisfy strict_lock_timeout"
    );
}

#[test]
fn strict_lock_timeout_does_not_escalate_temp_table_and_survives_prior_tier2_dedup() {
    use safe_migrate::_internal::report::violations::ViolationTier;

    let strict_engine = SafeMigrateEngine::new(Config::default().with_strict_lock_timeout(true));

    // Session-local TEMP table ACCESS EXCLUSIVE cannot block other sessions.
    let mut temp_state = AnalysisState::new(cache_with_timeouts(0, 0));
    let temp_findings = strict_engine
        .analyze(
            "CREATE TEMP TABLE scratch (id int); ALTER TABLE scratch ADD COLUMN note text;",
            &mut temp_state,
        )
        .unwrap();
    for timeout in temp_findings
        .iter()
        .filter(|v| v.rule_id == "require-lock-timeout")
    {
        assert_eq!(
            timeout.tier,
            ViolationTier::Tier2,
            "TEMP table ALTER must not escalate to Tier 1"
        );
    }

    // A prior non-ACCESS EXCLUSIVE Tier 2 finding must not deduplicate away a
    // subsequent ACCESS EXCLUSIVE Tier 1 escalation in the same migration.
    let mut mixed_state = AnalysisState::with_baseline(crate::common::synced_cache(), false);
    let mixed_findings = strict_engine
        .analyze(
            "CREATE INDEX idx_users_a ON users (a); ALTER TABLE users ADD COLUMN b text;",
            &mut mixed_state,
        )
        .unwrap();
    assert!(
        mixed_findings
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout" && v.tier == ViolationTier::Tier1),
        "later ACCESS EXCLUSIVE DDL must still emit Tier 1 require-lock-timeout: {mixed_findings:?}"
    );
}

#[test]
fn strict_lock_timeout_audit_regressions_policy_cluster_dedup_and_do_isolation() {
    let strict_cfg = Config::default().with_strict_lock_timeout(true);

    // 1. RLS policy and rewrite rule DDL acquire ACCESS EXCLUSIVE and escalate to Tier1.
    for sql in [
        "CREATE POLICY p_users ON users FOR SELECT USING (user_id = current_user);",
        "CREATE RULE r_users AS ON DELETE TO users DO INSTEAD NOTHING;",
    ] {
        let engine = SafeMigrateEngine::new(strict_cfg.clone());
        let outcome = engine
            .analyze(sql, &mut AnalysisState::new(DbCache::new()))
            .expect("analysis should succeed");
        let lock_findings: Vec<_> = outcome
            .iter()
            .filter(|v| v.rule_id == "require-lock-timeout")
            .collect();
        assert_eq!(
            lock_findings.len(),
            1,
            "expected one require-lock-timeout for `{sql}`, got: {:?}",
            lock_findings
        );
        assert_eq!(
            lock_findings[0].tier,
            ViolationTier::Tier1,
            "expected Tier1 escalation for `{sql}`"
        );
    }

    // 1b. ALTER CONSTRAINT ... DEFERRABLE acquires ACCESS EXCLUSIVE in PostgreSQL.
    {
        let sql = "ALTER TABLE users ALTER CONSTRAINT fk_org DEFERRABLE;";
        let engine = SafeMigrateEngine::new(strict_cfg.clone());
        let outcome = engine
            .analyze(sql, &mut AnalysisState::new(DbCache::new()))
            .expect("analysis should succeed");
        let lock_findings: Vec<_> = outcome
            .iter()
            .filter(|v| v.rule_id == "require-lock-timeout")
            .collect();
        assert_eq!(lock_findings.len(), 1, "got: {:?}", lock_findings);
        assert_eq!(
            lock_findings[0].tier,
            ViolationTier::Tier1,
            "expected Tier1 escalation for `{sql}`"
        );
    }

    // 2. ALTER TABLE ... SET WITHOUT CLUSTER (SHARE UPDATE EXCLUSIVE) and
    //    ENABLE TRIGGER ALL (SHARE ROW EXCLUSIVE) stay Tier2.
    for sql in [
        "ALTER TABLE users SET WITHOUT CLUSTER;",
        "ALTER TABLE users ENABLE TRIGGER ALL;",
    ] {
        let engine = SafeMigrateEngine::new(strict_cfg.clone());
        let outcome = engine
            .analyze(sql, &mut AnalysisState::new(DbCache::new()))
            .expect("analysis should succeed");
        let lock_findings: Vec<_> = outcome
            .iter()
            .filter(|v| v.rule_id == "require-lock-timeout")
            .collect();
        assert_eq!(
            lock_findings.len(),
            1,
            "expected one require-lock-timeout for `{sql}`, got: {:?}",
            lock_findings
        );
        assert_eq!(
            lock_findings[0].tier,
            ViolationTier::Tier2,
            "expected Tier2 (no false escalation) for `{sql}`"
        );
    }

    // 3. Reverse dedup order: Tier1 lock-timeout suppresses subsequent Tier2 in same file.
    let reverse_sql = "ALTER TABLE users ADD COLUMN bio text;
CREATE INDEX idx_users_email ON users (email);
";
    let reverse_outcome = SafeMigrateEngine::new(strict_cfg.clone())
        .analyze(reverse_sql, &mut AnalysisState::new(DbCache::new()))
        .expect("reverse dedup analysis should succeed");
    let reverse_lock: Vec<_> = reverse_outcome
        .iter()
        .filter(|v| v.rule_id == "require-lock-timeout")
        .collect();
    assert_eq!(
        reverse_lock.len(),
        1,
        "Tier1 require-lock-timeout should suppress later Tier2 in the same file: {:?}",
        reverse_lock
    );
    assert_eq!(reverse_lock[0].tier, ViolationTier::Tier1);

    // 4. DO block inner statement isolation: an inner ACCESS EXCLUSIVE statement (protected
    //    by a timeout) must not leak its ACCESS EXCLUSIVE flag into a subsequent SHARE-lock CREATE INDEX.
    let do_sql = "DO $$
BEGIN
    SET LOCAL lock_timeout = '2s';
    ALTER TABLE events ADD COLUMN c int;
    RESET lock_timeout;
    CREATE INDEX idx_other_a ON other (a);
END
$$;
";
    let do_outcome = SafeMigrateEngine::new(strict_cfg)
        .analyze(do_sql, &mut AnalysisState::new(DbCache::new()))
        .expect("DO block analysis should succeed");
    let do_lock: Vec<_> = do_outcome
        .iter()
        .filter(|v| v.rule_id == "require-lock-timeout")
        .collect();
    assert_eq!(
        do_lock.len(),
        1,
        "expected one require-lock-timeout inside DO block, got: {:?}",
        do_lock
    );
    assert_eq!(
        do_lock[0].tier,
        ViolationTier::Tier2,
        "inner ALTER TABLE must not leak ACCESS EXCLUSIVE to CREATE INDEX"
    );
}

#[test]
fn def009_strict_lock_timeout_skips_escalation_for_same_transaction_relations() {
    use crate::common::object_id;
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
    use safe_migrate::_internal::model::schema::SchemaState;
    use safe_migrate::_internal::report::violations::ViolationTier;

    let make_core_cache = || {
        let mut cache = cache_with_timeouts(0, 0);
        cache.schemas.insert(
            "core".to_string(),
            SchemaState {
                name: "core".to_string(),
                owner: object_id("", "postgres"),
                generation: 0,
            },
        );
        cache.insert_baseline(
            object_id("core", "existing_tbl"),
            RelationState::new(
                object_id("core", "existing_tbl"),
                object_id("", "postgres"),
                0,
                Some(100),
                RelationKind::Table,
                Persistence::Permanent,
                0,
            ),
        );
        cache
    };

    // 1. Exact DEF-009 repro: CREATE TABLE + DROP TABLE under --assume-in-transaction
    //    and --strict-lock-timeout must not escalate require-lock-timeout to Tier 1
    //    or emit irreversible-migration.
    let assumed_strict = SafeMigrateEngine::new(
        Config::default()
            .with_assume_in_transaction(true)
            .with_strict_lock_timeout(true),
    );
    let mut state = AnalysisState::new(make_core_cache());
    let findings = assumed_strict
        .analyze(
            "CREATE TABLE core.tmp_chk (id int); DROP TABLE core.tmp_chk;",
            &mut state,
        )
        .unwrap();
    assert!(
        findings.iter().all(|v| v.tier != ViolationTier::Tier1),
        "same-transaction CREATE+DROP must not halt under strict_lock_timeout: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .all(|v| v.rule_id != "irreversible-migration"),
        "same-transaction CREATE+DROP must not emit irreversible-migration: {findings:?}"
    );

    // 2. SAVEPOINT + RELEASE SAVEPOINT keeps the table uncommitted in the enclosing
    //    transaction, so ALTER/TRUNCATE/DROP still do not escalate.
    let explicit_strict = SafeMigrateEngine::new(Config::default().with_strict_lock_timeout(true));
    let mut sp_state = AnalysisState::new(make_core_cache());
    let sp_findings = explicit_strict
        .analyze(
            "BEGIN; SAVEPOINT s; CREATE TABLE core.tmp_sp (id int); RELEASE SAVEPOINT s; \
             ALTER TABLE core.tmp_sp ADD COLUMN note text; TRUNCATE core.tmp_sp; \
             DROP TABLE core.tmp_sp; COMMIT;",
            &mut sp_state,
        )
        .unwrap();
    assert!(
        sp_findings.iter().all(|v| v.tier != ViolationTier::Tier1),
        "savepoint-created uncommitted table must not escalate to Tier 1: {sp_findings:?}"
    );
    assert!(
        sp_findings
            .iter()
            .all(|v| v.rule_id != "irreversible-migration"),
        "savepoint-created uncommitted table must not emit irreversible-migration: {sp_findings:?}"
    );

    // 3. Once COMMIT finishes, the relation is visible to other sessions, so a later
    //    transaction dropping it MUST escalate to Tier 1 under strict_lock_timeout.
    let mut committed_state = AnalysisState::new(make_core_cache());
    let committed_findings = explicit_strict
        .analyze(
            "BEGIN; CREATE TABLE core.tmp_committed (id int); COMMIT; \
             BEGIN; DROP TABLE core.tmp_committed; COMMIT;",
            &mut committed_state,
        )
        .unwrap();
    assert!(
        committed_findings
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout" && v.tier == ViolationTier::Tier1),
        "DROP TABLE in a new transaction after COMMIT must escalate to Tier 1: {committed_findings:?}"
    );

    // 4. COMMIT AND CHAIN also commits visibility before starting the next transaction.
    let mut chain_state = AnalysisState::new(make_core_cache());
    let chain_findings = explicit_strict
        .analyze(
            "BEGIN; CREATE TABLE core.tmp_chained (id int); COMMIT AND CHAIN; \
             DROP TABLE core.tmp_chained; COMMIT;",
            &mut chain_state,
        )
        .unwrap();
    assert!(
        chain_findings
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout" && v.tier == ViolationTier::Tier1),
        "DROP TABLE after COMMIT AND CHAIN must escalate to Tier 1: {chain_findings:?}"
    );

    // 5. Mixed DROP TABLE (same-tx table + pre-existing table) MUST still escalate.
    let mut mixed_state = AnalysisState::new(make_core_cache());
    let mixed_findings = assumed_strict
        .analyze(
            "CREATE TABLE core.tmp_chk (id int); DROP TABLE core.tmp_chk, core.existing_tbl;",
            &mut mixed_state,
        )
        .unwrap();
    assert!(
        mixed_findings
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout" && v.tier == ViolationTier::Tier1),
        "mixed DROP TABLE with a pre-existing relation must still escalate: {mixed_findings:?}"
    );
    assert!(
        mixed_findings
            .iter()
            .any(|v| v.rule_id == "irreversible-migration" && v.tier == ViolationTier::Tier1),
        "mixed DROP TABLE with a pre-existing non-empty relation must still emit irreversible-migration: {mixed_findings:?}"
    );
}

#[test]
fn strict_lock_timeout_escalates_alter_table_noop_and_alter_view() {
    use crate::_internal::ast::identifiers::ObjectId;
    use crate::_internal::model::column::Column;
    use crate::_internal::model::relation::{Persistence, RelationKind, RelationState};
    use crate::common::synced_cache;
    let cfg = Config {
        strict_lock_timeout: true,
        ..Default::default()
    };
    let engine = SafeMigrateEngine::new(cfg);

    // #04: ALTER TABLE ADD COLUMN IF NOT EXISTS still acquires ACCESS EXCLUSIVE before no-op check.
    let mut cache = synced_cache();
    let tid = ObjectId::new("public", "users");
    cache.relations.insert(
        tid.clone(),
        RelationState {
            id: tid,
            kind: RelationKind::Table,
            persistence: Persistence::Permanent,
            columns: vec![Column::migration_created(
                "id".to_string(),
                Some("integer".to_string()),
                false,
                None,
            )],
            columns_complete: true,
            estimated_rows: Some(50_000),
            ..Default::default()
        },
    );
    let mut state = AnalysisState::new(cache);
    let v_noop = engine
        .analyze(
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS id int;",
            &mut state,
        )
        .unwrap();
    let lock_noop: Vec<_> = v_noop
        .iter()
        .filter(|v| v.rule_id == "require-lock-timeout")
        .collect();
    assert_eq!(
        lock_noop.len(),
        1,
        "expected lock-timeout finding, got: {v_noop:#?}"
    );
    assert_eq!(
        lock_noop[0].tier,
        ViolationTier::Tier1,
        "ALTER TABLE no-op must still escalate strict lock_timeout to Tier1"
    );

    // RB1#1: ALTER VIEW acquires ACCESS EXCLUSIVE and must escalate under strict_lock_timeout.
    let mut v_state = AnalysisState::new(DbCache::new());
    let v_view = engine
        .analyze(
            "ALTER VIEW active_users RENAME TO legacy_users;",
            &mut v_state,
        )
        .unwrap();
    let lock_view: Vec<_> = v_view
        .iter()
        .filter(|v| v.rule_id == "require-lock-timeout")
        .collect();
    assert_eq!(
        lock_view.len(),
        1,
        "expected lock-timeout finding, got: {v_view:#?}"
    );
    assert_eq!(
        lock_view[0].tier,
        ViolationTier::Tier1,
        "ALTER VIEW must escalate strict lock_timeout to Tier1"
    );

    // Non-ACCESS-EXCLUSIVE matview action (SET fillfactor) must not escalate to Tier1.
    let mut mv_state = AnalysisState::new(DbCache::new());
    let v_mv = engine
        .analyze(
            "ALTER MATERIALIZED VIEW metrics_mv SET (fillfactor = 80);",
            &mut mv_state,
        )
        .unwrap();
    let lock_mv: Vec<_> = v_mv
        .iter()
        .filter(|v| v.rule_id == "require-lock-timeout")
        .collect();
    assert!(
        lock_mv.iter().all(|v| v.tier != ViolationTier::Tier1),
        "ALTER MATERIALIZED VIEW SET (fillfactor) acquires SHARE UPDATE EXCLUSIVE and must not escalate to Tier1: {v_mv:#?}"
    );
}

#[test]
fn strict_lock_timeout_skips_absent_alter_table_if_exists_and_temp_view_alter() {
    use crate::_internal::ast::identifiers::ObjectId;
    use crate::_internal::model::column::Column;
    use crate::_internal::model::relation::{Persistence, RelationKind, RelationState};
    use crate::common::synced_cache;

    let cfg = Config {
        strict_lock_timeout: true,
        ..Default::default()
    };
    let engine = SafeMigrateEngine::new(cfg);

    // #10: ALTER TABLE IF EXISTS on a proven-absent table is a NoOp and must not escalate lock_timeout.
    let mut cache = synced_cache();
    let tid = ObjectId::new("public", "existing");
    cache.relations.insert(
        tid.clone(),
        RelationState {
            id: tid,
            kind: RelationKind::Table,
            persistence: Persistence::Permanent,
            columns: vec![Column::migration_created(
                "id".to_string(),
                Some("integer".to_string()),
                false,
                None,
            )],
            columns_complete: true,
            estimated_rows: Some(50_000),
            ..Default::default()
        },
    );
    let mut state = AnalysisState::new(cache);
    let v_absent = engine
        .analyze(
            "ALTER TABLE IF EXISTS public.missing ADD COLUMN x int;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_absent
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout" && v.tier == ViolationTier::Tier1),
        "absent ALTER TABLE IF EXISTS must not escalate require-lock-timeout to Tier1: {v_absent:#?}"
    );

    // #11: Same-transaction view must be captured in AlterViewFamily pre-state footprint
    // so ALTER VIEW does not escalate strict_lock_timeout to Tier1.
    let mut v_state = AnalysisState::new(DbCache::new());
    let v_same_tx = engine
        .analyze(
            "BEGIN; CREATE VIEW v_same_tx AS SELECT 1 AS id; ALTER VIEW v_same_tx RENAME TO v_same_tx2; COMMIT;",
            &mut v_state,
        )
        .unwrap();
    assert!(
        !v_same_tx
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout" && v.tier == ViolationTier::Tier1),
        "ALTER VIEW on same-tx view must not escalate require-lock-timeout to Tier1: {v_same_tx:#?}"
    );
}

#[test]
fn create_table_partition_of_emits_timeout_advisories_and_strict_escalation() {
    use crate::common::object_id;
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
    use safe_migrate::_internal::report::violations::ViolationTier;

    let mut cache = cache_with_timeouts(0, 0);
    let mut parent = RelationState::new(
        object_id("public", "audit_logs"),
        object_id("", "postgres"),
        0,
        Some(250_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    parent.partition_type = Some("RANGE".to_string());
    cache
        .relations
        .insert(object_id("public", "audit_logs"), parent);

    let sql = "CREATE TABLE public.audit_logs_2026_q2 PARTITION OF public.audit_logs FOR VALUES FROM ('2026-04-01') TO ('2026-07-01');";

    let default_cfg = Config {
        strict_lock_timeout: false,
        ..Config::default()
    };
    let outcome = SafeMigrateEngine::new(default_cfg)
        .analyze(sql, &mut AnalysisState::new(cache.clone()))
        .expect("default analysis should succeed");
    assert!(
        outcome
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout" && v.tier == ViolationTier::Tier2),
        "CREATE TABLE ... PARTITION OF must emit require-lock-timeout: {outcome:#?}"
    );
    assert!(
        outcome
            .iter()
            .any(|v| v.rule_id == "require-statement-timeout" && v.tier == ViolationTier::Tier2),
        "CREATE TABLE ... PARTITION OF must emit require-statement-timeout: {outcome:#?}"
    );

    let strict_cfg = Config {
        strict_lock_timeout: true,
        ..Config::default()
    };
    let strict_outcome = SafeMigrateEngine::new(strict_cfg)
        .analyze(sql, &mut AnalysisState::new(cache.clone()))
        .expect("strict analysis should succeed");
    assert!(
        strict_outcome
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout" && v.tier == ViolationTier::Tier1),
        "CREATE TABLE ... PARTITION OF must escalate require-lock-timeout to Tier1 under strict_lock_timeout: {strict_outcome:#?}"
    );

    // DO block with SET LOCAL timeouts protecting inner CREATE TABLE ... PARTITION OF
    // must not emit a duplicate outer timeout violation after the implicit COMMIT.
    let do_sql = "DO $$
BEGIN
    SET LOCAL lock_timeout = '2s';
    SET LOCAL statement_timeout = '5s';
    CREATE TABLE public.audit_logs_2026_q2 PARTITION OF public.audit_logs FOR VALUES FROM ('2026-04-01') TO ('2026-07-01');
END
$$;";
    let do_outcome = SafeMigrateEngine::new(Config {
        strict_lock_timeout: true,
        ..Config::default()
    })
    .analyze(do_sql, &mut AnalysisState::new(cache))
    .expect("DO block partition analysis should succeed");
    assert!(
        !do_outcome.iter().any(
            |v| v.rule_id == "require-lock-timeout" || v.rule_id == "require-statement-timeout"
        ),
        "SET LOCAL timeouts inside DO block must satisfy inner CREATE TABLE ... PARTITION OF without outer duplicate check: {do_outcome:#?}"
    );
}

#[test]
fn require_transaction_timeout_skips_when_pg_version_is_unknown() {
    use safe_migrate::_internal::ast::identifiers::ObjectId;
    use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = None;
    cache.insert_baseline(
        ObjectId::new("public", "orders"),
        RelationState::new(
            ObjectId::new("public", "orders"),
            ObjectId::new("public", "postgres"),
            0,
            Some(100_000),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    let mut cfg = Config::default();
    cfg.rules.insert(
        "require-transaction-timeout".to_string(),
        RuleConfig::new().disabled(false),
    );
    let engine = SafeMigrateEngine::new(cfg);
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "SET lock_timeout = '2s'; SET statement_timeout = '30s'; ALTER TABLE public.orders ADD COLUMN note text;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "require-transaction-timeout"),
        "require-transaction-timeout must not fire when PG version is unknown (e.g. --no-cache): {v:#?}"
    );
}

#[test]
fn same_transaction_create_table_and_index_no_cache_has_zero_timeout_or_lock_false_positives() {
    let engine = SafeMigrateEngine::new(Config::default());

    // Inside BEGIN...COMMIT, a table created in the same uncommitted transaction is
    // invisible to other sessions, so indexing it requires neither timeouts nor lock-risk.
    let mut state = AnalysisState::new(DbCache::new());
    let findings = engine
        .analyze(
            "BEGIN;
             CREATE TABLE new_items (id int PRIMARY KEY, code text);
             CREATE INDEX idx_new_items_code ON new_items (code);
             COMMIT;",
            &mut state,
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .all(|v| v.tier == ViolationTier::Tier3 && v.rule_id == "missing-idempotency"),
        "same-transaction CREATE TABLE + CREATE INDEX in --no-cache mode must emit zero timeout/lock/blocking findings: {findings:#?}"
    );

    // With IF NOT EXISTS in --no-cache mode, the table may already exist in the live
    // database, so safe-migrate must conservatively keep timeout and concurrency checks.
    let mut idempotent_state = AnalysisState::new(DbCache::new());
    let idempotent_findings = engine
        .analyze(
            "BEGIN;
             CREATE TABLE IF NOT EXISTS new_items (id int PRIMARY KEY, code text);
             CREATE INDEX IF NOT EXISTS idx_new_items_code ON new_items (code);
             COMMIT;",
            &mut idempotent_state,
        )
        .unwrap();
    assert!(
        idempotent_findings
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout")
            && idempotent_findings
                .iter()
                .any(|v| v.rule_id == "require-concurrent-index"),
        "IF NOT EXISTS without a baseline cannot prove session-private creation: {idempotent_findings:#?}"
    );

    // Outside a transaction, CREATE INDEX runs on a committed table and still requires timeouts.
    let mut committed_state = AnalysisState::new(DbCache::new());
    let committed_findings = engine
        .analyze(
            "CREATE TABLE new_items (id int PRIMARY KEY, code text);
             CREATE INDEX idx_new_items_code ON new_items (code);",
            &mut committed_state,
        )
        .unwrap();
    assert!(
        committed_findings
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout"),
        "autocommit CREATE INDEX on committed table must still emit require-lock-timeout: {committed_findings:#?}"
    );

    // Adding a foreign key to an existing external table inside the same transaction still
    // locks the referenced table and must retain timeout and lock checks.
    let mut fk_state = AnalysisState::new(DbCache::new());
    let fk_findings = engine
        .analyze(
            "BEGIN;
             CREATE TABLE new_orders (id int PRIMARY KEY, user_id int);
             ALTER TABLE new_orders ADD CONSTRAINT fk_user FOREIGN KEY (user_id) REFERENCES existing_users (id);
             COMMIT;",
            &mut fk_state,
        )
        .unwrap();
    assert!(
        fk_findings
            .iter()
            .any(|v| v.rule_id == "require-lock-timeout"),
        "FK referencing an external table inside BEGIN must still emit require-lock-timeout: {fk_findings:#?}"
    );

    // CREATE TABLE referencing external tables via PARTITION OF or AS SELECT inside BEGIN
    // still locks or reads those external tables and must retain timeout checks.
    for (label, sql) in [
        (
            "PARTITION OF",
            "BEGIN; CREATE TABLE child PARTITION OF existing_parent FOR VALUES FROM (1) TO (10); COMMIT;",
        ),
        (
            "AS SELECT",
            "BEGIN; CREATE TABLE copy_t AS SELECT * FROM existing_parent; COMMIT;",
        ),
    ] {
        let mut ext_state = AnalysisState::new(DbCache::new());
        let ext_findings = engine.analyze(sql, &mut ext_state).unwrap();
        assert!(
            ext_findings
                .iter()
                .any(|v| v.rule_id == "require-lock-timeout"),
            "CREATE TABLE ... {label} referencing an external table inside BEGIN must emit require-lock-timeout: {ext_findings:#?}"
        );
    }
}
