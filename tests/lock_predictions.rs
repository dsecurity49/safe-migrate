use crate::common::*;
use safe_migrate::_internal::analysis::evidence::EvidenceCode;
use safe_migrate::_internal::analysis::state::AnalysisState;
use safe_migrate::_internal::report::violations::{
    NotEvaluated, ObjectKind, Violation, ViolationTier,
};

fn lock_findings(setup: &str, sql: &str) -> Vec<Violation> {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_cache());
    engine.analyze(setup, &mut state).unwrap();
    engine.analyze(sql, &mut state).unwrap()
}

fn lock_reasons(setup: &str, sql: &str) -> Vec<String> {
    lock_findings(setup, sql)
        .into_iter()
        .filter(|violation| violation.rule_id == "lock-risk")
        .map(|violation| violation.reason)
        .collect()
}

fn assert_reason_contains(setup: &str, sql: &str, expected: &[&str]) {
    let reasons = lock_reasons(setup, sql);
    assert!(
        reasons
            .iter()
            .any(|reason| expected.iter().all(|needle| reason.contains(needle))),
        "expected a lock-risk reason containing {expected:?}, got {reasons:?}"
    );
}

fn lock_not_evaluated(setup: &str, sql: &str) -> Vec<NotEvaluated> {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_cache());
    engine.analyze(setup, &mut state).unwrap();
    engine.analyze(sql, &mut state).unwrap();
    state.not_evaluated().to_vec()
}

fn lock_prediction_gap(entries: &[NotEvaluated]) -> bool {
    entries.iter().any(|entry| {
        entry.rule_id == "lock-risk" && entry.cause == EvidenceCode::LockPredictionUnavailable
    })
}

const TABLES: &str = "
    CREATE TABLE parent (id integer PRIMARY KEY);
    CREATE TABLE child (id integer, parent_id integer, note text);
";

#[test]
fn check_constraint_predicts_access_exclusive() {
    let findings = lock_findings(
        TABLES,
        "ALTER TABLE child ADD CONSTRAINT child_check CHECK (id > 0);",
    );
    let v = findings
        .iter()
        .find(|v| v.rule_id == "lock-risk" && v.reason.contains("ACCESS EXCLUSIVE"))
        .expect("lock-risk ACCESS EXCLUSIVE finding for valid CHECK");
    assert_eq!(
        v.tier,
        ViolationTier::Tier3,
        "lock-risk must be Tier3: {v:?}"
    );
    assert_eq!(v.object_kind, ObjectKind::Table, "{v:?}");
    assert!(v.object_name.contains("child"), "{v:?}");
    assert!(!v.recipe.is_empty(), "recipe must not be empty: {v:?}");
}

#[test]
fn foreign_key_predicts_share_row_exclusive_on_both_tables() {
    let findings = lock_findings(
        TABLES,
        "ALTER TABLE child ADD CONSTRAINT child_fk FOREIGN KEY (parent_id) REFERENCES parent(id);",
    );
    let v = findings
        .iter()
        .find(|v| {
            v.rule_id == "lock-risk"
                && v.reason.contains("SHARE ROW EXCLUSIVE")
                && v.reason.contains("table public.child")
                && v.reason.contains("referenced table public.parent")
        })
        .expect("lock-risk SHARE ROW EXCLUSIVE on both tables");
    assert_eq!(v.tier, ViolationTier::Tier3, "{v:?}");
    assert_eq!(v.object_kind, ObjectKind::Table, "{v:?}");
    assert!(!v.recipe.is_empty(), "{v:?}");
}

#[test]
fn validate_constraint_predicts_share_update_exclusive() {
    let findings = lock_findings(
        TABLES,
        "ALTER TABLE child ADD CONSTRAINT child_check CHECK (id > 0) NOT VALID;
         ALTER TABLE child VALIDATE CONSTRAINT child_check;",
    );
    let v = findings
        .iter()
        .find(|v| v.rule_id == "lock-risk" && v.reason.contains("SHARE UPDATE EXCLUSIVE"))
        .expect("lock-risk SHARE UPDATE EXCLUSIVE for VALIDATE");
    assert_eq!(v.tier, ViolationTier::Tier3, "{v:?}");
    assert_eq!(v.object_kind, ObjectKind::Table, "{v:?}");
    assert!(v.object_name.contains("child"), "{v:?}");
    assert!(!v.recipe.is_empty(), "{v:?}");
}

#[test]
fn set_storage_predicts_access_exclusive() {
    let findings = lock_findings(
        TABLES,
        "ALTER TABLE child ALTER COLUMN note SET STORAGE EXTERNAL;",
    );
    assert!(
        findings.iter().any(|violation| {
            violation.rule_id == "set-storage-lock"
                && violation.reason.contains("ACCESS EXCLUSIVE")
                && violation.reason.contains("table public.child")
        }),
        "SET STORAGE must report its own lock advisory: {findings:?}"
    );
}

#[test]
fn set_storage_emits_one_lock_finding() {
    let findings = lock_findings(
        TABLES,
        "ALTER TABLE child ALTER COLUMN note SET STORAGE EXTERNAL;",
    );
    let lock_findings = findings
        .iter()
        .filter(|violation| {
            violation.rule_id == "lock-risk" || violation.rule_id == "set-storage-lock"
        })
        .count();
    assert_eq!(
        lock_findings, 1,
        "SET STORAGE must not emit both the specific and generic lock advisories: {findings:?}"
    );
}

#[test]
fn set_access_method_predicts_access_exclusive() {
    assert_reason_contains(
        TABLES,
        "ALTER TABLE child SET ACCESS METHOD heap;",
        &["ACCESS EXCLUSIVE", "table public.child"],
    );
}

#[test]
fn unique_constraint_predicts_access_exclusive_and_share() {
    assert_reason_contains(
        TABLES,
        "ALTER TABLE child ADD CONSTRAINT child_unique UNIQUE (note);",
        &["ACCESS EXCLUSIVE", "SHARE on table public.child"],
    );
}

#[test]
fn create_index_predicts_share() {
    assert_reason_contains(
        TABLES,
        "CREATE INDEX child_note_idx ON child(note);",
        &["SHARE on table public.child"],
    );
}

#[test]
fn drop_index_predicts_access_exclusive_on_table() {
    let findings = lock_findings(
        TABLES,
        "CREATE INDEX child_note_idx ON child(note); DROP INDEX child_note_idx;",
    );
    assert!(
        findings.iter().any(|violation| {
            violation.rule_id == "lock-risk"
                && violation.reason.contains("Dropping an index")
                && violation.reason.contains("ACCESS EXCLUSIVE")
                && violation.reason.contains("table public.child")
        }),
        "missing drop-index lock prediction: {findings:?}"
    );
}

#[test]
fn reindex_table_predicts_share() {
    assert_reason_contains(
        TABLES,
        "REINDEX TABLE child;",
        &["SHARE on table public.child"],
    );
}

#[test]
fn reindex_table_predicts_access_exclusive_on_each_index() {
    assert_reason_contains(
        "CREATE TABLE re_t (id integer);
         CREATE INDEX re_t_idx ON re_t (id);",
        "REINDEX TABLE re_t;",
        &[
            "SHARE on table public.re_t",
            "ACCESS EXCLUSIVE on index public.re_t_idx",
        ],
    );
}

#[test]
fn reindex_partitioned_table_predicts_partition_index_lock() {
    let reasons = lock_reasons(
        "CREATE TABLE rp (id integer) PARTITION BY RANGE (id);
         CREATE TABLE rp_a (id integer);
         ALTER TABLE rp ATTACH PARTITION rp_a FOR VALUES FROM (0) TO (10);
         CREATE INDEX rp_id_idx ON rp (id);",
        "REINDEX TABLE rp;",
    );
    assert!(
        reasons.iter().any(|reason| {
            reason.contains("ACCESS EXCLUSIVE on index public.rp_id_idx")
                && reason.contains("SHARE on table public.rp")
        }),
        "parent index lock missing: {reasons:?}"
    );
    assert!(
        reasons.iter().any(|reason| {
            reason.contains("ACCESS EXCLUSIVE on index public.rp_a")
                && reason.contains("SHARE on table public.rp_a")
        }),
        "partition index lock missing: {reasons:?}"
    );
}

#[test]
fn primary_key_using_index_with_incomplete_metadata_is_cautious() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_cache());
    engine
        .analyze(
            "CREATE TABLE pk_t (id integer);
             CREATE UNIQUE INDEX pk_t_id_key ON pk_t (id);",
            &mut state,
        )
        .unwrap();
    for overlay in state.local.relations.values_mut() {
        if let safe_migrate::_internal::model::relation::RelationOverlay::Present(relation) =
            overlay
            && relation.id.name == "pk_t"
        {
            relation.columns_complete = false;
        }
    }

    let findings = engine
        .analyze(
            "ALTER TABLE pk_t ADD CONSTRAINT pk_t_pkey PRIMARY KEY USING INDEX pk_t_id_key;",
            &mut state,
        )
        .unwrap();
    let reason = findings
        .iter()
        .find(|violation| {
            violation.rule_id == "lock-risk"
                && violation
                    .reason
                    .contains("PRIMARY KEY constraint using an existing index")
        })
        .map(|violation| violation.reason.clone())
        .expect("PRIMARY KEY USING INDEX lock finding");
    assert!(
        reason.contains("if the indexed columns are not already NOT NULL"),
        "unknown nullability must stay cautious: {reason}"
    );
}

#[test]
fn refresh_materialized_view_predicts_access_exclusive() {
    assert_reason_contains(
        TABLES,
        "CREATE MATERIALIZED VIEW child_mv AS SELECT id FROM child;
         REFRESH MATERIALIZED VIEW child_mv;",
        &["ACCESS EXCLUSIVE", "materialized view public.child_mv"],
    );
}

#[test]
fn type_change_predicts_access_exclusive() {
    assert_reason_contains(
        TABLES,
        "ALTER TABLE child ALTER COLUMN note TYPE varchar(20);",
        &["ACCESS EXCLUSIVE", "table public.child"],
    );
}

#[test]
fn type_change_lock_reason_does_not_claim_a_rewrite() {
    let reasons = lock_reasons(
        TABLES,
        "ALTER TABLE child ALTER COLUMN note TYPE varchar(20);",
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("ACCESS EXCLUSIVE") && !reason.contains("rewriting")),
        "type-change lock risk must not duplicate rewrite cost: {reasons:?}"
    );
}

#[test]
fn set_not_null_lock_reason_does_not_claim_a_scan() {
    let reasons = lock_reasons(TABLES, "ALTER TABLE child ALTER COLUMN note SET NOT NULL;");
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("ACCESS EXCLUSIVE") && !reason.contains("scanning")),
        "set-not-null lock risk must not duplicate scan cost: {reasons:?}"
    );
}

#[test]
fn attach_partition_predicts_access_exclusive_on_partition_and_share_update_on_parent() {
    assert_reason_contains(
        "CREATE TABLE part_parent (id integer) PARTITION BY RANGE (id);
         CREATE TABLE part_child (id integer);",
        "ALTER TABLE part_parent ATTACH PARTITION part_child FOR VALUES FROM (0) TO (10);",
        &[
            "ACCESS EXCLUSIVE on partition public.part_child",
            "SHARE UPDATE EXCLUSIVE on parent table public.part_parent",
        ],
    );
}

#[test]
fn detach_partition_concurrently_predicts_share_update_exclusive_on_parent() {
    // DETACH PARTITION CONCURRENTLY (PG 14+) cannot run inside a transaction
    // block, so a live pg_locks probe is not feasible. The unit test covers the
    // prediction directly.
    let setup = "CREATE TABLE part_parent (id integer) PARTITION BY RANGE (id);
                 CREATE TABLE part_child (id integer);
                 ALTER TABLE part_parent ATTACH PARTITION part_child FOR VALUES FROM (0) TO (10);";
    let findings = lock_findings(
        setup,
        "ALTER TABLE part_parent DETACH PARTITION part_child CONCURRENTLY;",
    );
    let v = findings
        .iter()
        .find(|v| {
            v.rule_id == "lock-risk"
                && v.reason.contains("SHARE UPDATE EXCLUSIVE")
                && v.reason.contains("parent table public.part_parent")
        })
        .expect("DETACH CONCURRENTLY must predict SHARE UPDATE EXCLUSIVE on parent");
    assert_eq!(v.tier, ViolationTier::Tier3, "{v:?}");
    // Child still gets ACCESS EXCLUSIVE during the first phase.
    assert!(
        v.reason.contains("ACCESS EXCLUSIVE") && v.reason.contains("partition public.part_child"),
        "child must still get ACCESS EXCLUSIVE: {v:?}"
    );
}

#[test]
fn detach_partition_predicts_access_exclusive_on_both() {
    assert_reason_contains(
        "CREATE TABLE part_parent (id integer) PARTITION BY RANGE (id);
         CREATE TABLE part_child (id integer);
         ALTER TABLE part_parent ATTACH PARTITION part_child FOR VALUES FROM (0) TO (10);",
        "ALTER TABLE part_parent DETACH PARTITION part_child;",
        &[
            "ACCESS EXCLUSIVE on parent table public.part_parent",
            "and partition public.part_child",
        ],
    );
}

#[test]
fn truncate_predicts_access_exclusive() {
    assert_reason_contains(
        TABLES,
        "TRUNCATE child;",
        &["ACCESS EXCLUSIVE", "table public.child"],
    );
}

#[test]
fn temporary_index_drop_does_not_report_lock_risk() {
    let findings = lock_findings(
        "CREATE TEMP TABLE temp_child (id integer);",
        "CREATE INDEX temp_child_idx ON temp_child(id); DROP INDEX temp_child_idx;",
    );
    assert!(
        !findings.iter().any(|violation| {
            violation.rule_id == "lock-risk" || violation.rule_id == "set-storage-lock"
        }),
        "temporary relations must not report lock risk: {findings:?}"
    );
}

#[test]
fn small_table_check_keeps_lock_risk_but_drops_scan_warning() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_cache());
    engine
        .analyze("CREATE TABLE small_table (id integer);", &mut state)
        .unwrap();
    for overlay in state.local.relations.values_mut() {
        if let safe_migrate::_internal::model::relation::RelationOverlay::Present(relation) =
            overlay
        {
            relation.estimated_rows = Some(10);
            relation.last_analyze = Some("2026-01-01 00:00:00".to_string());
        }
    }

    let findings = engine
        .analyze(
            "ALTER TABLE small_table ADD CONSTRAINT small_check CHECK (id > 0);",
            &mut state,
        )
        .unwrap();
    assert!(
        findings.iter().any(|violation| {
            violation.rule_id == "lock-risk" && violation.reason.contains("ACCESS EXCLUSIVE")
        }),
        "small tables must still report the lock: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|violation| violation.rule_id == "blocking-constraint"),
        "small tables must not get a size-based scan warning: {findings:?}"
    );
}

#[test]
fn domain_constraint_predicts_share_on_using_tables() {
    assert_reason_contains(
        "CREATE DOMAIN posint AS integer;
         CREATE TABLE domtab (value posint);",
        "ALTER DOMAIN posint ADD CONSTRAINT pos_check CHECK (VALUE > 0);",
        &["SHARE on table public.domtab"],
    );
}

#[test]
fn not_valid_check_still_predicts_access_exclusive() {
    assert_reason_contains(
        TABLES,
        "ALTER TABLE child ADD CONSTRAINT child_check CHECK (id > 0) NOT VALID;",
        &[
            "Adding a CHECK constraint as NOT VALID",
            "ACCESS EXCLUSIVE on table public.child",
        ],
    );
}

#[test]
fn not_valid_foreign_key_predicts_share_row_exclusive_on_both_tables() {
    assert_reason_contains(
        TABLES,
        "ALTER TABLE child ADD CONSTRAINT child_fk
           FOREIGN KEY (parent_id) REFERENCES parent(id) NOT VALID;",
        &[
            "Adding a FOREIGN KEY constraint as NOT VALID",
            "SHARE ROW EXCLUSIVE",
            "referenced table public.parent",
        ],
    );
}

#[test]
fn validate_foreign_key_predicts_row_share_on_referenced_table() {
    assert_reason_contains(
        TABLES,
        "ALTER TABLE child ADD CONSTRAINT child_fk
           FOREIGN KEY (parent_id) REFERENCES parent(id) NOT VALID;
         ALTER TABLE child VALIDATE CONSTRAINT child_fk;",
        &[
            "SHARE UPDATE EXCLUSIVE on table public.child",
            "ROW SHARE on referenced table public.parent",
        ],
    );
}

#[test]
fn attach_partition_predicts_default_partition_lock() {
    assert_reason_contains(
        "CREATE TABLE part_parent (id integer) PARTITION BY RANGE (id);
         CREATE TABLE part_default PARTITION OF part_parent DEFAULT;
         CREATE TABLE part_child (id integer);",
        "ALTER TABLE part_parent ATTACH PARTITION part_child FOR VALUES FROM (0) TO (10);",
        &["default partition public.part_default"],
    );
}

#[test]
fn attach_partition_predicts_subpartition_locks() {
    assert_reason_contains(
        "CREATE TABLE part_parent (id integer) PARTITION BY RANGE (id);
         CREATE TABLE part_child (id integer) PARTITION BY RANGE (id);
         CREATE TABLE part_child_a (id integer);
         ALTER TABLE part_child ATTACH PARTITION part_child_a
           FOR VALUES FROM (0) TO (10);",
        "ALTER TABLE part_parent ATTACH PARTITION part_child FOR VALUES FROM (0) TO (100);",
        &["partition public.part_child_a"],
    );
}

#[test]
fn primary_key_using_index_on_nullable_column_predicts_scan() {
    assert_reason_contains(
        "CREATE TABLE pk_t (id integer);
         CREATE UNIQUE INDEX pk_t_id_key ON pk_t (id);",
        "ALTER TABLE pk_t ADD CONSTRAINT pk_t_pkey PRIMARY KEY USING INDEX pk_t_id_key;",
        &[
            "Adding a PRIMARY KEY constraint using an existing index",
            "ACCESS EXCLUSIVE on table public.pk_t",
            "scanning the table",
        ],
    );
}

#[test]
fn primary_key_using_index_on_not_null_column_does_not_claim_scan() {
    let reasons = lock_reasons(
        "CREATE TABLE pk_t (id integer NOT NULL);
         CREATE UNIQUE INDEX pk_t_id_key ON pk_t (id);",
        "ALTER TABLE pk_t ADD CONSTRAINT pk_t_pkey PRIMARY KEY USING INDEX pk_t_id_key;",
    );
    let reason = reasons
        .iter()
        .find(|reason| reason.contains("PRIMARY KEY constraint using an existing index"))
        .expect("PRIMARY KEY USING INDEX lock finding");
    assert!(
        !reason.contains("scanning the table"),
        "a NOT NULL index must not claim a scan: {reason}"
    );
}

#[test]
fn unique_using_index_predicts_access_exclusive() {
    assert_reason_contains(
        "CREATE TABLE uq_t (id integer);
         CREATE UNIQUE INDEX uq_t_id_key ON uq_t (id);",
        "ALTER TABLE uq_t ADD CONSTRAINT uq_t_key UNIQUE USING INDEX uq_t_id_key;",
        &[
            "Adding a UNIQUE constraint using an existing index",
            "ACCESS EXCLUSIVE on table public.uq_t",
        ],
    );
}

#[test]
fn reindex_index_predicts_share_on_table_and_access_exclusive_on_index() {
    assert_reason_contains(
        "CREATE TABLE re_t (id integer);
         CREATE INDEX re_t_idx ON re_t (id);",
        "REINDEX INDEX re_t_idx;",
        &[
            "SHARE on table public.re_t",
            "ACCESS EXCLUSIVE on index public.re_t_idx",
        ],
    );
}

#[test]
fn reindex_schema_predicts_each_index_lock() {
    assert_reason_contains(
        "CREATE SCHEMA re_schema;
         CREATE TABLE re_schema.re_t (id integer);
         CREATE INDEX re_schema.re_t_idx ON re_schema.re_t (id);",
        "REINDEX SCHEMA re_schema;",
        &[
            "SHARE on table re_schema.re_t",
            "ACCESS EXCLUSIVE on index re_schema.re_t_idx",
        ],
    );
}

#[test]
fn detach_partition_predicts_share_on_referencing_table() {
    assert_reason_contains(
        "CREATE TABLE det_parent (id integer PRIMARY KEY) PARTITION BY RANGE (id);
         CREATE TABLE det_child (id integer NOT NULL);
         ALTER TABLE det_parent ATTACH PARTITION det_child FOR VALUES FROM (0) TO (10);
         CREATE TABLE det_ref (parent_id integer REFERENCES det_parent(id));",
        "ALTER TABLE det_parent DETACH PARTITION det_child;",
        &["SHARE on referencing table public.det_ref"],
    );
}

#[test]
fn lock_reason_mentions_transaction_lifetime() {
    assert_reason_contains(
        TABLES,
        "ALTER TABLE child ADD CONSTRAINT child_check CHECK (id > 0);",
        &["held until the transaction ends"],
    );
}

#[test]
fn uncovered_ddl_reports_lock_prediction_gap() {
    let entries = lock_not_evaluated(TABLES, "DROP TABLE child;");
    assert!(
        lock_prediction_gap(&entries),
        "uncovered DDL must be visible as not evaluated: {entries:?}"
    );
}

#[test]
fn uncovered_alter_table_action_reports_lock_prediction_gap() {
    let entries = lock_not_evaluated(TABLES, "ALTER TABLE child SET TABLESPACE fast;");
    assert!(
        lock_prediction_gap(&entries),
        "unpredicted ALTER TABLE work must be visible as not evaluated: {entries:?}"
    );
}

#[test]
fn covered_ddl_does_not_report_lock_prediction_gap() {
    let entries = lock_not_evaluated(TABLES, "CREATE INDEX child_note_idx ON child(note);");
    assert!(
        !lock_prediction_gap(&entries),
        "a predicted index build must not be reported as a coverage gap: {entries:?}"
    );
}

#[test]
fn metadata_only_alter_table_does_not_report_lock_prediction_gap() {
    let entries = lock_not_evaluated(TABLES, "ALTER TABLE child ADD COLUMN note2 text;");
    assert!(
        !lock_prediction_gap(&entries),
        "known metadata-only work is intentionally outside the predictor: {entries:?}"
    );
}

#[test]
fn concurrent_index_does_not_report_lock_prediction_gap() {
    let entries = lock_not_evaluated(
        TABLES,
        "CREATE INDEX CONCURRENTLY child_note_idx ON child(note);",
    );
    assert!(
        !lock_prediction_gap(&entries),
        "concurrent index builds are deliberately not flagged: {entries:?}"
    );
}

#[test]
fn temporary_predicted_ddl_does_not_report_lock_prediction_gap() {
    let entries = lock_not_evaluated(
        "",
        "CREATE TEMP TABLE scratch (id integer);
         CREATE INDEX scratch_idx ON scratch(id);",
    );
    assert!(
        !lock_prediction_gap(&entries),
        "a predicted temporary operation is not a coverage gap: {entries:?}"
    );
}

#[test]
fn temporary_drop_does_not_report_lock_prediction_gap() {
    let entries = lock_not_evaluated(
        "",
        "CREATE TEMP TABLE scratch (id integer);
         DROP TABLE scratch;",
    );
    assert!(
        !lock_prediction_gap(&entries),
        "a temporary table drop is not a coverage gap: {entries:?}"
    );
}

#[test]
fn drop_constraint_trigger_policy_and_grant_do_not_report_lock_prediction_gap() {
    let setup = "
        CREATE TABLE parent (id integer PRIMARY KEY, status text, CONSTRAINT chk_status CHECK (status IS NOT NULL));
        CREATE VIEW parent_v AS SELECT id FROM parent;
        CREATE FUNCTION trg_fn() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END;';
        CREATE TRIGGER trg_parent BEFORE UPDATE ON parent FOR EACH ROW EXECUTE FUNCTION trg_fn();
    ";
    let sql = "
        ALTER TABLE parent DROP CONSTRAINT chk_status;
        DROP TRIGGER trg_parent ON parent;
        CREATE POLICY pol_parent ON parent FOR SELECT USING (true);
        GRANT SELECT ON parent TO PUBLIC;
        DROP VIEW parent_v;
    ";
    let entries = lock_not_evaluated(setup, sql);
    assert!(
        !lock_prediction_gap(&entries),
        "modeled DDL must not emit lock_prediction_unavailable: {entries:?}"
    );
}

#[test]
fn drop_identity_and_set_generated_predict_metadata_only_locks() {
    let setup = "CREATE TABLE items (id integer GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY);";
    let sql = "
        ALTER TABLE items ALTER COLUMN id SET GENERATED ALWAYS;
        ALTER TABLE items ALTER COLUMN id DROP IDENTITY IF EXISTS;
    ";
    let findings = lock_findings(setup, sql);
    assert!(
        !findings.iter().any(|v| v.rule_id == "opaque-dynamic-sql"),
        "identity column alterations must not fall through to opaque-dynamic-sql: {findings:?}"
    );
    let entries = lock_not_evaluated(setup, sql);
    assert!(
        !lock_prediction_gap(&entries),
        "identity column alterations must have lock predictions: {entries:?}"
    );
}

#[test]
fn immediate_detach_partition_predicts_access_exclusive_on_default_partition() {
    let setup = "
        CREATE TABLE events (id bigint, created_at date) PARTITION BY RANGE (created_at);
        CREATE TABLE events_2025 PARTITION OF events FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');
        CREATE TABLE events_default PARTITION OF events DEFAULT;
    ";
    assert_reason_contains(
        setup,
        "ALTER TABLE events DETACH PARTITION events_2025;",
        &["ACCESS EXCLUSIVE", "events_default"],
    );
}

#[test]
fn add_primary_key_using_index_with_compound_not_null_check_skips_table_scan() {
    let setup = "
        CREATE TABLE users (
            id bigint,
            status text,
            CONSTRAINT chk_status_compound CHECK (status IS NOT NULL AND status <> '')
        );
        CREATE UNIQUE INDEX CONCURRENTLY idx_users_status ON users (status);
    ";
    let reasons = lock_reasons(
        setup,
        "ALTER TABLE users ADD CONSTRAINT users_status_pkey PRIMARY KEY USING INDEX idx_users_status;",
    );
    assert!(
        !reasons.iter().any(|r| r.contains("scanning the table")),
        "validated compound CHECK proving NOT NULL must skip table scan on ADD PRIMARY KEY USING INDEX: {reasons:?}"
    );
}

#[test]
fn validate_constraint_after_access_exclusive_or_in_compound_alter_escalates_lock() {
    let setup = "
        CREATE TABLE orders (id bigint PRIMARY KEY, amount integer);
    ";
    let tx_reasons = lock_reasons(
        setup,
        "BEGIN;
         ALTER TABLE orders ADD CONSTRAINT chk_amt CHECK (amount > 0) NOT VALID;
         ALTER TABLE orders VALIDATE CONSTRAINT chk_amt;
         COMMIT;",
    );
    assert!(
        tx_reasons
            .iter()
            .any(|r| r.contains("Validating a constraint") && r.contains("ACCESS EXCLUSIVE")),
        "VALIDATE CONSTRAINT in same transaction after ADD CONSTRAINT must predict escalated ACCESS EXCLUSIVE: {tx_reasons:?}"
    );

    let compound_reasons = lock_reasons(
        "CREATE TABLE orders (id bigint PRIMARY KEY, amount integer); ALTER TABLE orders ADD CONSTRAINT chk_amt CHECK (amount > 0) NOT VALID;",
        "ALTER TABLE orders VALIDATE CONSTRAINT chk_amt, ADD COLUMN note text;",
    );
    assert!(
        compound_reasons
            .iter()
            .any(|r| r.contains("Validating a constraint") && r.contains("ACCESS EXCLUSIVE")),
        "compound ALTER TABLE combining VALIDATE CONSTRAINT and ADD COLUMN must predict ACCESS EXCLUSIVE: {compound_reasons:?}"
    );
}

#[test]
fn inline_fk_add_column_predicts_access_exclusive_on_subject() {
    let reasons = lock_reasons(
        "CREATE TABLE users (id bigint PRIMARY KEY); CREATE TABLE orders (id bigint PRIMARY KEY);",
        "ALTER TABLE orders ADD COLUMN ref_user_id bigint REFERENCES users(id);",
    );
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("ACCESS EXCLUSIVE") && r.contains("public.orders")),
        "inline ADD COLUMN ... REFERENCES must predict ACCESS EXCLUSIVE on subject table: {reasons:?}"
    );
}

#[test]
fn create_partition_with_default_partition_predicts_default_scan_lock() {
    let reasons = lock_reasons(
        "CREATE TABLE events (id bigint, created_at date) PARTITION BY RANGE (created_at);
         CREATE TABLE events_default PARTITION OF events DEFAULT;",
        "CREATE TABLE events_2026 PARTITION OF events FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');",
    );
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("ACCESS EXCLUSIVE") && r.contains("events_default")),
        "CREATE TABLE ... PARTITION OF with existing DEFAULT partition must lock default partition: {reasons:?}"
    );
}

#[test]
fn validate_constraint_after_share_lock_reports_share_not_access_exclusive() {
    let setup = "
        CREATE TABLE orders (id bigint PRIMARY KEY, amount integer);
        ALTER TABLE orders ADD CONSTRAINT chk_amt CHECK (amount > 0) NOT VALID;
    ";
    let reasons = lock_reasons(
        setup,
        "BEGIN;
         LOCK TABLE orders IN SHARE MODE;
         ALTER TABLE orders VALIDATE CONSTRAINT chk_amt;
         COMMIT;",
    );
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("Validating a constraint") && r.contains("takes SHARE on")),
        "VALIDATE CONSTRAINT after SHARE lock should report SHARE, not ACCESS EXCLUSIVE: {reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|r| r.contains("Validating a constraint") && r.contains("ACCESS EXCLUSIVE")),
        "VALIDATE CONSTRAINT after SHARE lock must not over-report ACCESS EXCLUSIVE: {reasons:?}"
    );
}

#[test]
fn alter_index_rename_does_not_predict_access_exclusive() {
    let setup = "
        CREATE TABLE orders (id bigint PRIMARY KEY);
        CREATE INDEX idx_orders_id ON orders (id);
    ";
    let reasons = lock_reasons(
        setup,
        "ALTER INDEX idx_orders_id RENAME TO idx_orders_id_v2;",
    );
    assert!(
        !reasons.iter().any(|r| r.contains("ACCESS EXCLUSIVE")),
        "ALTER INDEX RENAME acquires SHARE UPDATE EXCLUSIVE, not ACCESS EXCLUSIVE: {reasons:?}"
    );
}

#[test]
fn live_lock_probe_statements_record_expected_transaction_locks() {
    use safe_migrate::_internal::analysis::facts::LockModeFact;
    use safe_migrate::_internal::analysis::transaction::StateChange;
    use safe_migrate::_internal::ast::identifiers::ObjectId;

    let setup = "
        CREATE TABLE public.items (
            id integer PRIMARY KEY,
            val varchar(50),
            code text
        );
    ";
    let engine = setup_engine();
    let mut base_state = AnalysisState::new(synced_cache());
    engine.analyze(setup, &mut base_state).unwrap();

    let cases: &[(&str, LockModeFact)] = &[
        (
            "ALTER TABLE public.items ADD COLUMN tag text DEFAULT 'ok' NOT NULL;",
            LockModeFact::AccessExclusive,
        ),
        (
            "ALTER TABLE public.items ADD COLUMN rnd double precision DEFAULT random() NOT NULL;",
            LockModeFact::AccessExclusive,
        ),
        (
            "ALTER TABLE public.items ALTER COLUMN val TYPE varchar(200);",
            LockModeFact::AccessExclusive,
        ),
        (
            "ALTER TABLE public.items ALTER COLUMN val TYPE integer USING val::integer;",
            LockModeFact::AccessExclusive,
        ),
        (
            "ALTER TABLE public.items ADD CONSTRAINT chk_id CHECK (id > 0);",
            LockModeFact::AccessExclusive,
        ),
        (
            "ALTER TABLE public.items ADD CONSTRAINT chk_id_nv CHECK (id > 0) NOT VALID;",
            LockModeFact::AccessExclusive,
        ),
        (
            "CREATE INDEX idx_items_code ON public.items (code);",
            LockModeFact::Share,
        ),
        (
            "CLUSTER public.items USING items_pkey;",
            LockModeFact::AccessExclusive,
        ),
        (
            "ALTER TABLE public.items SET UNLOGGED;",
            LockModeFact::AccessExclusive,
        ),
    ];

    let target = ObjectId::new("public", "items");
    for &(sql, expected) in cases {
        let mut state = base_state.clone();
        let wrapped = format!("BEGIN; {sql}");
        engine.analyze(&wrapped, &mut state).unwrap();
        let mut strongest: Option<LockModeFact> = None;
        for frame in &state.local.transactions {
            for change in &frame.undo_log {
                if let StateChange::TransactionTableActivity {
                    id,
                    lock_mode: Some(mode),
                    ..
                } = change
                    && id == &target
                {
                    strongest = Some(match strongest {
                        Some(prev) if (prev as u8) >= (*mode as u8) => prev,
                        _ => *mode,
                    });
                }
            }
        }
        assert_eq!(
            strongest,
            Some(expected),
            "predicted lock mode mismatch for: {sql}"
        );
    }
}
