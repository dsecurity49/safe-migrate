use crate::common;
use safe_migrate::_internal::analysis::evidence::EvidenceCode;

#[test]
fn opaque_statement_outcome_has_typed_location_aware_evidence() {
    let engine = common::setup_engine();
    let mut state = common::setup_state();
    let outcome = engine
        .analyze_outcome_with_locations(
            "migrations/001.sql".to_string(),
            "DO $$ BEGIN EXECUTE format('SELECT %s', 1); END $$;".to_string(),
            &mut state,
        )
        .expect("DO block should parse");

    let evidence = outcome
        .evidence
        .iter()
        .find(|record| record.code == EvidenceCode::UnsupportedSemantics)
        .expect("opaque statement should retain unsupported-semantics evidence");
    assert_eq!(
        evidence
            .location
            .as_ref()
            .map(|location| location.file.as_str()),
        Some("migrations/001.sql")
    );
    assert_eq!(
        evidence
            .location
            .as_ref()
            .map(|location| location.statement_index),
        Some(1)
    );
}

#[test]
fn foreign_key_type_compatibility_gap_has_catalog_evidence_not_legacy_taint() {
    let engine = common::setup_engine();
    let mut state = common::setup_state();
    let outcome = engine
        .analyze_outcome_with_locations(
            "migrations/002.sql".to_string(),
            "CREATE TABLE parent(id integer PRIMARY KEY); \
             CREATE TABLE child(parent_id bigint); \
             ALTER TABLE child ADD CONSTRAINT child_parent_fk \
             FOREIGN KEY (parent_id) REFERENCES parent(id);"
                .to_string(),
            &mut state,
        )
        .expect("foreign-key migration should analyze conservatively");

    assert!(
        outcome
            .evidence
            .iter()
            .any(|record| record.code == EvidenceCode::CatalogCoverageIncomplete),
        "expected typed catalog evidence, got {:?}; findings: {:?}",
        outcome.evidence,
        outcome.findings
    );
}

#[test]
fn unknown_sequence_target_has_typed_object_state_evidence() {
    let engine = common::setup_engine();
    let mut state = crate::_internal::analysis::state::AnalysisState::with_baseline(
        crate::common::synced_cache(),
        false,
    );
    let outcome = engine
        .analyze_outcome_with_locations(
            "migrations/003.sql".to_string(),
            "DROP SEQUENCE IF EXISTS not_in_the_baseline;".to_string(),
            &mut state,
        )
        .expect("unknown sequence drop should analyze conservatively");

    assert!(
        outcome
            .evidence
            .iter()
            .any(|record| record.code == EvidenceCode::UnknownObjectState)
    );
}

#[test]
fn unavailable_rule_capability_is_recorded_before_rule_evaluation() {
    let engine = common::setup_engine();
    let mut state = crate::_internal::analysis::state::AnalysisState::with_baseline(
        crate::common::synced_cache(),
        false,
    );
    let outcome = engine
        .analyze_outcome_with_locations(
            "migrations/004.sql".to_string(),
            "CREATE INDEX idx ON existing_accounts (id);".to_string(),
            &mut state,
        )
        .expect("index migration should analyze without a baseline");

    assert!(
        outcome
            .evidence
            .iter()
            .any(|record| record.code == EvidenceCode::BaselineUnavailable),
        "stateful rule capability gap must be explicit: {:?}",
        outcome.evidence
    );
}

#[test]
fn chain_scope_evidence_taints_subsequent_files_in_multi_file_chain() {
    use crate::_internal::analysis::evidence::{EvidenceLocation, EvidenceRecord, EvidenceScope};
    use crate::_internal::analysis::outcome::AnalysisOutcome;
    use crate::_internal::analysis::state::Confidence;
    use crate::_internal::report::violations::{
        ObjectKind, ReportFinding, SourceLocation, Violation, ViolationTier,
    };
    use crate::api::Certainty;

    let make_finding = |file: &str, stmt_idx: usize, tier: ViolationTier| ReportFinding {
        violation: Violation {
            source_range: None,
            rule_id: "test-rule",
            object_kind: ObjectKind::Table,
            object_name: "public.t".into(),
            tier,
            reason: "finding".into(),
            recipe: "",
            dedup_key: None,
            sql: None,
        },
        location: Some(SourceLocation {
            file: file.into(),
            line: 1,
            column: 1,
        }),
        statement_index: Some(stmt_idx),
        certainty: Certainty::Exact,
    };

    // Place later-file Tier1 before 001.sql and earlier-file Tier3 after 001.sql
    // to verify chain tainting follows migration file order, not sorted findings order.
    let outcome = AnalysisOutcome::new(
        vec![
            make_finding("migrations/002.sql", 1, ViolationTier::Tier1),
            make_finding("migrations/001.sql", 1, ViolationTier::Tier2),
            make_finding("migrations/000.sql", 1, ViolationTier::Tier3),
        ],
        Confidence::Exact,
        vec![],
    )
    .with_file_order(vec![
        "migrations/000.sql".into(),
        "migrations/001.sql".into(),
        "migrations/002.sql".into(),
    ])
    .with_evidence(EvidenceRecord {
        code: EvidenceCode::UnknownObjectState,
        scope: EvidenceScope::Chain,
        summary: "chain-wide ambiguity",
        location: Some(EvidenceLocation {
            file: "migrations/001.sql".into(),
            statement_index: 1,
        }),
    });

    assert_eq!(outcome.confidence, Confidence::Tainted);
    assert_eq!(
        outcome.findings[0].certainty,
        Certainty::Tainted,
        "Later file sorted before tainting file must still be tainted"
    );
    assert_eq!(outcome.findings[1].certainty, Certainty::Exact);
    assert_eq!(
        outcome.findings[2].certainty,
        Certainty::Exact,
        "Earlier file sorted after tainting file must not be tainted"
    );
}
