//! Structured evidence codes and deduplicated log for tracking why analysis confidence became conservative (`Tainted`).

use serde::Serialize;
use std::collections::HashSet;

/// Stable, machine-readable causes for conservative analysis, including
/// evidence gaps and operations outside a rule's modeled scope.
///
/// New variants are additive. Callers should use the serialized snake-case
/// value as the compatibility contract rather than matching display text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceCode {
    BaselineUnavailable,
    BaselineStale,
    CatalogCoverageIncomplete,
    UnsupportedStatement,
    UnsupportedSemantics,
    UnresolvedReference,
    UnknownObjectState,
    TransactionStateUnknown,
    TransactionAborted,
    UnmodeledState,
    LockPredictionUnavailable,
}

impl EvidenceCode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::BaselineUnavailable => "baseline_unavailable",
            Self::BaselineStale => "baseline_stale",
            Self::CatalogCoverageIncomplete => "catalog_coverage_incomplete",
            Self::UnsupportedStatement => "unsupported_statement",
            Self::UnsupportedSemantics => "unsupported_semantics",
            Self::UnresolvedReference => "unresolved_reference",
            Self::UnknownObjectState => "unknown_object_state",
            Self::TransactionStateUnknown => "transaction_state_unknown",
            Self::TransactionAborted => "transaction_aborted",
            Self::UnmodeledState => "unmodeled_state",
            Self::LockPredictionUnavailable => "lock_prediction_unavailable",
        }
    }

    pub(crate) const fn summary(self) -> &'static str {
        match self {
            Self::BaselineUnavailable => "no synchronized baseline was available",
            Self::BaselineStale => "the synchronized baseline may be stale",
            Self::CatalogCoverageIncomplete => {
                "the synchronized catalog does not contain all required evidence"
            }
            Self::UnsupportedStatement => "the statement has no typed semantic model",
            Self::UnsupportedSemantics => "the statement contains unsupported semantics",
            Self::UnresolvedReference => "an object reference could not be resolved exactly",
            Self::UnknownObjectState => "the required object state is unknown",
            Self::TransactionStateUnknown => "transaction state cannot be modeled exactly",
            Self::TransactionAborted => {
                "the transaction was aborted before this statement could run"
            }
            Self::UnmodeledState => {
                "required PostgreSQL state is deliberately outside the semantic model"
            }
            Self::LockPredictionUnavailable => {
                "the curated lock predictor does not cover this operation"
            }
        }
    }
}

/// Whether uncertainty affects only one transition or subsequent statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceScope {
    Statement,
    Chain,
}

/// Safe source context attached by the engine while it evaluates a statement.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub(crate) struct EvidenceLocation {
    pub file: String,
    pub statement_index: usize,
}

/// One durable reason why the analyzer had to be conservative.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub(crate) struct EvidenceRecord {
    pub code: EvidenceCode,
    pub scope: EvidenceScope,
    pub summary: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<EvidenceLocation>,
}

impl EvidenceRecord {
    pub(crate) fn new(code: EvidenceCode, scope: EvidenceScope) -> Self {
        Self {
            code,
            scope,
            summary: code.summary(),
            location: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn at(mut self, location: EvidenceLocation) -> Self {
        self.location = Some(location);
        self
    }
}

/// Insertion-ordered, deduplicated evidence carried by analysis state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EvidenceLog {
    records: Vec<EvidenceRecord>,
    seen: HashSet<EvidenceRecord>,
}

impl EvidenceLog {
    pub(crate) fn records(&self) -> &[EvidenceRecord] {
        &self.records
    }

    pub(crate) fn contains(&self, record: &EvidenceRecord) -> bool {
        self.seen.contains(record)
    }

    /// Returns whether the record was newly inserted.
    pub(crate) fn insert(&mut self, record: EvidenceRecord) -> bool {
        if !self.seen.insert(record.clone()) {
            return false;
        }
        self.records.push(record);
        true
    }

    /// Restore the log to `len` records, as recorded before a transaction
    /// mutation.
    pub(crate) fn truncate(&mut self, len: usize) {
        while self.records.len() > len {
            if let Some(record) = self.records.pop() {
                self.seen.remove(&record);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_is_deduplicated_in_insertion_order() {
        let mut log = EvidenceLog::default();
        let stale = EvidenceRecord::new(EvidenceCode::BaselineStale, EvidenceScope::Chain);
        let unsupported =
            EvidenceRecord::new(EvidenceCode::UnsupportedStatement, EvidenceScope::Statement).at(
                EvidenceLocation {
                    file: "001.sql".to_string(),
                    statement_index: 2,
                },
            );

        assert!(log.insert(unsupported.clone()));
        assert!(log.insert(stale.clone()));
        assert!(!log.insert(unsupported.clone()));
        assert_eq!(log.records(), &[unsupported.clone(), stale.clone()]);

        let mut report_order = log.records().to_vec();
        report_order.sort();
        assert_eq!(report_order, vec![stale, unsupported]);
    }

    #[test]
    fn truncate_restores_length_and_membership() {
        let mut log = EvidenceLog::default();
        let stale = EvidenceRecord::new(EvidenceCode::BaselineStale, EvidenceScope::Chain);
        let unsupported =
            EvidenceRecord::new(EvidenceCode::UnsupportedStatement, EvidenceScope::Statement);

        assert!(log.insert(stale.clone()));
        assert!(log.insert(unsupported.clone()));
        log.truncate(1);
        assert_eq!(log.records(), &[stale]);
        assert!(!log.contains(&unsupported));
        assert!(log.insert(unsupported.clone()));
        log.truncate(0);
        assert!(log.records().is_empty());
        assert!(!log.contains(&unsupported));
    }
}
