//! Analysis result container pairing rule findings with overall [`Confidence`] and [`EvidenceRecord`]s.

use crate::_internal::analysis::evidence::EvidenceRecord;
use crate::_internal::analysis::state::Confidence;

/// Immutable result of an analysis run.
#[derive(Debug, Clone)]
pub(crate) struct AnalysisOutcome<T> {
    pub findings: Vec<T>,
    pub confidence: Confidence,
    pub evidence: Vec<EvidenceRecord>,
}

impl<T> AnalysisOutcome<T> {
    pub(crate) fn new(
        findings: Vec<T>,
        confidence: Confidence,
        mut evidence: Vec<EvidenceRecord>,
    ) -> Self {
        evidence.sort_unstable();
        Self {
            findings,
            confidence,
            evidence,
        }
    }
}

impl AnalysisOutcome<crate::_internal::report::violations::ReportFinding> {
    /// Attach chain-level evidence after analysis without mutating the state
    /// machine that produced the findings. This is used for invocation facts
    /// such as a missing or stale baseline, which must taint the verdict but
    /// must not downgrade the severity of the SQL being analyzed.
    pub(crate) fn with_evidence(mut self, record: EvidenceRecord) -> Self {
        let rec_loc = record.location.clone();
        let rec_scope = record.scope;
        if !self.evidence.contains(&record) {
            self.evidence.push(record);
            self.evidence.sort();
        }
        self.confidence = Confidence::Tainted;
        for finding in &mut self.findings {
            let affected = match (&rec_loc, &finding.location, finding.statement_index) {
                (None, _, _) => true,
                (Some(loc), Some(floc), Some(fstmt)) => match rec_scope {
                    crate::_internal::analysis::evidence::EvidenceScope::Chain => {
                        floc.file == loc.file && fstmt > loc.statement_index
                    }
                    crate::_internal::analysis::evidence::EvidenceScope::Statement => {
                        floc.file == loc.file && fstmt == loc.statement_index
                    }
                },
                _ => true,
            };
            if affected {
                finding.certainty = crate::api::Certainty::Tainted;
            }
        }
        self
    }
}
