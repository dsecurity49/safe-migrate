//! Analysis result container pairing rule findings with overall [`Confidence`] and [`EvidenceRecord`]s.

use crate::_internal::analysis::evidence::EvidenceRecord;
use crate::_internal::analysis::state::Confidence;

/// Immutable result of an analysis run.
#[derive(Debug, Clone)]
pub(crate) struct AnalysisOutcome<T> {
    pub findings: Vec<T>,
    pub confidence: Confidence,
    pub evidence: Vec<EvidenceRecord>,
    pub file_order: Vec<String>,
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
            file_order: Vec::new(),
        }
    }

    pub(crate) fn with_file_order(mut self, file_order: Vec<String>) -> Self {
        self.file_order = file_order;
        self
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
        let loc_file_pos = rec_loc
            .as_ref()
            .and_then(|loc| self.file_order.iter().position(|f| f == &loc.file));
        for finding in &mut self.findings {
            let affected = match (&rec_loc, &finding.location, finding.statement_index) {
                (None, _, _) => true,
                (Some(loc), Some(floc), Some(fstmt)) => match rec_scope {
                    crate::_internal::analysis::evidence::EvidenceScope::Chain => {
                        if floc.file == loc.file {
                            fstmt > loc.statement_index
                        } else {
                            // Compare against the migration chain file order rather than `self.findings`
                            // order (which is sorted by tier); taint conservatively if order is absent.
                            match (
                                loc_file_pos,
                                self.file_order.iter().position(|f| f == &floc.file),
                            ) {
                                (Some(loc_pos), Some(finding_pos)) => finding_pos > loc_pos,
                                _ => true,
                            }
                        }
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
