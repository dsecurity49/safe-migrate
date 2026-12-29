//! Stable, supported Rust API for safe-migrate.
//!
//! The public API deliberately owns its configuration, baseline, and report
//! types. The analyzer implementation and its mutable schema model remain
//! crate-private implementation details.
//!
//! ```no_run
//! # #[cfg(feature = "cache-io")]
//! # fn main() -> Result<(), safe_migrate::api::Error> {
//! use safe_migrate::api::{self, Baseline, Config};
//! use std::path::Path;
//! let config = Config::load_from_file(Path::new("safe-migrate.toml"))?;
//! let baseline = Baseline::load_optional(Path::new(".safe-migrate.cache"), &config)?;
//! let outcome = api::analyze(&config, "001.sql", "CREATE TABLE users (id bigint);", &baseline)?;
//! if outcome.should_halt() {
//!     eprintln!("{}", outcome.markdown());
//! }
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "cache-io"))]
//! # fn main() {}
//! ```
//!
//! ```compile_fail
//! // Internal state-machine types are intentionally not a downstream API.
//! use safe_migrate::_internal::analysis::state::AnalysisState;
//! ```
//!
//! Analysis outcomes preserve their internal reporting invariants:
//!
//! ```compile_fail
//! # use safe_migrate::api::{self, Baseline, Config};
//! # fn example() -> Result<(), api::Error> {
//! let config = Config::default();
//! let baseline = Baseline::unavailable();
//! let mut outcome = api::analyze(&config, "001.sql", "", &baseline)?;
//! outcome.findings.clear();
//! # Ok(())
//! # }
//! ```

pub(crate) mod config;

pub use config::{Config, FrameworkPreset, RuleConfig};

/// Current schema version emitted by [`AnalysisOutcome::json`].
pub const REPORT_SCHEMA_VERSION: u32 = InternalReporter::JSON_SCHEMA_VERSION;

use crate::_internal::analysis::evidence as internal_evidence;
use crate::_internal::analysis::outcome::AnalysisOutcome as InternalOutcome;
use crate::_internal::analysis::state::{
    AnalysisState as InternalAnalysisState, Confidence as InternalConfidence,
};
use crate::_internal::db::cache::{
    CACHE_FORMAT_VERSION, CACHE_MAGIC, DbCache as InternalDbCache, DbCacheVersioned,
    MAX_CACHE_DECODE_BYTES,
};
#[cfg(feature = "cache-io")]
use crate::_internal::db::cache_file::{
    decode_hex_key, is_encrypted_cache_bytes, read_cache_bytes, unprotect_cache_bytes,
    unprotect_cache_bytes_with_key,
};
use crate::_internal::engine::engine::SafeMigrateEngine;
use crate::_internal::model::function::RoutineKind;
use crate::_internal::model::relation::RelationKind;
use crate::_internal::report::reporter::{
    Reporter as InternalReporter, Verdict as InternalVerdict,
};
use crate::_internal::report::violations::{
    ObjectKind as InternalObjectKind, ReportFinding as InternalFinding,
    ViolationTier as InternalTier,
};
use crate::_internal::rules::registry::{
    self, RuleConfigurationField as InternalRuleConfigurationField,
};
use serde::Serialize;
use std::fmt;
use std::io::Read;
#[cfg(any(feature = "cache-io", feature = "sync"))]
use std::path::Path;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(any(feature = "cache-io", feature = "sync"))]
use zeroize::Zeroize;
#[cfg(feature = "cache-io")]
use zeroize::Zeroizing;

/// Broad category of a supported API failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Configuration could not be read, parsed, or validated.
    Configuration,
    /// A baseline could not be read, authenticated, decoded, or validated.
    Cache,
    /// A requested primary rule ID does not exist.
    UnknownRule,
    /// One or more SQL sources could not be analyzed.
    Analysis,
    /// A report could not be rendered or presented.
    Report,
    /// PostgreSQL metadata synchronization failed.
    Sync,
}

/// Error returned by the supported API.
///
/// The stable [`ErrorKind`] supports programmatic handling while [`Self::message`]
/// and [`std::error::Error::source`] retain diagnostic detail.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Error {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            source: None,
        }
    }

    fn with_source(
        kind: ErrorKind,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }

    #[cfg(any(feature = "cli", feature = "sync", feature = "cache-io"))]
    fn with_anyhow_source(
        kind: ErrorKind,
        message: impl Into<String>,
        source: anyhow::Error,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            source: Some(source.into_boxed_dyn_error()),
        }
    }

    fn configuration(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Configuration, message)
    }

    fn cache(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Cache, message)
    }

    fn analysis(errors: Vec<String>) -> Self {
        Self::new(ErrorKind::Analysis, errors.join("; "))
    }

    /// Return the stable category of this failure.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Return the operation context without its category prefix.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self {
                kind: ErrorKind::Configuration,
                message,
                ..
            } => write!(formatter, "invalid configuration: {message}"),
            Self {
                kind: ErrorKind::Cache,
                message,
                ..
            } => write!(formatter, "invalid baseline cache: {message}"),
            Self {
                kind: ErrorKind::UnknownRule,
                message,
                ..
            } => write!(formatter, "unknown primary rule: {message}"),
            Self {
                kind: ErrorKind::Analysis,
                message,
                ..
            } => write!(formatter, "analysis failed: {message}"),
            Self {
                kind: ErrorKind::Report,
                message,
                ..
            } => write!(formatter, "report failed: {message}"),
            Self {
                kind: ErrorKind::Sync,
                message,
                ..
            } => write!(formatter, "baseline sync failed: {message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

/// Validated PostgreSQL connection input for embedded synchronization.
///
/// Its debug representation is always redacted. Connections must target
/// localhost, a Unix socket, or a remote host using `rustls` TLS
/// (`sslmode=require|verify-ca|verify-full`), matching the CLI security boundary.
#[cfg(feature = "sync")]
pub struct DatabaseUrl(String);

#[cfg(feature = "sync")]
impl DatabaseUrl {
    /// Validate and retain a PostgreSQL connection string without connecting.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Configuration`] for empty, malformed, or plaintext
    /// remote connection strings.
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let mut value = value.into();
        if let Err(error) = crate::_internal::sync::validate_database_url(&value) {
            value.zeroize();
            let message = error.to_string();
            return Err(Error::with_anyhow_source(
                ErrorKind::Configuration,
                message,
                error,
            ));
        }
        Ok(Self(value))
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

#[cfg(feature = "sync")]
impl fmt::Debug for DatabaseUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DatabaseUrl([REDACTED])")
    }
}

#[cfg(feature = "sync")]
impl Drop for DatabaseUrl {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Validated 256-bit key for encrypted baseline caches.
///
/// Key material is never exposed through formatting or serialization.
#[cfg(feature = "cache-io")]
pub struct CacheKey(zeroize::Zeroizing<[u8; 32]>);

#[cfg(feature = "cache-io")]
impl CacheKey {
    /// Retain an already decoded 256-bit cache key.
    pub fn from_bytes(value: [u8; 32]) -> Self {
        Self(zeroize::Zeroizing::new(value))
    }

    /// Decode a 64-character hexadecimal cache key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Configuration`] when the value is not exactly 32
    /// bytes of hexadecimal key material.
    pub fn from_hex(value: &str) -> Result<Self, Error> {
        decode_hex_key(value.trim())
            .map(Self)
            .map_err(|error| Error::configuration(error.to_string()))
    }

    fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

#[cfg(feature = "cache-io")]
impl fmt::Debug for CacheKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CacheKey([REDACTED])")
    }
}

#[cfg(feature = "cache-io")]
impl Drop for CacheKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(feature = "cache-io")]
impl From<[u8; 32]> for CacheKey {
    fn from(value: [u8; 32]) -> Self {
        Self::from_bytes(value)
    }
}

/// Confidence in the final migration result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum Confidence {
    /// The result is fully supported by the available modeled evidence.
    Exact,
    /// At least one relevant fact was unavailable or could not be modeled exactly.
    Tainted,
}

/// How well-supported a single finding is by the evidence behind it.
///
/// Separate from [`Confidence`], which describes the run as a whole. Reduced
/// certainty never reduces severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[non_exhaustive]
pub enum Certainty {
    /// Proven from observed evidence.
    Exact,
    /// Decided under an asserted input rather than an observed one. Reported
    /// rather than suppressed, because a false negative cannot be
    /// self-remediated by the reader.
    Assumed,
    /// Partially supported: a relevant fact was unavailable or unmodeled.
    Tainted,
}

impl std::fmt::Display for Certainty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Certainty::Exact => write!(f, "exact"),
            Certainty::Assumed => write!(f, "assumed"),
            Certainty::Tainted => write!(f, "tainted"),
        }
    }
}

impl Certainty {
    /// Whether the evidence is certain.
    pub fn is_exact(&self) -> bool {
        matches!(self, Self::Exact)
    }
}

/// Stable severity assigned to a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[non_exhaustive]
pub enum Tier {
    /// Blocking safety problem.
    Tier1,
    /// Risk requiring explicit review.
    Tier2,
    /// Informational or operability guidance.
    Tier3,
}

/// Stable category of the database object associated with a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[non_exhaustive]
pub enum ObjectKind {
    /// A table.
    Table,
    /// An index.
    Index,
    /// A view.
    View,
    /// A materialized view.
    MaterializedView,
    /// A function.
    Function,
    /// A procedure.
    Procedure,
    /// A trigger.
    Trigger,
    /// A sequence.
    Sequence,
    /// A schema.
    Schema,
    /// A database role.
    Role,
    /// A logical replication publication.
    Publication,
    /// A logical replication subscription.
    Subscription,
    /// A database.
    Database,
    /// A domain.
    Domain,
    /// A row-level security policy.
    Policy,
    /// A PostgreSQL type.
    Type,
    /// An extension.
    Extension,
    /// Object whose identity is opaque to the analyzer.
    Opaque,
    /// Unknown object category.
    Unknown,
}

/// Overall deployment verdict derived from all findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[non_exhaustive]
pub enum Verdict {
    /// At least one Tier 1 finding blocks deployment.
    #[serde(rename = "HALT")]
    Halt,
    /// At least one Tier 2 finding requires review and no Tier 1 finding exists.
    #[serde(rename = "CAUTIOUS")]
    Cautious,
    /// Only non-blocking findings exist, including an irreversible operation.
    #[serde(rename = "SAFE WITH RISK")]
    SafeWithRisk,
    /// No modeled blocking or irreversible finding exists.
    #[serde(rename = "SAFE")]
    Safe,
}

impl Verdict {
    /// Return the stable human and JSON report label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Halt => "HALT",
            Self::Cautious => "CAUTIOUS",
            Self::SafeWithRisk => "SAFE WITH RISK",
            Self::Safe => "SAFE",
        }
    }
}

/// Counts of findings by severity tier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[non_exhaustive]
pub struct FindingSummary {
    /// Total number of findings.
    pub total: usize,
    /// Number of blocking Tier 1 findings.
    pub tier1: usize,
    /// Number of review-required Tier 2 findings.
    pub tier2: usize,
    /// Number of informational Tier 3 findings.
    pub tier3: usize,
}

/// Stable reason why analysis had to be conservative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EvidenceCode {
    /// No synchronized database baseline was supplied.
    BaselineUnavailable,
    /// The supplied baseline exceeded the configured maximum age.
    BaselineStale,
    /// A required catalog family was absent from the baseline.
    CatalogCoverageIncomplete,
    /// The parser accepted a statement for which no typed extractor exists.
    UnsupportedStatement,
    /// The statement was recognized but some behavior could not be modeled.
    UnsupportedSemantics,
    /// An object reference could not be resolved exactly.
    UnresolvedReference,
    /// The relevant object state could not be proven.
    UnknownObjectState,
    /// Transaction state became uncertain.
    TransactionStateUnknown,
    /// The transaction was aborted before the statement could run.
    TransactionAborted,
    /// A state transition was deliberately treated as opaque.
    UnmodeledState,
}

/// Whether evidence affects one statement or the entire migration chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EvidenceScope {
    /// Evidence applies to one statement.
    Statement,
    /// Evidence applies to the complete ordered migration chain.
    Chain,
}

/// Location of conservative-analysis evidence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[non_exhaustive]
pub struct EvidenceLocation {
    /// Source filename supplied by the caller.
    pub file: String,
    /// One-based statement position within the source file.
    pub statement_index: usize,
}

/// Stable explanation for a conservative analysis decision.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[non_exhaustive]
pub struct Evidence {
    /// Machine-readable reason code.
    pub code: EvidenceCode,
    /// Portion of the analysis affected by this evidence.
    pub scope: EvidenceScope,
    /// Human-readable explanation without SQL or credentials.
    pub summary: String,
    /// Source location when the evidence belongs to one statement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<EvidenceLocation>,
}

/// One-based source position of a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct SourceLocation {
    /// Source filename supplied by the caller.
    pub file: String,
    /// One-based source line.
    pub line: usize,
    /// One-based source column.
    pub column: usize,
}

/// A source-aware, machine-readable migration finding.
///
/// Per-occurrence fields only. Rule metadata (title, summary) is not repeated
/// here; look the `rule_id` up in the report's `rules` catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Finding {
    /// Stable primary rule identifier.
    pub rule_id: String,
    /// Stable database-object category.
    pub object_kind: ObjectKind,
    /// Qualified object name when known.
    pub object_name: String,
    /// A property of the operation alone; see [`Finding::certainty`].
    pub tier: Tier,
    /// Explanation of the detected risk.
    pub reason: String,
    /// Recommended remediation.
    pub recipe: String,
    /// SQL statement associated with the finding, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    /// Source line and column, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<SourceLocation>,
    /// One-based statement position within the source file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_index: Option<usize>,
    /// How well-supported this finding is by the evidence behind it. Reduced
    /// certainty never reduces severity. Reported only when it is not exact.
    #[serde(skip_serializing_if = "Certainty::is_exact")]
    pub certainty: Certainty,
}

/// One named SQL migration in its intended analysis order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    filename: String,
    sql: String,
}

impl Migration {
    /// Create one named SQL migration for [`analyze_chain`].
    pub fn new(filename: impl Into<String>, sql: impl Into<String>) -> Self {
        let mut sql = sql.into();
        if let Some(stripped) = sql.strip_prefix('\u{feff}') {
            sql = stripped.to_owned();
        }
        Self {
            filename: filename.into(),
            sql,
        }
    }

    /// Return the migration's source name, used in finding locations.
    pub fn filename(&self) -> &str {
        &self.filename
    }

    /// Return the SQL source submitted for analysis.
    pub fn sql(&self) -> &str {
        &self.sql
    }
}

/// A rule that could not state a finding, either for want of evidence or
/// because the operation is outside its modeled scope. Nothing is wrong with
/// the migration; these are the checks that did not run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct NotEvaluated {
    /// Rule that could not be evaluated.
    pub rule_id: String,
    /// Tier this rule would have produced had it been evaluable.
    pub tier: Tier,
    /// Why the rule could not evaluate this statement.
    pub cause: String,
    /// SQL statement the rule could not judge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    /// What would make this rule evaluable, or what to review manually.
    pub recipe: String,
    /// Out-of-scope schemas the boundary query observed for this rule.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_schemas: Vec<String>,
}

impl From<&crate::_internal::report::violations::NotEvaluated> for NotEvaluated {
    fn from(value: &crate::_internal::report::violations::NotEvaluated) -> Self {
        Self {
            rule_id: value.rule_id.to_owned(),
            tier: value.tier.clone().into(),
            cause: value.cause.as_str().to_owned(),
            sql: value.sql.clone(),
            recipe: value.recipe.clone(),
            missing_schemas: value.missing_schemas.clone(),
        }
    }
}

/// Verdict, findings, evidence, and the checks that did not run.
#[derive(Clone)]
pub struct AnalysisOutcome {
    findings: Vec<Finding>,
    confidence: Confidence,
    evidence: Vec<Evidence>,
    baseline: BaselineReport,
    /// Rules that could not state a finding, including operations outside
    /// their modeled scope.
    not_evaluated: Vec<crate::_internal::report::violations::NotEvaluated>,
    inner: InternalOutcome<InternalFinding>,
}

impl fmt::Debug for AnalysisOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnalysisOutcome")
            .field("findings", &self.findings)
            .field("confidence", &self.confidence)
            .field("evidence", &self.evidence)
            .field("baseline", &self.baseline)
            .finish()
    }
}

impl AnalysisOutcome {
    /// Return findings in deterministic report order.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Return the confidence of the complete analysis.
    pub fn confidence(&self) -> Confidence {
        self.confidence
    }

    /// Return the evidence explaining conservative analysis decisions.
    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }

    /// Rules that could not state a finding because the evidence they need was
    /// unavailable or the operation is outside their modeled scope, each with
    /// the cause and what would resolve or clarify it.
    pub fn not_evaluated(&self) -> Vec<NotEvaluated> {
        self.not_evaluated.iter().map(NotEvaluated::from).collect()
    }

    /// Return the baseline provenance attached to every report format.
    pub fn baseline(&self) -> &BaselineReport {
        &self.baseline
    }

    /// Return whether any finding is a blocking Tier 1 result.
    pub fn should_halt(&self) -> bool {
        self.verdict() == Verdict::Halt
    }

    /// Return the overall deployment verdict.
    pub fn verdict(&self) -> Verdict {
        crate::_internal::report::reporter::compute_verdict_with_iter(
            self.inner.findings.iter().map(|finding| &finding.violation),
            &self.not_evaluated,
        )
        .into()
    }

    /// Return the canonical deployment recommendation for this result.
    pub fn recommendation(&self) -> &'static str {
        crate::_internal::report::reporter::compute_verdict_with_iter(
            self.inner.findings.iter().map(|finding| &finding.violation),
            &self.not_evaluated,
        )
        .recommendation(&self.inner.confidence)
    }

    /// Return finding counts by severity tier.
    pub fn summary(&self) -> FindingSummary {
        self.findings.iter().fold(
            FindingSummary {
                total: self.findings.len(),
                ..FindingSummary::default()
            },
            |mut summary, finding| {
                match finding.tier {
                    Tier::Tier1 => summary.tier1 += 1,
                    Tier::Tier2 => summary.tier2 += 1,
                    Tier::Tier3 => summary.tier3 += 1,
                }
                summary
            },
        )
    }

    /// Render the stable JSON report consumed by automation.
    pub fn json(&self) -> serde_json::Value {
        let not_evaluated = self.not_evaluated();
        let mut report = InternalReporter::json_outcome_with_locations_and_not_evaluated(
            &self.inner,
            &self.not_evaluated,
            &not_evaluated,
        );
        report["baseline"] = serde_json::to_value(&self.baseline)
            .expect("API-owned baseline report is always serializable");
        report
    }

    /// Render the Markdown report used in pull-request summaries.
    pub fn markdown(&self) -> String {
        let mut report = InternalReporter::markdown_outcome(&self.inner, &self.not_evaluated);
        report.push_str("\n## Baseline\n\n");
        report.push_str(&format!(
            "- **Status:** `{}`\n- **Automatic sync:** `{}`\n",
            self.baseline.status.label(),
            self.baseline.auto_sync.label()
        ));
        if let Some(source_database) = &self.baseline.source_database {
            report.push_str(&format!(
                "- **Source database:** `{}`\n",
                markdown_inline_code(source_database)
            ));
        }
        if let Some(schemas) = &self.baseline.schemas {
            report.push_str(&format!(
                "- **Schemas:** `{}`\n",
                markdown_inline_code(&schemas.join(", "))
            ));
        }
        report.push_str(&format!(
            "- **Observed lock timeout:** `{}`\n- **Observed statement timeout:** `{}`\n",
            format_timeout(self.baseline.observed_settings.lock_timeout_ms),
            format_timeout(self.baseline.observed_settings.statement_timeout_ms)
        ));
        report
    }

    /// Print the human report and return whether it contains a halt result.
    pub fn print_human(&self) -> bool {
        InternalReporter::print_outcome(&self.inner, &self.not_evaluated, false)
    }

    /// As [`print_human`](Self::print_human), without ANSI styling.
    pub fn print_human_without_color(&self) -> bool {
        InternalReporter::print_outcome(&self.inner, &self.not_evaluated, true)
    }

    /// Run the terminal report viewer.
    #[cfg(feature = "cli")]
    pub fn run_interactive(&self) -> Result<(), Error> {
        crate::_internal::report::interactive::run_interactive(
            &self.inner.findings,
            &self.inner.confidence,
            &self.not_evaluated,
        )
        .map_err(|error| {
            let message = error.to_string();
            Error::with_anyhow_source(ErrorKind::Report, message, error)
        })
    }

    /// Add explicit conservative evidence before rendering an outcome.
    ///
    /// This is useful for callers that know a prerequisite was unavailable
    /// outside safe-migrate's SQL analysis.
    pub fn with_evidence(mut self, code: EvidenceCode, scope: EvidenceScope) -> Self {
        self.inner = self
            .inner
            .with_evidence(internal_evidence::EvidenceRecord::new(
                code.into(),
                scope.into(),
            ));
        self.findings = self.inner.findings.iter().map(Finding::from).collect();
        self.evidence = self.inner.evidence.iter().map(Evidence::from).collect();
        self.confidence = self.inner.confidence.clone().into();
        self
    }

    /// Attach the result of a caller-managed automatic baseline refresh.
    pub fn with_auto_sync_status(mut self, status: AutoSyncStatus) -> Self {
        self.baseline.auto_sync = status;
        self
    }
}

impl AnalysisOutcome {
    fn from_internal(inner: InternalOutcome<InternalFinding>, baseline: BaselineReport) -> Self {
        Self {
            findings: inner.findings.iter().map(Finding::from).collect(),
            confidence: inner.confidence.clone().into(),
            evidence: inner.evidence.iter().map(Evidence::from).collect(),
            baseline,
            not_evaluated: Vec::new(),
            inner,
        }
    }
}

#[derive(Clone)]
enum BaselinePayload {
    Unavailable(InternalDbCache),
    Validated(crate::_internal::db::cache::ValidatedDbCache),
}

impl BaselinePayload {
    fn as_cache(&self) -> &InternalDbCache {
        match self {
            Self::Unavailable(cache) => cache,
            Self::Validated(validated) => validated.as_cache(),
        }
    }
}

/// Opaque, validated database baseline used for analysis.
#[derive(Clone)]
pub struct Baseline {
    inner: BaselinePayload,
    available: bool,
    encrypted: bool,
    format_version: Option<u32>,
    format_minor_version: Option<u32>,
    path: Option<std::path::PathBuf>,
}

impl fmt::Debug for Baseline {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Baseline")
            .field("inspection", &self.inspect())
            .finish()
    }
}

impl Default for Baseline {
    fn default() -> Self {
        Self::unavailable()
    }
}

impl Baseline {
    /// Use conservative assumptions when no synchronized baseline exists.
    pub fn unavailable() -> Self {
        Self {
            inner: BaselinePayload::Unavailable(InternalDbCache::new()),
            available: false,
            encrypted: false,
            format_version: None,
            format_minor_version: None,
            path: None,
        }
    }

    /// Decode an uncompressed `SMCACHE15` baseline payload from in-memory bytes.
    ///
    /// Intended for embedded and WebAssembly callers that supply a pre-synced
    /// baseline without filesystem access, zstd decompression, or disk encryption.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Cache`] when the magic header, format version,
    /// decoded-size limit, trailing-byte check, or semantic validation fails.
    pub fn from_uncompressed_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (inner, format_version, format_minor_version) =
            decode_uncompressed_cache_reader("<memory>", std::io::Cursor::new(bytes))?;
        Ok(Self {
            inner: BaselinePayload::Validated(inner),
            available: true,
            encrypted: false,
            format_version: Some(format_version),
            format_minor_version: Some(format_minor_version),
            path: None,
        })
    }

    /// Encode this baseline as uncompressed `SMCACHE15` bytes suitable for
    /// [`Baseline::from_uncompressed_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Cache`] when the baseline is unavailable or
    /// serialization fails.
    pub fn to_uncompressed_bytes(&self) -> Result<Vec<u8>, Error> {
        if !self.available {
            return Err(Error::cache(
                "cannot serialize an unavailable baseline; load or sync a baseline first",
            ));
        }
        let versioned = DbCacheVersioned::current(self.inner.as_cache().clone());
        let codec = bincode::config::standard().with_variable_int_encoding();
        let mut bytes = Vec::from(CACHE_MAGIC);
        let payload = bincode::serde::encode_to_vec(&versioned, codec).map_err(|error| {
            Error::with_source(
                ErrorKind::Cache,
                format!("failed to encode baseline cache: {error}"),
                error,
            )
        })?;
        bytes.extend_from_slice(&payload);
        Ok(bytes)
    }

    /// Load a synchronized cache, validate its structure, and keep its internal
    /// representation opaque to callers.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Cache`] when the file cannot be read, its encryption
    /// configuration or key is wrong, or its encoded contents fail validation.
    #[cfg(feature = "cache-io")]
    pub fn load(path: &Path, config: &Config) -> Result<Self, Error> {
        let (inner, format_version, format_minor_version, encrypted) =
            decode_cache(path, config.cache_encryption())?;
        Ok(Self {
            inner: BaselinePayload::Validated(inner),
            available: true,
            encrypted,
            format_version: Some(format_version),
            format_minor_version: Some(format_minor_version),
            path: Some(path.to_path_buf()),
        })
    }

    /// Load an encrypted baseline with key material supplied by the caller.
    ///
    /// This entry point avoids process-global environment mutation in embedded
    /// and concurrent applications.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Configuration`] when cache encryption is disabled,
    /// or [`ErrorKind::Cache`] when the cache cannot be authenticated or decoded.
    #[cfg(feature = "cache-io")]
    pub fn load_with_key(path: &Path, config: &Config, key: &CacheKey) -> Result<Self, Error> {
        require_cache_encryption(config)?;
        let (inner, format_version, format_minor_version, encrypted) =
            decode_cache_with_key(path, key)?;
        Ok(Self {
            inner: BaselinePayload::Validated(inner),
            available: true,
            encrypted,
            format_version: Some(format_version),
            format_minor_version: Some(format_minor_version),
            path: Some(path.to_path_buf()),
        })
    }

    /// Load a baseline when it exists, while preserving every other loading
    /// or validation failure.
    ///
    /// A missing path produces [`Baseline::unavailable`]. Every other error is
    /// returned, so callers cannot silently downgrade a damaged baseline.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Cache`] for any failure other than a missing file.
    #[cfg(feature = "cache-io")]
    pub fn load_optional(path: &Path, config: &Config) -> Result<Self, Error> {
        match std::fs::metadata(path) {
            Ok(_) => Self::load(path, config),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::unavailable()),
            Err(error) => Err(Error::with_source(
                ErrorKind::Cache,
                format!("failed to inspect {}", path.display()),
                error,
            )),
        }
    }

    /// Load an explicitly keyed baseline when it exists.
    ///
    /// A missing path produces [`Baseline::unavailable`]. Every other error is
    /// returned, including authentication and decoding failures.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Configuration`] when cache encryption is disabled,
    /// or [`ErrorKind::Cache`] for any failure other than a missing file.
    #[cfg(feature = "cache-io")]
    pub fn load_optional_with_key(
        path: &Path,
        config: &Config,
        key: &CacheKey,
    ) -> Result<Self, Error> {
        require_cache_encryption(config)?;
        match std::fs::metadata(path) {
            Ok(_) => Self::load_with_key(path, config, key),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::unavailable()),
            Err(error) => Err(Error::with_source(
                ErrorKind::Cache,
                format!("failed to inspect {}", path.display()),
                error,
            )),
        }
    }

    /// Return whether this value contains a synchronized baseline.
    pub fn is_available(&self) -> bool {
        self.available
    }

    /// Return whether the baseline is older than the supplied number of days.
    ///
    /// On `wasm32` targets without a host wall clock, staleness cannot be
    /// measured and this method returns `false`.
    pub fn is_stale(&self, stale_days: u64) -> bool {
        let Some(now) = now_unix_seconds() else {
            return false;
        };
        self.available
            && self
                .inner
                .as_cache()
                .metadata
                .created_at_unix_secs
                .is_none_or(|created_at| {
                    now.checked_sub(created_at)
                        .is_none_or(|age| age > stale_days.saturating_mul(24 * 60 * 60))
                })
    }

    /// Return a redacted, serializable description of baseline contents.
    pub fn inspect(&self) -> BaselineInspection {
        BaselineInspection::from_baseline(self)
    }

    fn report(&self, stale_days: u64) -> BaselineReport {
        BaselineReport {
            status: if !self.available {
                BaselineStatus::Unavailable
            } else if self.is_stale(stale_days) {
                BaselineStatus::Stale
            } else {
                BaselineStatus::Available
            },
            created_at_unix_secs: self.inner.as_cache().metadata.created_at_unix_secs,
            source_database: self.inner.as_cache().metadata.source_database.clone(),
            schemas: self.inner.as_cache().metadata.schemas.clone(),
            auto_sync: AutoSyncStatus::NotRequested,
            observed_settings: ObservedSettings {
                lock_timeout_ms: self
                    .available
                    .then_some(self.inner.as_cache().metadata.source_lock_timeout_ms),
                statement_timeout_ms: self
                    .available
                    .then_some(self.inner.as_cache().metadata.source_statement_timeout_ms),
            },
        }
    }
}

#[cfg(feature = "cache-io")]
fn decode_cache(
    path: &Path,
    cache_encryption: bool,
) -> Result<
    (
        crate::_internal::db::cache::ValidatedDbCache,
        u32,
        u32,
        bool,
    ),
    Error,
> {
    let encoded = read_cache_bytes(path).map_err(|error| {
        let detail = error.to_string();
        Error::with_anyhow_source(
            ErrorKind::Cache,
            format!("failed to read {}: {detail}", path.display()),
            error,
        )
    })?;
    let encrypted = is_encrypted_cache_bytes(&encoded);
    let decrypted = unprotect_cache_bytes(encoded, cache_encryption).map_err(|error| {
        let detail = error.to_string();
        Error::with_anyhow_source(
            ErrorKind::Cache,
            format!("failed to unlock {}: {detail}", path.display()),
            error,
        )
    })?;
    decode_cache_payload(path, decrypted, encrypted)
}

/// Decode a compressed cache payload, enforcing the magic header, format
/// version, decoded-size limit, and absence of trailing data.
#[cfg(feature = "cache-io")]
fn decode_cache_payload(
    path: &Path,
    decrypted: Zeroizing<Vec<u8>>,
    encrypted: bool,
) -> Result<
    (
        crate::_internal::db::cache::ValidatedDbCache,
        u32,
        u32,
        bool,
    ),
    Error,
> {
    let decoder = zstd::stream::Decoder::new(std::io::Cursor::new(decrypted)).map_err(|error| {
        Error::with_source(
            ErrorKind::Cache,
            format!("{}: zstd initialization failed", path.display()),
            error,
        )
    })?;
    let label = path.display().to_string();
    let (cache, format_version, format_minor_version) =
        decode_uncompressed_cache_reader(&label, decoder)?;
    Ok((cache, format_version, format_minor_version, encrypted))
}

/// Decode an uncompressed `SMCACHE15` stream, enforcing the magic header,
/// format version, decoded-size limit, and absence of trailing data.
fn decode_uncompressed_cache_reader<R: Read>(
    source_label: &str,
    reader: R,
) -> Result<(crate::_internal::db::cache::ValidatedDbCache, u32, u32), Error> {
    let mut decoder = reader.take(MAX_CACHE_DECODE_BYTES as u64 + 1);
    let mut header = Vec::with_capacity(CACHE_MAGIC.len());
    decoder
        .by_ref()
        .take(CACHE_MAGIC.len() as u64)
        .read_to_end(&mut header)
        .map_err(|error| {
            Error::with_source(
                ErrorKind::Cache,
                format!("{source_label} is truncated or corrupted"),
                error,
            )
        })?;
    if header.len() < CACHE_MAGIC.len() && CACHE_MAGIC.starts_with(&header) {
        return Err(Error::cache(format!(
            "{source_label} is truncated or corrupted"
        )));
    }
    if header != CACHE_MAGIC {
        return Err(Error::cache(format!(
            "{source_label} uses an unsupported cache format; run `safe-migrate sync`"
        )));
    }
    let codec = bincode::config::standard()
        .with_variable_int_encoding()
        .with_limit::<MAX_CACHE_DECODE_BYTES>();
    let versioned: DbCacheVersioned = bincode::serde::decode_from_std_read(&mut decoder, codec)
        .map_err(|error| {
            let is_unknown_version_variant = match &error {
                bincode::error::DecodeError::UnexpectedVariant {
                    type_name: "DbCacheVersioned",
                    ..
                } => true,
                bincode::error::DecodeError::OtherString(msg) => {
                    msg.contains("expected variant index 0 <= i < ")
                }
                _ => false,
            };
            if is_unknown_version_variant {
                return Error::with_source(
                    ErrorKind::Cache,
                    format!(
                        "{source_label} uses an unsupported cache format; run `safe-migrate sync`"
                    ),
                    error,
                );
            }
            let detail = if matches!(&error, bincode::error::DecodeError::LimitExceeded) {
                format!(
                    "exceeds the {} MiB decoded-size limit",
                    MAX_CACHE_DECODE_BYTES / (1024 * 1024)
                )
            } else {
                error.to_string()
            };
            Error::with_source(
                ErrorKind::Cache,
                format!("{source_label} is corrupted (bincode): {detail}"),
                error,
            )
        })?;
    let remaining_before_trailing = decoder.limit();
    std::io::copy(&mut decoder, &mut std::io::sink()).map_err(|error| {
        Error::with_source(
            ErrorKind::Cache,
            format!("{source_label} is corrupted while decompressing"),
            error,
        )
    })?;
    let decompressed = (MAX_CACHE_DECODE_BYTES as u64 + 1) - decoder.limit();
    if decompressed > MAX_CACHE_DECODE_BYTES as u64 {
        return Err(Error::cache(format!(
            "{source_label} exceeds the {} MiB decoded-size limit",
            MAX_CACHE_DECODE_BYTES / (1024 * 1024)
        )));
    }
    if decoder.limit() != remaining_before_trailing {
        return Err(Error::cache(format!(
            "{source_label} contains trailing payload data"
        )));
    }
    let format_version = versioned.format_version();
    let format_minor_version = versioned.minor_version();
    if format_version != CACHE_FORMAT_VERSION {
        return Err(Error::cache(format!(
            "{source_label} has a mismatched cache format header"
        )));
    }
    let cache = versioned.into_validated_cache().map_err(Error::cache)?;
    Ok((cache, format_version, format_minor_version))
}

#[cfg(feature = "cache-io")]
fn decode_cache_with_key(
    path: &Path,
    key: &CacheKey,
) -> Result<
    (
        crate::_internal::db::cache::ValidatedDbCache,
        u32,
        u32,
        bool,
    ),
    Error,
> {
    let encoded = read_cache_bytes(path).map_err(|error| {
        let detail = error.to_string();
        Error::with_anyhow_source(
            ErrorKind::Cache,
            format!("failed to read {}: {detail}", path.display()),
            error,
        )
    })?;
    let decrypted = unprotect_cache_bytes_with_key(encoded, key.expose()).map_err(|error| {
        let detail = error.to_string();
        Error::with_anyhow_source(
            ErrorKind::Cache,
            format!("failed to unlock {}: {detail}", path.display()),
            error,
        )
    })?;
    decode_cache_payload(path, decrypted, true)
}

fn now_unix_seconds() -> Option<u64> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_secs())
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

#[cfg(feature = "cache-io")]
fn require_cache_encryption(config: &Config) -> Result<(), Error> {
    if config.cache_encryption() {
        Ok(())
    } else {
        Err(Error::configuration(
            "cache_encryption must be enabled when an explicit cache key is supplied",
        ))
    }
}

/// Session settings observed while synchronizing a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ObservedSettings {
    /// Effective `lock_timeout` in milliseconds.
    pub lock_timeout_ms: Option<u64>,
    /// Effective `statement_timeout` in milliseconds.
    pub statement_timeout_ms: Option<u64>,
}

/// Availability of the baseline used for an analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BaselineStatus {
    /// A fresh synchronized baseline was used.
    Available,
    /// A synchronized baseline older than the configured maximum was used.
    Stale,
    /// Analysis used conservative defaults without a synchronized baseline.
    Unavailable,
}

impl BaselineStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Stale => "stale",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Result of an optional caller-managed baseline refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AutoSyncStatus {
    /// No automatic refresh was requested.
    NotRequested,
    /// The caller refreshed the baseline before analysis.
    Refreshed,
    /// A requested refresh failed and analysis continued conservatively.
    Failed,
    /// The caller explicitly bypassed a configured refresh.
    Bypassed,
}

impl AutoSyncStatus {
    fn label(self) -> &'static str {
        match self {
            Self::NotRequested => "not_requested",
            Self::Refreshed => "refreshed",
            Self::Failed => "failed",
            Self::Bypassed => "bypassed",
        }
    }
}

/// Redacted baseline context included in every machine-readable report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct BaselineReport {
    /// Availability of the baseline used for analysis.
    pub status: BaselineStatus,
    /// Baseline creation time as Unix seconds.
    pub created_at_unix_secs: Option<u64>,
    /// Redacted source database name, when captured.
    pub source_database: Option<String>,
    /// Explicit synchronized schema scope, when configured.
    pub schemas: Option<Vec<String>>,
    /// Result of caller-managed automatic synchronization.
    pub auto_sync: AutoSyncStatus,
    /// Timeouts observed during synchronization.
    pub observed_settings: ObservedSettings,
}

/// Redacted object counts contained in a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct BaselineContents {
    /// Number of schemas.
    pub schemas: usize,
    /// Number of sequences.
    pub sequences: usize,
    /// Number of all relations.
    pub relations: usize,
    /// Number of tables.
    pub tables: usize,
    /// Number of views.
    pub views: usize,
    /// Number of materialized views.
    pub materialized_views: usize,
    /// Number of foreign tables.
    pub foreign_tables: usize,
    /// Number of relation columns.
    pub columns: usize,
    /// Number of indexes.
    pub indexes: usize,
    /// Number of foreign keys.
    pub foreign_keys: usize,
    /// Number of constraints.
    pub constraints: usize,
    /// Number of cached constraint-key records.
    pub constraint_keys: usize,
    /// Number of triggers.
    pub triggers: usize,
    /// Number of functions.
    pub functions: usize,
    /// Number of procedures.
    pub procedures: usize,
    /// Number of aggregates.
    pub aggregates: usize,
    /// Number of window functions.
    pub window_functions: usize,
    /// Number of publications.
    pub publications: usize,
    /// Number of subscriptions.
    pub subscriptions: usize,
    /// Number of PostgreSQL types.
    pub types: usize,
    /// Number of roles.
    pub roles: usize,
    /// Number of dependency edges.
    pub dependencies: usize,
    /// Number of inheritance edges.
    pub inheritances: usize,
    /// Number of extended statistics objects.
    pub extended_statistics: usize,
    /// Number of casts in the cast catalogue.
    pub casts: usize,
    /// Number of routine body dependency edges.
    pub routine_dependencies: usize,
}

/// Redacted baseline inspection suitable for display or serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct BaselineInspection {
    /// Whether a synchronized baseline is present.
    pub available: bool,
    /// Source cache path, when loaded from disk.
    pub path: Option<String>,
    /// On-disk cache format version, when a cache is present.
    pub format_version: Option<u32>,
    /// Minor cache format version (e.g. `0` for V14), when a cache is present.
    pub format_minor_version: Option<u32>,
    /// Whether the source cache was encrypted.
    pub encrypted: bool,
    /// Baseline creation time as Unix seconds.
    pub created_at_unix_secs: Option<u64>,
    /// Age of the baseline in seconds, or `None` when its timestamp is absent
    /// or lies in the future.
    pub age_seconds: Option<u64>,
    /// Redacted source database name.
    pub source_database: Option<String>,
    /// Explicit synchronized schema scope, when configured.
    pub schemas: Option<Vec<String>>,
    /// Catalog coverage captured by synchronization.
    pub coverage: BaselineCoverage,
    /// Effective PostgreSQL search path.
    pub search_path: Vec<String>,
    /// PostgreSQL numeric server version.
    pub postgresql_version_num: Option<u32>,
    /// Timeouts observed during synchronization.
    pub observed_settings: ObservedSettings,
    /// Redacted object counts.
    pub contents: BaselineContents,
}

/// Catalog families and schema scope represented by a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct BaselineCoverage {
    /// Whether all non-system or only explicitly selected schemas were read.
    pub schema_scope: BaselineSchemaScope,
    /// Stable names of captured catalog families.
    pub families: Vec<String>,
}

/// Schema scope captured when the baseline was synchronized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BaselineSchemaScope {
    /// All visible non-system schemas were synchronized.
    AllNonSystem,
    /// Synchronization was restricted to an explicit schema list.
    Explicit,
}

impl BaselineInspection {
    /// Summarizes object counts, catalog coverage, and server metadata from a loaded [`Baseline`] cache.
    fn from_baseline(baseline: &Baseline) -> Self {
        let cache = baseline.inner.as_cache();
        let mut tables = 0;
        let mut views = 0;
        let mut materialized_views = 0;
        let mut foreign_tables = 0;
        let mut columns = 0;
        let mut extended_statistics = 0;
        for relation in cache.relations.values() {
            columns += relation.columns.len();
            extended_statistics += relation.extended_statistics.len();
            match relation.kind {
                RelationKind::Table => tables += 1,
                RelationKind::View => views += 1,
                RelationKind::MaterializedView => materialized_views += 1,
                RelationKind::ForeignTable => foreign_tables += 1,
            }
        }
        let mut functions = 0;
        let mut procedures = 0;
        let mut aggregates = 0;
        let mut window_functions = 0;
        for routine in cache.functions.values() {
            match routine.routine_kind {
                RoutineKind::Function => functions += 1,
                RoutineKind::Procedure => procedures += 1,
                RoutineKind::Aggregate => aggregates += 1,
                RoutineKind::Window => window_functions += 1,
            }
        }
        Self {
            available: baseline.available,
            path: baseline
                .path
                .as_ref()
                .map(|path| path.display().to_string()),
            format_version: baseline.format_version,
            format_minor_version: baseline.format_minor_version,
            encrypted: baseline.encrypted,
            created_at_unix_secs: cache.metadata.created_at_unix_secs,
            age_seconds: now_unix_seconds().and_then(|now| {
                cache
                    .metadata
                    .created_at_unix_secs
                    .and_then(|created_at| now.checked_sub(created_at))
            }),
            source_database: cache.metadata.source_database.clone(),
            schemas: cache.metadata.schemas.clone(),
            coverage: BaselineCoverage {
                schema_scope: match cache.coverage.schema_scope {
                    crate::_internal::db::cache::SchemaCoverage::AllNonSystem => {
                        BaselineSchemaScope::AllNonSystem
                    }
                    crate::_internal::db::cache::SchemaCoverage::Explicit(_) => {
                        BaselineSchemaScope::Explicit
                    }
                },
                families: cache.coverage.family_names().map(str::to_owned).collect(),
            },
            search_path: cache.search_path.clone(),
            postgresql_version_num: cache.pg_version_num,
            observed_settings: ObservedSettings {
                lock_timeout_ms: baseline
                    .available
                    .then_some(cache.metadata.source_lock_timeout_ms),
                statement_timeout_ms: baseline
                    .available
                    .then_some(cache.metadata.source_statement_timeout_ms),
            },
            contents: BaselineContents {
                schemas: cache.schemas.len(),
                sequences: cache.sequences.len(),
                relations: cache.relations.len(),
                tables,
                views,
                materialized_views,
                foreign_tables,
                columns,
                indexes: cache.indexes.len(),
                foreign_keys: cache.foreign_keys.len(),
                constraints: cache.constraints.len(),
                constraint_keys: cache.constraint_keys.len(),
                triggers: cache.triggers.len(),
                functions,
                procedures,
                aggregates,
                window_functions,
                publications: cache.publications.len(),
                subscriptions: cache.subscriptions.len(),
                types: cache.types.len(),
                roles: cache.roles.len(),
                dependencies: cache.dependencies.len(),
                inheritances: cache.inheritances.len(),
                extended_statistics,
                casts: cache.casts.as_ref().map_or(0, |c| c.entries().len()),
                routine_dependencies: cache.routine_dependencies.len(),
            },
        }
    }
}

/// Descriptor and effective configuration of one primary rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Rule {
    /// Stable rule identifier.
    pub id: String,
    /// Human-readable rule title.
    pub title: String,
    /// Short description of the unsafe pattern.
    pub summary: String,
    /// Risk category.
    pub impact: String,
    /// Default severity before confidence adjustment.
    pub default_tier: Tier,
    /// Recommended remediation.
    pub recipe: String,
    /// Configuration fields accepted by this rule.
    pub supported_configuration_fields: Vec<RuleConfigurationField>,
    /// Whether the rule is enabled by default without explicit opt-in.
    pub default_enabled: bool,
    /// Whether the rule is enabled by the supplied configuration.
    pub enabled: bool,
    /// Effective Tier 1 row threshold when supported.
    pub tier1_threshold_rows: Option<u64>,
    /// Effective Tier 2 row threshold when supported.
    pub tier2_threshold_rows: Option<u64>,
}

/// Configuration field supported by an individual rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RuleConfigurationField {
    /// Enable or disable the rule.
    Disabled,
    /// Override its Tier 1 row threshold.
    Tier1ThresholdRows,
    /// Override its Tier 2 row threshold.
    Tier2ThresholdRows,
}

impl RuleConfigurationField {
    /// Return the `safe-migrate.toml` field name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Tier1ThresholdRows => "tier1_threshold_rows",
            Self::Tier2ThresholdRows => "tier2_threshold_rows",
        }
    }
}

/// Validate configuration against the rule catalog and sync settings.
///
/// # Errors
///
/// Returns [`ErrorKind::Configuration`] for unknown rule IDs, unsupported
/// per-rule settings, invalid thresholds, or an invalid schema scope.
pub fn validate_config(config: &Config) -> Result<(), Error> {
    if config.default_rows() == 0 {
        return Err(Error::configuration(
            "default_rows must be greater than zero",
        ));
    }
    if config.toast_width_threshold_bytes() <= 0 {
        return Err(Error::configuration(
            "toast_width_threshold_bytes must be greater than zero",
        ));
    }
    if let Some(assumed_version) = config.assumed_postgres_version()
        && !crate::_internal::db::cache::is_supported_postgres_version(assumed_version)
    {
        return Err(Error::configuration(
            "assume_pg_version must be a PostgreSQL 14–19 version number",
        ));
    }
    if let Some(target_database) = config.target_database()
        && target_database.trim().is_empty()
    {
        return Err(Error::configuration(
            "target_database must name a database when it is set",
        ));
    }
    config
        .validate_rule_ids(registry::primary_rule_ids())
        .and_then(|_| config.sync_schemas(None).map(|_| ()))?;
    registry::validate_rule_configuration(config).map_err(Error::configuration)
}

fn materialize_rule(config: &Config, descriptor: &registry::RuleDescriptor) -> Rule {
    Rule {
        id: descriptor.id.to_owned(),
        title: descriptor.title.to_owned(),
        summary: descriptor.summary.to_owned(),
        impact: descriptor.impact.to_owned(),
        default_tier: descriptor.default_tier().into(),
        recipe: descriptor.recipe().to_owned(),
        supported_configuration_fields: descriptor
            .supported_configuration_fields
            .iter()
            .copied()
            .map(RuleConfigurationField::from)
            .collect(),
        default_enabled: descriptor.default_enabled,
        enabled: registry::is_rule_enabled(config, descriptor),
        tier1_threshold_rows: descriptor
            .supports(InternalRuleConfigurationField::Tier1ThresholdRows)
            .then(|| config.rule_tier1_threshold(descriptor.id)),
        tier2_threshold_rows: descriptor
            .supports(InternalRuleConfigurationField::Tier2ThresholdRows)
            .then(|| config.rule_tier2_threshold(descriptor.id)),
    }
}

/// Return every primary rule with its effective configuration.
///
/// # Errors
///
/// Returns [`ErrorKind::Configuration`] when `config` is invalid.
pub fn rules(config: &Config) -> Result<Vec<Rule>, Error> {
    validate_config(config)?;
    Ok(registry::PRIMARY_RULES
        .iter()
        .map(|descriptor| materialize_rule(config, descriptor))
        .collect())
}

/// Look up one primary rule and include its effective configuration.
///
/// # Errors
///
/// Returns [`ErrorKind::Configuration`] when `config` is invalid, or
/// [`ErrorKind::UnknownRule`] when `rule_id` is not registered.
pub fn rule(config: &Config, rule_id: &str) -> Result<Rule, Error> {
    validate_config(config)?;
    let descriptor = registry::find_primary_rule(rule_id)
        .ok_or_else(|| Error::new(ErrorKind::UnknownRule, rule_id))?;
    Ok(materialize_rule(config, descriptor))
}

/// Synchronize PostgreSQL metadata into a cache that can later be loaded as a
/// [`Baseline`].
///
/// The connection is read from `DATABASE_URL` and must target localhost, a
/// Unix socket, or a remote host over TLS (`sslmode=require|verify-ca|verify-full`).
/// Encrypted caches read `SAFE_MIGRATE_CACHE_KEY` from the process environment.
///
/// # Errors
///
/// Returns [`ErrorKind::Configuration`] for invalid settings and
/// [`ErrorKind::Sync`] when the connection, catalog read, or durable cache
/// replacement fails.
#[cfg(feature = "sync")]
pub fn sync(out: &Path, config: &Config, schemas: Option<&[String]>) -> Result<(), Error> {
    validate_config(config)?;
    let schemas = config.sync_schemas(schemas)?;
    crate::_internal::sync::sync_cache(out, schemas, config.cache_encryption()).map_err(|error| {
        let message = error.to_string();
        Error::with_anyhow_source(ErrorKind::Sync, message, error)
    })
}

/// Synchronize PostgreSQL metadata using caller-owned secret material.
///
/// This is the embedded equivalent of [`sync`]. It never reads `DATABASE_URL`
/// or `SAFE_MIGRATE_CACHE_KEY` from the process environment. Pass a cache key
/// exactly when `cache_encryption` is enabled in `config`.
///
/// # Errors
///
/// Returns [`ErrorKind::Configuration`] for invalid settings or an inconsistent
/// cache-key choice, and [`ErrorKind::Sync`] for connection, catalog, or cache
/// replacement failures.
#[cfg(feature = "sync")]
pub fn sync_with_secrets(
    out: &Path,
    config: &Config,
    schemas: Option<&[String]>,
    database_url: &DatabaseUrl,
    cache_key: Option<&CacheKey>,
) -> Result<(), Error> {
    validate_config(config)?;
    match (config.cache_encryption(), cache_key) {
        (true, None) => {
            return Err(Error::configuration(
                "an explicit cache key is required when cache_encryption is enabled",
            ));
        }
        (false, Some(_)) => {
            return Err(Error::configuration(
                "an explicit cache key requires cache_encryption to be enabled",
            ));
        }
        _ => {}
    }
    let schemas = config.sync_schemas(schemas)?;
    crate::_internal::sync::sync_cache_with_secrets(
        out,
        schemas,
        database_url.expose(),
        cache_key.map(CacheKey::expose),
    )
    .map_err(|error| {
        let message = error.to_string();
        Error::with_anyhow_source(ErrorKind::Sync, message, error)
    })
}

/// Analyze a single migration against an opaque baseline.
///
/// # Errors
///
/// Returns [`ErrorKind::Configuration`], [`ErrorKind::Cache`], or
/// [`ErrorKind::Analysis`] when validation, state hydration, or SQL analysis
/// fails.
pub fn analyze(
    config: &Config,
    filename: impl Into<String>,
    sql: impl Into<String>,
    baseline: &Baseline,
) -> Result<AnalysisOutcome, Error> {
    analyze_chain(config, [Migration::new(filename, sql)], baseline)
}

/// Analyze an ordered migration chain against an opaque baseline.
///
/// # Errors
///
/// Returns [`ErrorKind::Configuration`], [`ErrorKind::Cache`], or
/// [`ErrorKind::Analysis`] when validation, state hydration, or SQL analysis
/// fails.
pub fn analyze_chain(
    config: &Config,
    migrations: impl IntoIterator<Item = Migration>,
    baseline: &Baseline,
) -> Result<AnalysisOutcome, Error> {
    validate_config(config)?;
    let baseline_unavailable = !baseline.available;
    let baseline_stale = baseline.is_stale(config.stale_stats_days());
    let files: Vec<(String, String)> = migrations
        .into_iter()
        .map(|migration| (migration.filename, migration.sql))
        .collect();
    let mut state = match &baseline.inner {
        BaselinePayload::Validated(validated) => {
            InternalAnalysisState::with_validated_baseline(validated.clone())
        }
        BaselinePayload::Unavailable(cache) => {
            InternalAnalysisState::with_baseline(cache.clone(), false)
        }
    }
    .with_asserted_pg_version(config.assumed_postgres_version());
    let engine = SafeMigrateEngine::new(config.clone());
    let inner = engine
        .analyze_chain_outcome_with_locations(&files, &mut state)
        .map_err(Error::analysis)?;
    let not_evaluated = state.not_evaluated().to_vec();
    let mut outcome =
        AnalysisOutcome::from_internal(inner, baseline.report(config.stale_stats_days()));
    outcome.not_evaluated = not_evaluated;
    if baseline_unavailable {
        outcome = outcome.with_evidence(EvidenceCode::BaselineUnavailable, EvidenceScope::Chain);
    } else if baseline_stale {
        outcome = outcome.with_evidence(EvidenceCode::BaselineStale, EvidenceScope::Chain);
    }
    Ok(outcome)
}

fn format_timeout(timeout_ms: Option<u64>) -> String {
    timeout_ms.map_or_else(|| "unknown".to_owned(), |value| format!("{value} ms"))
}

fn markdown_inline_code(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '`' => output.push('\''),
            '\r' | '\n' => output.push(' '),
            character if character.is_control() => output.extend(character.escape_default()),
            character => output.push(character),
        }
    }
    output
}

impl From<&InternalFinding> for Finding {
    fn from(finding: &InternalFinding) -> Self {
        let violation = &finding.violation;
        Self {
            rule_id: violation.rule_id.to_owned(),
            object_kind: (&violation.object_kind).into(),
            object_name: violation.object_name.clone(),
            tier: violation.tier.clone().into(),
            reason: violation.reason.clone(),
            recipe: violation.recipe.to_owned(),
            sql: violation.sql.clone(),
            location: finding.location.as_ref().map(|location| SourceLocation {
                file: location.file.clone(),
                line: location.line,
                column: location.column,
            }),
            statement_index: finding.statement_index,
            certainty: finding.certainty,
        }
    }
}

impl From<InternalConfidence> for Confidence {
    fn from(value: InternalConfidence) -> Self {
        match value {
            InternalConfidence::Exact => Self::Exact,
            InternalConfidence::Tainted => Self::Tainted,
        }
    }
}

impl From<InternalTier> for Tier {
    fn from(value: InternalTier) -> Self {
        match value {
            InternalTier::Tier1 => Self::Tier1,
            InternalTier::Tier2 => Self::Tier2,
            InternalTier::Tier3 => Self::Tier3,
        }
    }
}

impl From<InternalVerdict> for Verdict {
    fn from(value: InternalVerdict) -> Self {
        match value {
            InternalVerdict::Halt => Self::Halt,
            InternalVerdict::Cautious => Self::Cautious,
            InternalVerdict::SafeWithRisk => Self::SafeWithRisk,
            InternalVerdict::Safe => Self::Safe,
        }
    }
}

impl From<InternalRuleConfigurationField> for RuleConfigurationField {
    fn from(value: InternalRuleConfigurationField) -> Self {
        match value {
            InternalRuleConfigurationField::Disabled => Self::Disabled,
            InternalRuleConfigurationField::Tier1ThresholdRows => Self::Tier1ThresholdRows,
            InternalRuleConfigurationField::Tier2ThresholdRows => Self::Tier2ThresholdRows,
        }
    }
}

impl From<&InternalObjectKind> for ObjectKind {
    /// Converts an internal `InternalObjectKind` into the public API [`ObjectKind`].
    fn from(value: &InternalObjectKind) -> Self {
        match value {
            InternalObjectKind::Table => Self::Table,
            InternalObjectKind::Index => Self::Index,
            InternalObjectKind::View => Self::View,
            InternalObjectKind::MaterializedView => Self::MaterializedView,
            InternalObjectKind::Function => Self::Function,
            InternalObjectKind::Procedure => Self::Procedure,
            InternalObjectKind::Trigger => Self::Trigger,
            InternalObjectKind::Sequence => Self::Sequence,
            InternalObjectKind::Schema => Self::Schema,
            InternalObjectKind::Role => Self::Role,
            InternalObjectKind::Publication => Self::Publication,
            InternalObjectKind::Subscription => Self::Subscription,
            InternalObjectKind::Database => Self::Database,
            InternalObjectKind::Domain => Self::Domain,
            InternalObjectKind::Policy => Self::Policy,
            InternalObjectKind::Type => Self::Type,
            InternalObjectKind::Extension => Self::Extension,
            InternalObjectKind::Opaque => Self::Opaque,
            InternalObjectKind::Unknown => Self::Unknown,
        }
    }
}

impl From<&internal_evidence::EvidenceRecord> for Evidence {
    fn from(record: &internal_evidence::EvidenceRecord) -> Self {
        Self {
            code: record.code.into(),
            scope: record.scope.into(),
            summary: record.summary.to_owned(),
            location: record.location.as_ref().map(|location| EvidenceLocation {
                file: location.file.clone(),
                statement_index: location.statement_index,
            }),
        }
    }
}

impl From<internal_evidence::EvidenceCode> for EvidenceCode {
    fn from(value: internal_evidence::EvidenceCode) -> Self {
        match value {
            internal_evidence::EvidenceCode::BaselineUnavailable => Self::BaselineUnavailable,
            internal_evidence::EvidenceCode::BaselineStale => Self::BaselineStale,
            internal_evidence::EvidenceCode::CatalogCoverageIncomplete => {
                Self::CatalogCoverageIncomplete
            }
            internal_evidence::EvidenceCode::UnsupportedStatement => Self::UnsupportedStatement,
            internal_evidence::EvidenceCode::UnsupportedSemantics => Self::UnsupportedSemantics,
            internal_evidence::EvidenceCode::UnresolvedReference => Self::UnresolvedReference,
            internal_evidence::EvidenceCode::UnknownObjectState => Self::UnknownObjectState,
            internal_evidence::EvidenceCode::TransactionStateUnknown => {
                Self::TransactionStateUnknown
            }
            internal_evidence::EvidenceCode::TransactionAborted => Self::TransactionAborted,
            internal_evidence::EvidenceCode::UnmodeledState => Self::UnmodeledState,
            // Only used as a `not_evaluated` cause, not an evidence record.
            internal_evidence::EvidenceCode::LockPredictionUnavailable => Self::UnmodeledState,
        }
    }
}

impl From<EvidenceCode> for internal_evidence::EvidenceCode {
    fn from(value: EvidenceCode) -> Self {
        match value {
            EvidenceCode::BaselineUnavailable => Self::BaselineUnavailable,
            EvidenceCode::BaselineStale => Self::BaselineStale,
            EvidenceCode::CatalogCoverageIncomplete => Self::CatalogCoverageIncomplete,
            EvidenceCode::UnsupportedStatement => Self::UnsupportedStatement,
            EvidenceCode::UnsupportedSemantics => Self::UnsupportedSemantics,
            EvidenceCode::UnresolvedReference => Self::UnresolvedReference,
            EvidenceCode::UnknownObjectState => Self::UnknownObjectState,
            EvidenceCode::TransactionStateUnknown => Self::TransactionStateUnknown,
            EvidenceCode::TransactionAborted => Self::TransactionAborted,
            EvidenceCode::UnmodeledState => Self::UnmodeledState,
        }
    }
}

impl From<internal_evidence::EvidenceScope> for EvidenceScope {
    fn from(value: internal_evidence::EvidenceScope) -> Self {
        match value {
            internal_evidence::EvidenceScope::Statement => Self::Statement,
            internal_evidence::EvidenceScope::Chain => Self::Chain,
        }
    }
}

impl From<EvidenceScope> for internal_evidence::EvidenceScope {
    fn from(value: EvidenceScope) -> Self {
        match value {
            EvidenceScope::Statement => Self::Statement,
            EvidenceScope::Chain => Self::Chain,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn future_dated_baseline_is_not_treated_as_fresh() {
        let mut cache = crate::common::synced_cache();
        cache.metadata.created_at_unix_secs = Some(u64::MAX);
        let baseline = Baseline {
            inner: BaselinePayload::Validated(
                crate::_internal::db::cache::ValidatedDbCache::try_new(cache)
                    .expect("test cache should validate"),
            ),
            available: true,
            encrypted: false,
            format_version: Some(CACHE_FORMAT_VERSION),
            format_minor_version: Some(0),
            path: None,
        };

        assert!(baseline.is_stale(u64::MAX));
        assert_eq!(baseline.inspect().age_seconds, None);
    }

    #[test]
    fn markdown_inline_values_render_controls_inertly() {
        assert_eq!(
            markdown_inline_code("cache\x1b[2J\r\n`"),
            "cache\\u{1b}[2J  '"
        );
    }

    #[test]
    fn unknown_minor_cache_variant_reports_unsupported_format_instead_of_corruption() {
        let mut raw = crate::_internal::db::cache::CACHE_MAGIC.to_vec();
        raw.extend_from_slice(&[99, 0, 0, 0]);
        let err = Baseline::from_uncompressed_bytes(&raw)
            .expect_err("unknown DbCacheVersioned variant should fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("uses an unsupported cache format; run `safe-migrate sync`"),
            "unexpected error message: {msg}"
        );

        #[cfg(feature = "cache-io")]
        {
            let payload = zstd::stream::encode_all(std::io::Cursor::new(raw), 1)
                .expect("zstd encode should succeed");
            let err = decode_cache_payload(
                Path::new("future_minor.cache"),
                Zeroizing::new(payload),
                false,
            )
            .expect_err("unknown DbCacheVersioned variant should fail closed");
            assert!(
                err.to_string()
                    .contains("uses an unsupported cache format; run `safe-migrate sync`"),
                "unexpected error message: {err}"
            );
        }
    }

    #[test]
    fn uncompressed_baseline_round_trips_and_rejects_invalid_inputs() {
        let unavailable_err = Baseline::unavailable()
            .to_uncompressed_bytes()
            .expect_err("unavailable baseline must not serialize");
        assert_eq!(unavailable_err.kind(), ErrorKind::Cache);

        let mut cache = crate::common::synced_cache();
        cache.metadata.source_database = Some("demo_app".to_string());
        cache.metadata.created_at_unix_secs = now_unix_seconds();
        let original = Baseline {
            inner: BaselinePayload::Validated(
                crate::_internal::db::cache::ValidatedDbCache::try_new(cache)
                    .expect("test cache should validate"),
            ),
            available: true,
            encrypted: false,
            format_version: Some(CACHE_FORMAT_VERSION),
            format_minor_version: Some(0),
            path: None,
        };

        let bytes = original
            .to_uncompressed_bytes()
            .expect("available baseline should serialize");
        assert!(bytes.starts_with(CACHE_MAGIC));

        let decoded = Baseline::from_uncompressed_bytes(&bytes)
            .expect("serialized baseline should decode in memory");
        assert!(decoded.is_available());
        let inspection = decoded.inspect();
        assert_eq!(inspection.format_version, Some(CACHE_FORMAT_VERSION));
        assert_eq!(inspection.source_database.as_deref(), Some("demo_app"));
        assert!(!inspection.encrypted);

        let mut trailing = bytes.clone();
        trailing.push(0xAA);
        let trailing_err = Baseline::from_uncompressed_bytes(&trailing)
            .expect_err("trailing payload bytes must fail closed");
        assert_eq!(trailing_err.kind(), ErrorKind::Cache);
        assert!(trailing_err.to_string().contains("trailing payload data"));

        let truncated_err = Baseline::from_uncompressed_bytes(&CACHE_MAGIC[..4])
            .expect_err("truncated header must fail closed");
        assert_eq!(truncated_err.kind(), ErrorKind::Cache);
        assert!(truncated_err.to_string().contains("truncated or corrupted"));

        let legacy_err = Baseline::from_uncompressed_bytes(b"SMCACHE13legacy")
            .expect_err("legacy magic must fail closed");
        assert_eq!(legacy_err.kind(), ErrorKind::Cache);
        assert!(legacy_err.to_string().contains("unsupported cache format"));
    }
}
