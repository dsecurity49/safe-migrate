//! Core PostgreSQL catalog state machine ([`AnalysisState`] and [`LocalState`]).
//!
//! Tracks in-memory overlays for schemas, tables, views, indexes, constraints, sequences, types,
//! domains, functions, procedures, aggregates, roles, privileges, triggers, policies, publications,
//! subscriptions, extensions, casts, session settings, transaction undo logs, and analysis confidence.

use crate::_internal::analysis::evidence::{
    EvidenceCode, EvidenceLocation, EvidenceLog, EvidenceRecord, EvidenceScope,
};
use crate::_internal::analysis::graph::{DependencyEdge, DependencyGraph, DependencyKind};
use crate::_internal::analysis::mutations::Mutation;
use crate::_internal::analysis::namespace::{
    SESSION_TEMP_SCHEMA, SYSTEM_CATALOG_SCHEMA, SearchPathEntry, is_session_temp_schema,
};
use crate::_internal::analysis::settings::ScopedSetting;
use crate::_internal::analysis::transaction::{
    BaselineSet, NamespaceSnapshot, StateChange, TransactionFrame, TransactionFrameKind,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::CatalogCoverage;
use crate::_internal::db::cache::DbCache;
use crate::_internal::db::cache::ScopedDependencyEdge;
use crate::_internal::model::aggregate::AggregateCatalogue;
use crate::_internal::model::builtin_type::BuiltinTypeCatalogue;
use crate::_internal::model::cast::CastCatalogue;
use crate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use crate::_internal::model::data_type::ParsedDataType;
use crate::_internal::model::function::FunctionOverlay;
pub(crate) use crate::_internal::model::relation::RelationOverlay;
use crate::_internal::model::relation::{Persistence, Privilege, RelationKind};
use crate::_internal::model::replication::{SUBSCRIPTION_PARAMS, SubscriptionValue};
use crate::_internal::model::schema::SchemaOverlay;
use crate::_internal::model::sequence::SequenceOverlay;
use crate::_internal::model::trigger::TriggerOverlay;
use crate::_internal::model::types::{TypeKind, TypeOverlay, TypeState};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::Hash;

mod apply_cast;
mod apply_dml;
mod apply_extensibility;
mod apply_extension;
mod apply_fdw;
mod apply_index;
mod apply_policy_trigger;
mod apply_relation;
pub(crate) use apply_relation::split_top_level;
mod apply_replication;
mod apply_role;
mod apply_routine;
mod apply_schema;
mod apply_sequence;
mod apply_session_ops;
mod apply_settings;
mod apply_statistics;
mod apply_transaction;
mod apply_type;
mod apply_view;
mod index_topology;
mod type_cascade;

mod accessors;
mod aggregate;
mod apply;
mod cascade;
mod hydrate;
mod lookup;
mod names;
mod pre_state;
pub(crate) use pre_state::{PreStateReadSet, ReadScope};
mod roles;
mod rollback;
mod snapshots;
mod types;

/// Whether every relevant catalog fact was known when the analysis ran.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) enum Confidence {
    Exact,
    Tainted,
}

/// Why PostgreSQL rejects a statement against known state.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConflictKind {
    /// A `CONCURRENTLY` operation cannot run inside a transaction block.
    ConcurrentInTransaction,
    /// Any other statement PostgreSQL rejects.
    Rejected { reason: String },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MutationResult {
    Applied,
    /// PostgreSQL executed the statement but nothing in the modeled state
    /// changed, so no dependent rule can observe a difference.
    NoOp,
    /// PostgreSQL did not execute this statement because an earlier statement
    /// aborted the active transaction.
    NotExecuted,
    /// The modeled outcome cannot be stated, and this is the evidence recorded
    /// for it. The cause rides on the result so a rule never re-derives it.
    Unresolved(EvidenceCode),
    Conflict(ConflictKind),
}

impl MutationResult {
    pub(crate) fn is_unresolved(&self) -> bool {
        matches!(self, Self::Unresolved(_))
    }

    /// The recorded cause when unresolved, so a caller never has to match on
    /// the variant and invent a fallback for a case that cannot occur.
    pub(crate) fn unresolved_cause(&self) -> Option<EvidenceCode> {
        match self {
            Self::Unresolved(cause) => Some(*cause),
            _ => None,
        }
    }

    /// PostgreSQL ran the statement but the modeled state did not change, so a
    /// rule whose finding depends on a transition cannot have observed one.
    pub(crate) fn is_noop(&self) -> bool {
        matches!(self, Self::NoOp)
    }

    pub(crate) fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict(_))
    }

    pub(crate) fn conflict(reason: impl Into<String>) -> Self {
        Self::Conflict(ConflictKind::Rejected {
            reason: reason.into(),
        })
    }

    pub(crate) fn is_concurrent_transaction_conflict(&self) -> bool {
        matches!(self, Self::Conflict(ConflictKind::ConcurrentInTransaction))
    }

    /// The PostgreSQL-facing message for a rejected statement.
    pub(crate) fn conflict_reason(&self) -> Option<&str> {
        match self {
            Self::Conflict(ConflictKind::Rejected { reason }) => Some(reason.as_str()),
            Self::Conflict(ConflictKind::ConcurrentInTransaction) => {
                Some("CONCURRENTLY operation cannot run inside a transaction block")
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObjectLookup {
    Present,
    WrongKind,
    Tombstone,
    AuthoritativelyAbsent,
    Unknown,
}

fn sync_present_map<K, V, O, F>(target: &mut HashMap<K, V>, source: &HashMap<K, O>, present: F)
where
    K: Clone + Eq + Hash,
    V: Clone + PartialEq,
    F: for<'a> Fn(&'a O) -> Option<&'a V> + Copy,
{
    target.retain(|key, value| {
        let Some(current) = source.get(key).and_then(present) else {
            return false;
        };
        if value != current {
            value.clone_from(current);
        }
        true
    });
    target.reserve(source.len().saturating_sub(target.len()));
    for (key, overlay) in source {
        if !target.contains_key(key)
            && let Some(value) = present(overlay)
        {
            target.insert(key.clone(), value.clone());
        }
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct CascadeResult {
    pub dropped_relations: HashSet<ObjectId>,
    pub dropped_indexes: HashSet<ObjectId>,
    pub dropped_constraints: HashSet<(ObjectId, String)>,
}

/// The mutable schema model for the migration being analyzed. Statements
/// update this copy, not the synchronized baseline.
#[cfg_attr(test, derive(Debug, PartialEq))]
#[derive(Clone)]
pub(crate) struct LocalState {
    pub schemas: HashMap<String, SchemaOverlay>,
    pub relations: HashMap<ObjectId, RelationOverlay>,
    pub types: HashMap<ObjectId, TypeOverlay>,
    pub functions: HashMap<ObjectId, crate::_internal::model::function::FunctionOverlay>,
    pub sequences: HashMap<ObjectId, SequenceOverlay>,
    pub extensions: HashMap<String, crate::_internal::model::extension::ExtensionOverlay>,
    pub publications: HashMap<String, crate::_internal::model::replication::PublicationOverlay>,
    pub publication_rel_columns:
        std::collections::BTreeMap<(String, ObjectId), std::collections::BTreeSet<String>>,
    pub subscriptions: HashMap<String, crate::_internal::model::replication::SubscriptionOverlay>,
    pub roles: HashMap<ObjectId, crate::_internal::model::role::RoleOverlay>,
    pub role_membership_grantors: Vec<crate::_internal::model::role::RoleMembershipGrantor>,
    pub role_membership_grantors_complete: bool,
    /// The cluster's bootstrap superuser, attributed with modern PostgreSQL's
    /// implicit superuser grantor. Absent when unknown or unset.
    pub bootstrap_superuser: Option<String>,
    pub triggers: HashMap<ObjectId, TriggerOverlay>,
    pub constraints: HashMap<(ObjectId, String), ConstraintState>,
    pub graph: DependencyGraph,
    pub search_path: Vec<SearchPathEntry>,
    /// Built-in types of the synchronized cluster, used to resolve written
    /// type names. Empty only when no baseline supplied one.
    pub builtin_types: std::sync::Arc<BuiltinTypeCatalogue>,
    pub opclasses: crate::_internal::model::opclass::OpclassCatalogue,
    pub casts: crate::_internal::model::cast::CastCatalogue,
    pub aggregates: crate::_internal::model::aggregate::AggregateCatalogue,
    /// Collations of the synchronized cluster, used to resolve written
    /// `COLLATE` names. Empty only when no baseline supplied one.
    pub collations: crate::_internal::model::collation::CollationCatalogue,
    /// Whether the session temporary namespace has been created.
    ///
    /// PostgreSQL creates it with the first temporary object and keeps it after
    /// that object is dropped, but a rollback that undoes the creation removes
    /// it again. The flag is therefore snapshotted with the transaction.
    pub temp_namespace_created: bool,
    pub search_path_template: Vec<String>,
    pub session_search_path_template: Vec<String>,
    pub default_search_path_template: Vec<String>,
    /// Schemas that existed at synchronization time, before the scope filter.
    /// Absence proves a default-template entry named no schema.
    pub source_existing_schemas: Option<HashSet<String>>,
    pub lock_timeout: ScopedSetting<Option<u64>>,
    pub statement_timeout: ScopedSetting<Option<u64>>,
    pub idle_in_transaction_session_timeout: ScopedSetting<Option<u64>>,
    pub transaction_timeout: ScopedSetting<Option<u64>>,
    pub check_function_bodies: ScopedSetting<bool>,
    pub timezone_is_utc: ScopedSetting<bool>,
    pub created_tablespaces: HashSet<String>,
    pub access_methods: HashMap<String, crate::_internal::db::cache::AccessMethodCache>,
    pub access_methods_authoritative: bool,
    pub tablespaces: HashMap<String, crate::_internal::db::cache::TablespaceCache>,
    pub tablespaces_authoritative: bool,
    pub event_triggers: HashMap<String, crate::_internal::db::cache::EventTriggerCache>,
    pub event_triggers_authoritative: bool,
    pub foreign_data_wrappers:
        HashMap<String, crate::_internal::db::cache::ForeignDataWrapperCache>,
    pub foreign_data_wrappers_authoritative: bool,
    pub foreign_servers: HashMap<String, crate::_internal::db::cache::ForeignServerCache>,
    pub foreign_servers_authoritative: bool,
    pub user_mappings: std::collections::BTreeSet<(String, String)>,
    pub user_mappings_authoritative: bool,
    pub opclasses_authoritative: bool,
    pub collations_authoritative: bool,
    pub languages: HashMap<String, crate::_internal::db::cache::LanguageCache>,
    pub languages_authoritative: bool,
    pub transforms: HashMap<(ObjectId, String), crate::_internal::db::cache::TransformCache>,
    pub transforms_authoritative: bool,
    pub operators: HashMap<
        crate::_internal::db::cache::OperatorKey,
        crate::_internal::db::cache::OperatorCache,
    >,
    pub operators_authoritative: bool,
    pub opfamilies: HashMap<(String, String, String), crate::_internal::db::cache::OpfamilyCache>,
    pub opfamilies_authoritative: bool,
    pub conversions: HashMap<ObjectId, crate::_internal::db::cache::ConversionCache>,
    pub conversions_authoritative: bool,
    pub ts_parsers: HashMap<ObjectId, crate::_internal::db::cache::TsParserCache>,
    pub ts_parsers_authoritative: bool,
    pub ts_templates: HashMap<ObjectId, crate::_internal::db::cache::TsTemplateCache>,
    pub ts_templates_authoritative: bool,
    pub ts_dicts: HashMap<ObjectId, crate::_internal::db::cache::TsDictCache>,
    pub ts_dicts_authoritative: bool,
    pub ts_configs: HashMap<ObjectId, crate::_internal::db::cache::TsConfigCache>,
    pub ts_configs_authoritative: bool,
    pub view_operator_deps:
        std::collections::BTreeMap<ObjectId, Vec<crate::_internal::db::cache::OperatorKey>>,
    pub default_acls: Vec<crate::_internal::db::cache::DefaultAclCache>,
    pub schema_privileges: HashMap<String, crate::_internal::model::relation::PrivilegeMatrix>,
    pub function_privileges: HashMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix>,
    pub type_privileges: HashMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix>,
    pub sequence_privileges: HashMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix>,
    pub prepared_statements: HashSet<String>,
    pub tx_added_enum_values: HashMap<ObjectId, HashSet<String>>,
    /// Tables that enabled or forced RLS during the transaction that just committed,
    /// consumed by `RlsDefaultDenyRule` on `CommitTransaction` / `CommitAndChain`.
    pub committed_rls_checks: Vec<(ObjectId, bool)>,
    /// Tables that received a permissive policy during the transaction that just committed
    /// (covers unresolved tables without a synced baseline).
    pub committed_rls_permissive_tables: HashSet<ObjectId>,
    /// Role currently active for this session context (updated by SET ROLE /
    /// SET SESSION AUTHORIZATION). Begins equal to `session_role`.
    pub current_role: String,
    /// Whether `current_role` is statically known. False when no synchronized cache was
    /// loaded and no SET ROLE statement has been processed yet.
    pub current_role_known: bool,
    /// Effective role setting that survives transaction commit. A LOCAL role
    /// change updates `current_role` without changing this value.
    pub persistent_current_role: String,
    pub persistent_current_role_known: bool,
    /// The session-level role as captured from the cache's `source_role`. This
    /// is the value `SET ROLE NONE` / `SET SESSION AUTHORIZATION DEFAULT`
    /// reverts to.
    pub session_role: String,
    /// Whether `session_role` is statically known (mirrors `current_role_known`
    /// at baseline; a SET SESSION AUTHORIZATION updates this too).
    pub session_role_known: bool,
    /// Session authorization that survives transaction commit.
    pub persistent_session_role: String,
    pub persistent_session_role_known: bool,
    /// Login identity restored by `SET SESSION AUTHORIZATION DEFAULT`.
    pub authenticated_role: String,
    pub authenticated_role_known: bool,
    /// Whether the cache contains a complete PostgreSQL role catalog.
    pub roles_known: bool,
    pub confidence: Confidence,
    pub evidence: EvidenceLog,
    pub current_evidence_location: Option<EvidenceLocation>,
    pub prepare_validation_only: bool,
    pub transactions: Vec<TransactionFrame>,
    /// Undo log for the autocommit statement currently being applied. `None`
    /// outside a statement; explicit transactions use the innermost frame.
    pub statement_undo_log: Option<Vec<StateChange>>,
    /// Relations already snapshotted in the current statement. A wide ALTER
    /// needs only the state before its first mutation for statement rollback.
    pub statement_snapshot_ids: HashSet<ObjectId>,
    pub transaction_aborted: bool,
    pub tx_read_only: bool,
    /// Maps each active subscription's current name to its original baseline name
    /// (so `subscription_relations` rows survive renames and are not reused after drop/recreate).
    pub subscription_baseline_names: HashMap<String, String>,
    /// Non-temporary baseline tables modified by DML within the current autocommit statement
    /// (cleared at statement boundaries for `sleep-while-holding-lock`).
    pub statement_dml_targets: Vec<ObjectId>,
    /// Non-temporary baseline tables locked by prior DDL/LOCK statements outside an explicit
    /// `BEGIN;` block (migration runners commonly wrap files in an implicit transaction).
    pub script_locked_tables: Vec<ObjectId>,
    /// Non-temporary baseline tables modified by prior DML statements outside an explicit `BEGIN;`.
    pub script_dml_targets: Vec<ObjectId>,
    pub compound_alter_access_exclusive_targets: HashSet<ObjectId>,
    pub compound_alter_mixed_lock_targets: HashSet<ObjectId>,
    pub table_rewrite_statements: HashMap<ObjectId, usize>,
    pub current_statement_seq: usize,
    pub generation_counter: u64,
}

/// The state rules may read before a statement runs, limited to the catalog
/// families each rule declared it needs.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct PreState {
    pub relations: HashMap<ObjectId, crate::_internal::model::relation::RelationState>,
    pub functions: HashMap<ObjectId, crate::_internal::model::function::FunctionState>,
    pub roles: HashMap<ObjectId, crate::_internal::model::role::RoleState>,
    pub publications: HashMap<String, crate::_internal::model::replication::PublicationState>,
    pub publication_rel_columns:
        std::collections::BTreeMap<(String, ObjectId), std::collections::BTreeSet<String>>,
    pub subscriptions: HashMap<String, crate::_internal::model::replication::SubscriptionState>,
    pub sequences: HashMap<ObjectId, crate::_internal::model::sequence::SequenceState>,
    pub extensions: HashMap<String, crate::_internal::model::extension::ExtensionState>,
    pub types: HashMap<ObjectId, crate::_internal::model::types::TypeState>,
    pub indexes: Vec<crate::_internal::analysis::graph::DependencyEdge>,
    pub constraints: HashMap<(ObjectId, String), ConstraintState>,
    pub baseline_foreign_keys: HashSet<(ObjectId, String)>,
    pub baseline_constraints: HashSet<(ObjectId, String)>,
    pub foreign_key_targets: HashMap<(ObjectId, String), ObjectId>,
}

impl PreState {
    /// Relations whose columns or typed table use the composite type (or a composite container).
    pub(crate) fn relations_using_composite(
        &self,
        composite: &ObjectId,
    ) -> Vec<&crate::_internal::model::relation::RelationState> {
        self.relations
            .values()
            .filter(|relation| {
                if relation.of_type.as_ref() == Some(composite) {
                    return true;
                }
                // The set is a cycle guard, not a memo: a successful traversal
                // leaves partially explored containers behind that would hide
                // the same container for the next relation.
                let mut visiting = HashSet::new();
                relation.columns.iter().any(|column| {
                    column.type_id.as_ref().is_some_and(|id| {
                        self.type_stores_composite_in_container(id, composite, &mut visiting)
                    })
                })
            })
            .collect()
    }

    fn type_stores_composite_in_container(
        &self,
        id: &ObjectId,
        target: &ObjectId,
        visiting: &mut HashSet<ObjectId>,
    ) -> bool {
        let (element, _) = AnalysisState::strip_array_type_id(id);
        if element == *target {
            return true;
        }
        if !visiting.insert(element.clone()) {
            return false;
        }
        let Some(type_state) = self.types.get(&element) else {
            return false;
        };
        match &type_state.kind {
            crate::_internal::model::types::TypeKind::Composite { fields } => {
                fields.iter().any(|field| {
                    field.data_type_id.as_ref().is_some_and(|f_id| {
                        self.type_stores_composite_in_container(f_id, target, visiting)
                    })
                })
            }
            crate::_internal::model::types::TypeKind::Range { subtype_id, .. } => {
                subtype_id.as_ref().is_some_and(|s_id| {
                    self.type_stores_composite_in_container(s_id, target, visiting)
                })
            }
            crate::_internal::model::types::TypeKind::Multirange { range } => {
                range.as_ref().is_some_and(|r_id| {
                    self.type_stores_composite_in_container(r_id, target, visiting)
                })
            }
            crate::_internal::model::types::TypeKind::Domain { base_type_id, .. } => {
                base_type_id.as_ref().is_some_and(|b_id| {
                    self.type_stores_composite_in_container(b_id, target, visiting)
                })
            }
            crate::_internal::model::types::TypeKind::Enum { .. }
            | crate::_internal::model::types::TypeKind::Base { .. } => false,
        }
    }
}

struct HydratedRelationTypes {
    relations: HashMap<ObjectId, RelationOverlay>,
    baseline_relations: HashSet<ObjectId>,
    baseline_fk_dependencies: HashSet<ObjectId>,
    types: HashMap<ObjectId, TypeOverlay>,
}

/// Everything the analyzer knows while walking a migration: baseline coverage,
/// local schema state, transactions, evidence, and rule bookkeeping.
#[cfg_attr(test, derive(Debug, PartialEq))]
#[derive(Clone)]
pub(crate) struct AnalysisState {
    pub pg_version_num: Option<u32>,
    /// Rules that could not state a finding because their evidence was missing.
    not_evaluated: Vec<crate::_internal::report::violations::NotEvaluated>,
    /// Version asserted by configuration, used only when the cache lacks one.
    asserted_pg_version_num: Option<u32>,
    /// Database the migrations are applied to, as stated by configuration.
    target_database: Option<String>,
    /// Default tablespace of the synchronized database (`pg_database.dattablespace`).
    pub database_default_tablespace: Option<String>,
    /// Unix timestamp (seconds) when the baseline cache was synchronized.
    pub baseline_created_at_unix_secs: Option<u64>,
    pub capability_bits: u64,
    pub logical_replication_slots: Vec<crate::_internal::db::cache::LogicalReplicationSlotCache>,
    pub subscription_relations:
        std::collections::BTreeMap<String, Vec<crate::_internal::db::cache::SubscriptionRelCache>>,
    /// Whether the initial cache was loaded from a real cache file. An empty
    /// cache can be a valid baseline for an empty database, so availability
    /// must not be inferred from the number of modeled objects.
    pub baseline_available: bool,
    /// Whether scoped cross-catalog boundary queries were run by the
    /// synchronizer. Programmatic caches lack this provenance and remain
    /// conservative for destructive scoped transitions.
    pub baseline_boundary_queries_complete: bool,
    pub baseline_routine_dependencies_complete: bool,
    /// V7 catalog completeness used for authoritative absence decisions.
    /// Family-specific legacy fields remain only while their consumers migrate.
    pub baseline_coverage: CatalogCoverage,
    /// `None` means the cache covered all non-system schemas. A populated set
    /// records an explicitly scoped sync, for which objects outside the set
    /// are unknown rather than known absent.
    pub baseline_schemas: Option<HashSet<String>>,
    pub baseline_relations: HashSet<ObjectId>,
    pub baseline_indexes: HashSet<ObjectId>,
    pub baseline_foreign_keys: HashSet<(ObjectId, String)>,
    pub baseline_fk_dependencies: HashSet<ObjectId>,
    pub baseline_sequences: HashSet<ObjectId>,
    pub baseline_functions: HashSet<ObjectId>,
    pub baseline_constraints: HashSet<(ObjectId, String)>,
    pub scoped_external_dependencies: HashSet<ScopedDependencyEdge>,
    /// Out-of-scope schemas that reference the scope through a catalog class
    /// the model does not hold, so no edge can attribute them to a family.
    pub external_referencing_schemas: BTreeSet<String>,
    /// Objects removed by the current statement. Dependency checks treat them
    /// as internal, so one member of a multi-object drop does not block another.
    pub co_dropped_objects: HashSet<ObjectId>,
    pub local: LocalState,
}

/// Where the PostgreSQL version used for semantic decisions came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PgVersion {
    Observed(u32),
    Assumed(u32),
    Unresolved,
}

/// Oldest release we support. Assuming an older server reports more risk.
pub(crate) const OLDEST_SUPPORTED_PG_VERSION_NUM: u32 = 140_000;

impl PgVersion {
    pub(crate) fn num(self) -> Option<u32> {
        match self {
            Self::Observed(version) | Self::Assumed(version) => Some(version),
            Self::Unresolved => None,
        }
    }

    /// Whether the effective version satisfies `predicate`. An unresolved
    /// version cannot place a feature, so it answers false.
    pub(crate) fn satisfies(self, predicate: impl FnOnce(u32) -> bool) -> bool {
        match self {
            Self::Observed(version) | Self::Assumed(version) => predicate(version),
            Self::Unresolved => false,
        }
    }

    /// Whether this version came from the user rather than from the server.
    pub(crate) fn is_asserted(self) -> bool {
        !matches!(self, Self::Observed(_))
    }

    /// Version to branch on, defaulting to the oldest supported release so an
    /// unanswerable version question reports risk rather than safety.
    pub(crate) fn conservative_num(self) -> u32 {
        self.num().unwrap_or(OLDEST_SUPPORTED_PG_VERSION_NUM)
    }
}

/// Renders a `server_version_num` as the major release, e.g. `160_002` to
/// `"16"`, so a diagnostic can name the release that introduced a feature.
pub(crate) fn pg_version_label(version_num: u32) -> String {
    (version_num / 10_000).to_string()
}

/// The routine name in `name(arguments)`, which is how a routine identity is
/// spelled.
pub(crate) fn bare_routine_name(identity: &str) -> &str {
    match identity.split_once('(') {
        Some((name, _)) => name,
        None => identity,
    }
}

#[cfg(test)]
mod pre_state_tests;

#[cfg(test)]
mod temp_namespace_tests;

#[cfg(test)]
mod types_tests;

#[cfg(test)]
mod evidence_tests;

pub(crate) use aggregate::{AggregateCallArgument, AggregateCandidateResolution};

impl AnalysisState {
    /// Adds conservative-analysis evidence and marks later chain state tainted.
    pub(crate) fn record_evidence(&mut self, mut record: EvidenceRecord) {
        if record.location.is_none() {
            record.location = self.local.current_evidence_location.clone();
        }
        if self.local.evidence.contains(&record) {
            return;
        }
        self.snapshot_evidence();
        if self.local.confidence != Confidence::Tainted {
            self.snapshot_confidence();
            self.local.confidence = Confidence::Tainted;
        }
        self.local.evidence.insert(record);
    }

    pub(crate) fn taint(&mut self, code: EvidenceCode, scope: EvidenceScope) {
        self.record_evidence(EvidenceRecord::new(code, scope));
    }

    /// Record `code` and return the outcome carrying it, so the reported
    /// evidence and the rule-visible cause cannot disagree.
    pub(crate) fn unresolved(&mut self, code: EvidenceCode) -> MutationResult {
        self.taint(code, EvidenceScope::Chain);
        MutationResult::Unresolved(code)
    }

    /// `unresolved` for a cause that stays scoped to its own statement.
    pub(crate) fn unresolved_statement(&mut self, code: EvidenceCode) -> MutationResult {
        self.taint(code, EvidenceScope::Statement);
        MutationResult::Unresolved(code)
    }

    pub(crate) fn set_evidence_location(&mut self, location: Option<EvidenceLocation>) {
        self.local.current_evidence_location = location;
    }

    pub(crate) fn evidence(&self) -> &[EvidenceRecord] {
        self.local.evidence.records()
    }

    pub(crate) fn confidence(&self) -> &Confidence {
        &self.local.confidence
    }
}

impl AnalysisState {
    #[cfg(test)]
    pub(crate) fn new(cache: DbCache) -> Self {
        Self::with_baseline(cache, true)
    }

    /// Construct an authoritative state only from a semantically valid cache.
    #[cfg(test)]
    pub(crate) fn try_new(cache: DbCache) -> Result<Self, String> {
        Ok(Self::new(cache.validated()?))
    }
}
