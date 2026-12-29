//! Reversible state-change undo log and transaction/savepoint frame types.
//!
//! Every catalog mutation records fine-grained [`StateChange`] snapshots on the active
//! [`TransactionFrame`] so `ROLLBACK`, `ROLLBACK TO SAVEPOINT`, and aborted-transaction
//! recovery can restore exact prior state in reverse order.

use crate::_internal::analysis::graph::{DependencyEdge, GraphEdgeDelta};
use crate::_internal::analysis::namespace::SearchPathEntry;
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::relation::RelationOverlay;
use crate::_internal::model::schema::SchemaOverlay;
use crate::_internal::model::sequence::SequenceOverlay;
use crate::_internal::model::types::TypeOverlay;
use std::collections::{HashMap, HashSet};

/// A full state snapshot, used when a change touches too many families to
/// record individually.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone)]
pub(crate) struct NamespaceSnapshot {
    pub schemas: HashMap<String, SchemaOverlay>,
    pub relations: HashMap<ObjectId, RelationOverlay>,
    pub types: HashMap<ObjectId, TypeOverlay>,
    pub functions: HashMap<ObjectId, crate::_internal::model::function::FunctionOverlay>,
    pub sequences: HashMap<ObjectId, SequenceOverlay>,
    pub collations: crate::_internal::model::collation::CollationCatalogue,
    pub opclasses: crate::_internal::model::opclass::OpclassCatalogue,
    pub transforms: HashMap<(ObjectId, String), crate::_internal::db::cache::TransformCache>,
    pub operators: HashMap<
        crate::_internal::db::cache::OperatorKey,
        crate::_internal::db::cache::OperatorCache,
    >,
    pub opfamilies: HashMap<(String, String, String), crate::_internal::db::cache::OpfamilyCache>,
    pub conversions: HashMap<ObjectId, crate::_internal::db::cache::ConversionCache>,
    pub ts_parsers: HashMap<ObjectId, crate::_internal::db::cache::TsParserCache>,
    pub ts_templates: HashMap<ObjectId, crate::_internal::db::cache::TsTemplateCache>,
    pub ts_dicts: HashMap<ObjectId, crate::_internal::db::cache::TsDictCache>,
    pub ts_configs: HashMap<ObjectId, crate::_internal::db::cache::TsConfigCache>,
    pub view_operator_deps:
        std::collections::BTreeMap<ObjectId, Vec<crate::_internal::db::cache::OperatorKey>>,
    pub casts: crate::_internal::model::cast::CastCatalogue,
    pub extensions: HashMap<String, crate::_internal::model::extension::ExtensionOverlay>,
    pub publications: HashMap<String, crate::_internal::model::replication::PublicationOverlay>,
    pub publication_rel_columns:
        std::collections::BTreeMap<(String, ObjectId), std::collections::BTreeSet<String>>,
    pub triggers: HashMap<ObjectId, crate::_internal::model::trigger::TriggerOverlay>,
    pub constraints:
        HashMap<(ObjectId, String), crate::_internal::model::constraint::ConstraintState>,
    pub graph: Vec<DependencyEdge>,
    pub baseline_relations: HashSet<ObjectId>,
    pub baseline_indexes: HashSet<ObjectId>,
    pub baseline_foreign_keys: HashSet<(ObjectId, String)>,
    pub baseline_constraints: HashSet<(ObjectId, String)>,
    pub baseline_fk_dependencies: HashSet<ObjectId>,
    pub baseline_sequences: HashSet<ObjectId>,
    pub baseline_functions: HashSet<ObjectId>,
    pub scoped_external_dependencies: HashSet<crate::_internal::db::cache::ScopedDependencyEdge>,
    pub baseline_schemas: Option<HashSet<String>>,
    pub search_path: Vec<SearchPathEntry>,
    pub search_path_template: Vec<String>,
    pub session_search_path_template: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BaselineSet {
    Relations,
    Indexes,
    FkDependencies,
    Sequences,
    Functions,
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone)]
pub(crate) struct TimeoutSettingsSnapshot {
    pub lock_timeout: crate::_internal::analysis::settings::ScopedSetting<Option<u64>>,
    pub statement_timeout: crate::_internal::analysis::settings::ScopedSetting<Option<u64>>,
    pub idle_in_transaction_session_timeout:
        crate::_internal::analysis::settings::ScopedSetting<Option<u64>>,
    pub transaction_timeout: crate::_internal::analysis::settings::ScopedSetting<Option<u64>>,
    pub check_function_bodies: crate::_internal::analysis::settings::ScopedSetting<bool>,
    pub timezone_is_utc: crate::_internal::analysis::settings::ScopedSetting<bool>,
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone)]
pub(crate) struct NonTablePrivilegesSnapshot {
    pub schemas: HashMap<String, crate::_internal::model::relation::PrivilegeMatrix>,
    pub functions: HashMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix>,
    pub types: HashMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix>,
    pub sequences: HashMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix>,
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone)]
pub(crate) struct RoleContextSnapshot {
    pub current_role: String,
    pub current_role_known: bool,
    pub persistent_current_role: String,
    pub persistent_current_role_known: bool,
    pub session_role: String,
    pub session_role_known: bool,
    pub persistent_session_role: String,
    pub persistent_session_role_known: bool,
    pub authenticated_role: String,
    pub authenticated_role_known: bool,
}

/// One reversible edit, replayed in reverse to undo a statement, savepoint, or
/// transaction.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone)]
pub(crate) enum StateChange {
    SchemaSnapshot {
        name: String,
        previous: Option<Box<SchemaOverlay>>,
    },
    NamespaceSnapshot(Box<NamespaceSnapshot>),
    RelationSnapshot {
        id: ObjectId,
        previous: Box<Option<RelationOverlay>>,
    },
    RelationRename {
        old_id: ObjectId,
        new_id: ObjectId,
        previous_new: Box<Option<RelationOverlay>>,
    },
    /// Provenance marker for an explicit column rename so transaction column
    /// tracking never guesses renames from positional snapshot diffs.
    ColumnRename {
        table_id: ObjectId,
        old_name: String,
        new_name: String,
    },
    TypeSnapshot {
        id: ObjectId,
        previous: Option<Box<TypeOverlay>>,
    },
    SequenceSnapshot {
        id: ObjectId,
        previous: Option<Box<SequenceOverlay>>,
    },
    SequenceRename {
        old_id: ObjectId,
        new_id: ObjectId,
        previous_new: Box<Option<SequenceOverlay>>,
    },
    ExtensionSnapshot {
        name: String,
        previous: Option<Box<crate::_internal::model::extension::ExtensionOverlay>>,
    },
    SearchPathSnapshot {
        previous: Vec<SearchPathEntry>,
        previous_template: Vec<String>,
        previous_session_template: Vec<String>,
    },
    TempNamespaceSnapshot {
        previous: bool,
        previous_search_path: Vec<SearchPathEntry>,
    },
    TimeoutSettingsSnapshot(Box<TimeoutSettingsSnapshot>),
    GenerationCounterSnapshot {
        previous: u64,
    },
    CreatedTablespacesSnapshot {
        previous: HashSet<String>,
    },
    AccessMethodsSnapshot {
        previous: HashMap<String, crate::_internal::db::cache::AccessMethodCache>,
        authoritative: bool,
    },
    TablespacesSnapshot {
        previous: HashMap<String, crate::_internal::db::cache::TablespaceCache>,
        default_tablespace: Option<String>,
    },
    EventTriggersSnapshot {
        previous: HashMap<String, crate::_internal::db::cache::EventTriggerCache>,
    },
    ForeignDataWrappersSnapshot {
        previous: HashMap<String, crate::_internal::db::cache::ForeignDataWrapperCache>,
    },
    ForeignServersSnapshot {
        previous: HashMap<String, crate::_internal::db::cache::ForeignServerCache>,
    },
    UserMappingsSnapshot {
        previous: std::collections::BTreeSet<(String, String)>,
    },
    LanguagesSnapshot {
        previous: HashMap<String, crate::_internal::db::cache::LanguageCache>,
    },
    TransformsSnapshot {
        previous: HashMap<(ObjectId, String), crate::_internal::db::cache::TransformCache>,
    },
    OperatorsSnapshot {
        previous: HashMap<
            crate::_internal::db::cache::OperatorKey,
            crate::_internal::db::cache::OperatorCache,
        >,
    },
    OpfamiliesSnapshot {
        previous: HashMap<(String, String, String), crate::_internal::db::cache::OpfamilyCache>,
    },
    OpclassesSnapshot {
        previous: crate::_internal::model::opclass::OpclassCatalogue,
    },
    CollationsSnapshot {
        previous: crate::_internal::model::collation::CollationCatalogue,
    },
    ConversionsSnapshot {
        previous: HashMap<ObjectId, crate::_internal::db::cache::ConversionCache>,
    },
    TsParsersSnapshot {
        previous: HashMap<ObjectId, crate::_internal::db::cache::TsParserCache>,
    },
    TsTemplatesSnapshot {
        previous: HashMap<ObjectId, crate::_internal::db::cache::TsTemplateCache>,
    },
    TsDictsSnapshot {
        previous: HashMap<ObjectId, crate::_internal::db::cache::TsDictCache>,
    },
    TsConfigsSnapshot {
        previous: HashMap<ObjectId, crate::_internal::db::cache::TsConfigCache>,
    },
    ViewOperatorDepsSnapshot {
        previous:
            std::collections::BTreeMap<ObjectId, Vec<crate::_internal::db::cache::OperatorKey>>,
    },
    DefaultAclsSnapshot {
        previous: Vec<crate::_internal::db::cache::DefaultAclCache>,
    },
    NonTablePrivilegesSnapshot(Box<NonTablePrivilegesSnapshot>),
    TxAddedEnumValuesSnapshot {
        previous: HashMap<ObjectId, HashSet<String>>,
    },
    TxReadOnlySnapshot {
        previous: bool,
    },
    GraphLengthMarker {
        len: usize,
    },
    GraphSnapshot {
        previous: Vec<DependencyEdge>,
    },
    GraphEdgeDelta {
        delta: GraphEdgeDelta,
    },
    FunctionSnapshot {
        id: ObjectId,
        previous: Option<Box<crate::_internal::model::function::FunctionOverlay>>,
    },
    PublicationRelColumnsSnapshot {
        previous:
            std::collections::BTreeMap<(String, ObjectId), std::collections::BTreeSet<String>>,
    },
    PublicationSnapshot {
        id: ObjectId,
        previous: Option<Box<crate::_internal::model::replication::PublicationOverlay>>,
    },
    SubscriptionSnapshot {
        id: ObjectId,
        previous: Option<Box<crate::_internal::model::replication::SubscriptionOverlay>>,
        previous_baseline_name: Option<String>,
    },
    RoleSnapshot {
        id: ObjectId,
        previous: Option<Box<crate::_internal::model::role::RoleOverlay>>,
    },
    RoleMembershipGrantorsSnapshot {
        previous: Vec<crate::_internal::model::role::RoleMembershipGrantor>,
        previous_complete: bool,
    },
    TriggerSnapshot {
        id: ObjectId,
        previous: Option<Box<crate::_internal::model::trigger::TriggerOverlay>>,
    },
    ConstraintSnapshot {
        table_id: ObjectId,
        name: String,
        previous: Option<Box<crate::_internal::model::constraint::ConstraintState>>,
    },
    BaselineForeignKeysSnapshot {
        previous: HashSet<(ObjectId, String)>,
    },
    BaselineConstraintsSnapshot {
        previous: HashSet<(ObjectId, String)>,
    },
    BaselineSetRenameSnapshot {
        set: BaselineSet,
        old: ObjectId,
        new: ObjectId,
        old_present: bool,
        new_present: bool,
    },
    RoleContextSnapshot(Box<RoleContextSnapshot>),
    ConfidenceSnapshot {
        previous: crate::_internal::analysis::state::Confidence,
    },
    EvidenceLengthMarker {
        len: usize,
    },
    NotEvaluatedLength {
        len: usize,
    },
    CoDroppedObjectsSnapshot {
        previous: HashSet<ObjectId>,
    },
    CastsSnapshot {
        previous: crate::_internal::model::cast::CastCatalogue,
    },
    TransactionTableActivity {
        id: ObjectId,
        is_dml: bool,
        lock_mode: Option<crate::_internal::analysis::facts::LockModeFact>,
        is_temp_or_new: bool,
    },
    ScriptActivityTruncate {
        locked_len: usize,
        dml_len: usize,
    },
    TableRewriteStatement {
        id: ObjectId,
    },
    TransactionRlsEnabled {
        id: ObjectId,
        forced: bool,
    },
    TransactionPermissivePolicy {
        table: ObjectId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransactionFrameKind {
    Root,
    Savepoint(String),
}

/// A transaction or savepoint with the undo entries needed to roll it back.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone)]
pub(crate) struct TransactionFrame {
    pub kind: TransactionFrameKind,
    pub undo_log: Vec<StateChange>,
}

impl TransactionFrame {
    pub(crate) fn root() -> Self {
        Self {
            kind: TransactionFrameKind::Root,
            undo_log: Vec::new(),
        }
    }

    pub(crate) fn savepoint(name: impl Into<String>) -> Self {
        Self {
            kind: TransactionFrameKind::Savepoint(name.into()),
            undo_log: Vec::new(),
        }
    }

    pub(crate) fn is_named_savepoint(&self, name: &str) -> bool {
        matches!(&self.kind, TransactionFrameKind::Savepoint(candidate) if candidate == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_change_undo_entry_stays_compact() {
        let size = std::mem::size_of::<StateChange>();
        assert!(
            size <= 128,
            "StateChange undo entry grew to {size} bytes; box large infrequent variants"
        );
    }
}
