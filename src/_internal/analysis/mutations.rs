//! Resolved state-machine mutation types ([`Mutation`]) and human-readable target formatting.
//!
//! Produced by [`crate::_internal::analysis::resolver::Resolver`] after binding syntax-level
//! [`crate::_internal::analysis::facts::StatementFact`]s against the active `search_path`,
//! and consumed by [`crate::_internal::analysis::state::AnalysisState::apply`] and lint rules.

use crate::_internal::analysis::expr_ir::ExprIr;
use crate::_internal::analysis::facts::{
    AttributeFact, DomainConstraintFact, DomainDefaultFact, LockModeFact, ResetSettingTarget,
    SearchPathTarget, TableConstraintFact, TimeoutSetting, TimeoutSettingValue,
    ViewUpdatabilityFact,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::index::{IndexOrder, IndexPredicate, WrittenName};
use crate::_internal::model::relation::RelationKind;
use crate::_internal::model::types::TypeKind;
use crate::_internal::report::violations::ObjectKind;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum PersistenceMutation {
    Permanent,
    Temporary,
    Unlogged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OnCommitMutation {
    PreserveRows,
    DeleteRows,
    Drop,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ReplicaIdentityMutation {
    Default,
    Full,
    Nothing,
    UsingIndex(ObjectId),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ReindexTargetMutation {
    Database(String),
    Schema(String),
    System(Option<String>),
    Table(ObjectId),
    Index(ObjectId),
}

/// Which relation kind a reloption statement targets, so the state machine can
/// validate the name against the accepted surface for that kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReloptionTarget {
    /// An ordinary table, which takes the heap option set.
    Table,
    View,
    MaterializedView,
    /// A partitioned table, which takes no storage parameter at all.
    PartitionedTable,
    /// A column's own option set (`n_distinct`, `n_distinct_inherited`).
    Column,
    /// An index, whose option set is chosen by its access method.
    Index(crate::_internal::model::reloption::IndexMethod),
}

impl ReindexTargetMutation {
    /// Human-readable name of the reindex target, suitable for violation messages.
    pub(crate) fn object_name(&self) -> String {
        match self {
            Self::Schema(n) => n.clone(),
            // The database name is optional for `DATABASE` and `SYSTEM`, and
            // both forms address the session's database when it is omitted.
            Self::Database(n) | Self::System(Some(n)) if !n.is_empty() => n.clone(),
            Self::Database(_) | Self::System(_) => "current database".to_string(),
            Self::Table(id) | Self::Index(id) => format!("{}.{}", id.schema, id.name),
        }
    }
}

/// A state change with names resolved to concrete object identities. A compound
/// statement may produce several, applied in order.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Mutation {
    CreateSchema(CreateSchemaMutation),
    AlterSchema(AlterSchemaMutation),
    DropSchema(DropSchemaMutation),
    CreateTable(CreateTable),
    CreateView(CreateView),
    CreateMaterializedView(CreateMaterializedView),
    RefreshMaterializedView(RefreshMaterializedViewMutation),
    AlterViewFamily(AlterViewFamily),
    CreateIndex(CreateIndex),
    CreatePolicy(CreatePolicyMutation),
    AlterPolicy(AlterPolicyMutation),
    DropPolicy(DropPolicyMutation),
    CreateRule(CreateRuleMutation),
    AlterRule(AlterRuleMutation),
    DropRule(DropRuleMutation),
    CreateTrigger(CreateTriggerMutation),
    DropTrigger(DropTriggerMutation),
    RenameTrigger(RenameTriggerMutation),
    AlterTable(AlterTable),
    CreateType(CreateTypeMutation),
    AlterType(AlterTypeMutation),
    RenameType(Rename),
    CreateExtension(CreateExtensionMutation),
    AlterExtension(AlterExtensionMutation),
    DropExtension(DropExtensionMutation),
    CreateDomain(CreateDomainMutation),
    AlterDomain(AlterDomainMutation),
    DropDomain(DropDomainMutation),
    RenameDomain(Rename),
    DropType(DropTypeMutation),
    CreateSequence(CreateSequenceMutation),
    AlterSequence(AlterSequenceMutation),
    DropSequence(DropSequenceMutation),
    Rename(Rename),
    DropTable(DropTable),
    DropView(DropViewMutation),
    DropMaterializedView(DropMaterializedViewMutation),
    AlterIndex(AlterIndexMutation),
    AlterIndexAllInTablespace(AlterIndexAllInTablespaceMutation),
    DropIndex(DropIndex),
    LockTable(LockTableMutation),
    Truncate(TruncateMutation),
    ChangeRelationOwner {
        id: ObjectId,
        new_owner: crate::_internal::analysis::facts::RoleFact,
    },
    /// Reloptions on a view or materialized view, which stores them in the
    /// same map as table reloptions.
    SetReloptions {
        id: ObjectId,
        kind: ReloptionTarget,
        attributes: Vec<crate::_internal::analysis::facts::AttributeFact>,
    },
    ResetReloptions {
        id: ObjectId,
        kind: ReloptionTarget,
        attributes: Vec<crate::_internal::analysis::facts::AttributeFact>,
    },
    /// Recognized, and provably irrelevant to the state the analyzer models.
    /// This is the only way a statement may change nothing, so silence has to
    /// be written down rather than implied by an absent mutation.
    CommentOnRelation {
        target: ObjectId,
    },
    CommentOnColumn {
        target: ObjectId,
        column: String,
    },
    CommentOnSchema {
        schema: String,
    },
    CommentOnType {
        ty: String,
    },
    CommentOnConstraint {
        table: Option<ObjectId>,
        domain: Option<String>,
        constraint: String,
    },
    CommentOnFunction {
        name: ObjectId,
        explicit_schema: bool,
        arg_types: Option<Vec<String>>,
    },
    NoStateChange {
        reason: &'static str,
    },
    SetColumnDefault {
        id: ObjectId,
        column: String,
        default: Option<crate::_internal::analysis::expr_ir::ExprIr>,
    },
    SearchPath(SearchPathChange),
    TimeoutSetting(TimeoutSettingChange),
    ResetSettings(ResetSettingTarget),
    /// Statement-scoped no-op evaluated after real mutations so timeout
    /// rules do not report on statements PostgreSQL would not execute.
    /// Synthetic check raised for a statement that may block. `subject` is
    /// the object the statement acts on, absent when it has no single one.
    CheckTimeouts {
        subject: Option<(crate::_internal::report::violations::ObjectKind, String)>,
        acquires_access_exclusive: bool,
    },
    Sleep {
        function: String,
    },
    BeginTransaction,
    SetTransactionMode {
        read_only: Option<bool>,
    },
    Discard {
        all: bool,
    },
    CheckTxEnumCasts(Vec<(String, String)>),
    CommitTransaction,
    CommitAndChain,
    RollbackTransaction,
    RollbackAndChain,
    RollbackToSavepoint(RollbackToSavepointMutation),
    Savepoint(SavepointMutation),
    ReleaseSavepoint(ReleaseSavepointMutation),
    CreateFunction(CreateFunctionMutation),
    AlterFunction(AlterFunctionMutation),
    DropFunction(DropFunctionMutation),
    CreateProcedure(CreateProcedureMutation),
    AlterProcedure(AlterProcedureMutation),
    DropProcedure(DropProcedureMutation),
    CreateAggregate(CreateAggregateMutation),
    AlterAggregate(AlterAggregateMutation),
    DropAggregate(DropAggregateMutation),
    AlterRoutine(AlterRoutineMutation),
    DropRoutine(DropRoutineMutation),
    CreateCast(CreateCastMutation),
    DropCast(DropCastMutation),
    CreateStatistics(CreateStatisticsMutation),
    AlterStatistics(AlterStatisticsMutation),
    DropStatistics(DropStatisticsMutation),
    Analyze(AnalyzeMutation),
    CreatePublication(CreatePublicationMutation),
    AlterPublication(AlterPublicationMutation),
    DropPublication(DropPublicationMutation),
    CreateSubscription(CreateSubscriptionMutation),
    AlterSubscription(AlterSubscriptionMutation),
    DropSubscription(DropSubscriptionMutation),
    CreateRole(CreateRoleMutation),
    AlterRole(AlterRoleMutation),
    DropRole(DropRoleMutation),
    Grant(GrantMutation),
    Revoke(RevokeMutation),
    CreateDatabase(CreateDatabaseMutation),
    AlterDatabase(AlterDatabaseMutation),
    DropDatabase(DropDatabaseMutation),
    /// Produced by `SET [LOCAL] ROLE` and `SET [LOCAL] SESSION AUTHORIZATION`.
    /// `role = None` means ROLE NONE / SESSION AUTHORIZATION DEFAULT.
    /// `local = true` means the active value expires at transaction end.
    SwitchRole {
        role: Option<crate::_internal::analysis::facts::RoleFact>,
        local: bool,
        is_session_auth: bool,
    },
    AlterDefaultPrivileges(AlterDefaultPrivilegesMutation),
    ReassignOwned(ReassignOwnedMutation),
    DropOwned(DropOwnedMutation),
    AlterTriggerExtensionDependency(AlterTriggerExtensionDependencyMutation),
    AlterMaterializedViewExtensionDependency {
        id: ObjectId,
        extension: String,
        is_no: bool,
    },
    CreateAccessMethod(CreateAccessMethodMutation),
    DropAccessMethod(DropAccessMethodMutation),
    CreateTablespace(CreateTablespaceMutation),
    AlterTablespace(AlterTablespaceMutation),
    DropTablespace(DropTablespaceMutation),
    Cluster(ClusterMutation),
    CreateEventTrigger(CreateEventTriggerMutation),
    AlterEventTrigger(AlterEventTriggerMutation),
    DropEventTrigger(DropEventTriggerMutation),
    AlterSystem(AlterSystemMutation),
    Copy(CopyMutation),
    Call(CallMutation),
    Explain(ExplainMutation),
    Prepare(PrepareMutation),
    Deallocate(DeallocateMutation),
    Opaque(OpaqueMutation),
    Reindex {
        target: Option<ReindexTargetMutation>,
        concurrently: bool,
    },
    Vacuum {
        table_id: Option<ObjectId>,
        is_full: bool,
        only_database_stats: bool,
        invalid_option: Option<String>,
    },
    Repack {
        table_id: Option<ObjectId>,
        concurrently: bool,
        using_index: Option<ObjectId>,
        invalid_option: Option<String>,
    },
    Wait,
    ValidateGuc {
        name: String,
        value: Option<String>,
    },
    Dml(DmlMutation),
    CreateLanguage(crate::_internal::analysis::facts::CreateLanguageFact),
    AlterLanguage(crate::_internal::analysis::facts::AlterLanguageFact),
    DropLanguage(crate::_internal::analysis::facts::DropLanguageFact),
    CreateTransform(crate::_internal::analysis::facts::CreateTransformFact),
    DropTransform(crate::_internal::analysis::facts::DropTransformFact),
    CreateOperator(crate::_internal::analysis::facts::CreateOperatorFact),
    AlterOperator(crate::_internal::analysis::facts::AlterOperatorFact),
    DropOperator(crate::_internal::analysis::facts::DropOperatorFact),
    CreateOperatorFamily(crate::_internal::analysis::facts::CreateOperatorFamilyFact),
    AlterOperatorFamily(crate::_internal::analysis::facts::AlterOperatorFamilyFact),
    DropOperatorFamily(crate::_internal::analysis::facts::DropOperatorFamilyFact),
    CreateOperatorClass(crate::_internal::analysis::facts::CreateOperatorClassFact),
    AlterOperatorClass(crate::_internal::analysis::facts::AlterOperatorClassFact),
    DropOperatorClass(crate::_internal::analysis::facts::DropOperatorClassFact),
    CreateCollation(crate::_internal::analysis::facts::CreateCollationFact),
    AlterCollation(crate::_internal::analysis::facts::AlterCollationFact),
    DropCollation(crate::_internal::analysis::facts::DropCollationFact),
    CreateConversion(crate::_internal::analysis::facts::CreateConversionFact),
    AlterConversion(crate::_internal::analysis::facts::AlterConversionFact),
    DropConversion(crate::_internal::analysis::facts::DropConversionFact),
    CreateTextSearch(crate::_internal::analysis::facts::CreateTextSearchFact),
    AlterTextSearch(crate::_internal::analysis::facts::AlterTextSearchFact),
    DropTextSearch(crate::_internal::analysis::facts::DropTextSearchFact),
    CreateForeignDataWrapper(crate::_internal::analysis::facts::CreateForeignDataWrapperFact),
    AlterForeignDataWrapper(crate::_internal::analysis::facts::AlterForeignDataWrapperFact),
    DropForeignDataWrapper(crate::_internal::analysis::facts::DropForeignDataWrapperFact),
    CreateServer(crate::_internal::analysis::facts::CreateServerFact),
    AlterServer(crate::_internal::analysis::facts::AlterServerFact),
    DropServer(crate::_internal::analysis::facts::DropServerFact),
    CreateUserMapping(crate::_internal::analysis::facts::CreateUserMappingFact),
    AlterUserMapping(crate::_internal::analysis::facts::AlterUserMappingFact),
    DropUserMapping(crate::_internal::analysis::facts::DropUserMappingFact),
    CreateForeignTable {
        table: Box<Mutation>,
        server_name: String,
    },
    AlterForeignTable {
        target: ObjectId,
        if_exists: bool,
        has_unsupported_action: bool,
    },
    DropForeignTable {
        targets: Vec<ObjectId>,
        if_exists: bool,
        cascade: bool,
    },
    ImportForeignSchema(crate::_internal::analysis::facts::ImportForeignSchemaFact),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RelationTargetMutation {
    pub id: ObjectId,
    pub only: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct LockTableMutation {
    pub targets: Vec<RelationTargetMutation>,
    pub mode: LockModeFact,
    pub nowait: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct TruncateMutation {
    pub targets: Vec<RelationTargetMutation>,
    pub cascade: bool,
    pub restart_identity: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateSchemaMutation {
    pub name: String,
    pub if_not_exists: bool,
    pub authorization: Option<crate::_internal::analysis::facts::RoleFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterSchemaMutation {
    Rename {
        old_name: String,
        new_name: String,
    },
    OwnerTo {
        name: String,
        new_owner: crate::_internal::analysis::facts::RoleFact,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropSchemaMutation {
    pub names: Vec<String>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreatePolicyMutation {
    pub name: String,
    pub table: ObjectId,
    pub permissive: bool,
    pub command: crate::_internal::analysis::facts::PolicyCommand,
    pub roles: Vec<crate::_internal::analysis::facts::RoleFact>,
    pub using_columns: Option<Vec<String>>,
    pub check_columns: Option<Vec<String>>,
    pub using_always_true: bool,
    pub check_always_true: bool,
    pub semantics_complete: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterPolicyMutation {
    pub name: String,
    pub table: ObjectId,
    pub action: crate::_internal::analysis::facts::AlterPolicyActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropPolicyMutation {
    pub name: String,
    pub table: ObjectId,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateRuleMutation {
    pub name: String,
    pub table: ObjectId,
    pub or_replace: bool,
    pub event: crate::_internal::analysis::facts::RuleEventFact,
    pub is_instead: bool,
    pub has_where: bool,
    pub is_do_nothing: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterRuleMutation {
    pub name: String,
    pub table: ObjectId,
    pub new_name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropRuleMutation {
    pub name: String,
    pub table: ObjectId,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateTriggerMutation {
    pub name: String,
    pub table: ObjectId,
    pub function_id: ObjectId,
    pub row_level: bool,
    pub is_constraint: bool,
    pub timing_event_mask: u8,
    pub or_replace: bool,
    pub update_of_columns: Vec<String>,
    pub when_columns: Vec<String>,
    pub when_uses_old: bool,
    pub when_uses_new: bool,
    pub has_old_table: bool,
    pub has_new_table: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterTriggerExtensionDependencyMutation {
    pub name: String,
    pub table: ObjectId,
    pub extension: String,
    pub is_no: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateAccessMethodMutation {
    pub name: String,
    pub method_type: crate::_internal::analysis::facts::AccessMethodTypeFact,
    pub handler_id: ObjectId,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropAccessMethodMutation {
    pub name: String,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateTablespaceMutation {
    pub name: String,
    pub owner: Option<crate::_internal::analysis::facts::RoleFact>,
    pub location: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterTablespaceMutation {
    pub name: String,
    pub action: crate::_internal::analysis::facts::AlterTablespaceActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropTablespaceMutation {
    pub name: String,
    pub if_exists: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ClusterMutation {
    pub table: Option<ObjectId>,
    pub index_name: Option<String>,
    pub verbose: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateEventTriggerMutation {
    pub name: String,
    pub event: String,
    pub function_id: ObjectId,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterEventTriggerMutation {
    pub name: String,
    pub action: crate::_internal::analysis::facts::AlterEventTriggerActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropEventTriggerMutation {
    pub name: String,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterSystemMutation {
    pub action: crate::_internal::analysis::facts::AlterRoleConfigActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropTriggerMutation {
    pub name: String,
    pub table: ObjectId,
    pub if_exists: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RenameTriggerMutation {
    pub name: String,
    pub table: ObjectId,
    pub new_name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropViewMutation {
    pub ids: Vec<ObjectId>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropMaterializedViewMutation {
    pub ids: Vec<ObjectId>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateMaterializedView {
    pub id: ObjectId,
    pub depends_on: Vec<ObjectId>,
    pub if_not_exists: bool,
    pub with_no_data: bool,
    pub columns: Vec<ViewColumn>,
    /// Explicit output-column names, applied to the projection prefix.
    pub column_list: Vec<String>,
    pub projection_complete: bool,
    pub routines: Vec<ViewRoutine>,
    pub cast_types: Vec<ObjectId>,
    pub column_dependencies: Vec<RoutineRelationDependency>,
    pub access_method: Option<String>,
    pub tablespace: Option<String>,
    pub options: Vec<crate::_internal::analysis::facts::AttributeFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RefreshMaterializedViewMutation {
    pub id: ObjectId,
    pub concurrently: bool,
    pub with_no_data: bool,
}

/// A routine a view calls. `signature` is the exact routine identity when the
/// call resolved to one; `name` always carries the qualified routine name.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ViewRoutine {
    pub name: ObjectId,
    pub signature: Option<ObjectId>,
    pub aggregate_only_clause: Option<crate::_internal::analysis::facts::AggregateOnlyClauseFact>,
}

/// A view or materialized view `ALTER`, with every action of the statement.
///
/// PostgreSQL applies the actions as one statement, and `IF EXISTS` guards the
/// lookup of the relation rather than each action, so the guard and the whole
/// action list travel together instead of through each action mutation.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterViewFamily {
    pub id: ObjectId,
    pub kind: RelationKind,
    pub if_exists: bool,
    pub actions: Vec<Mutation>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateSequenceMutation {
    pub id: ObjectId,
    pub if_not_exists: bool,
    pub owned_by: Option<(ObjectId, String)>,
    pub persistence: crate::_internal::model::sequence::SequencePersistence,
    pub options: IdentitySequenceOptionsMutation,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterSequenceMutation {
    pub id: ObjectId,
    pub if_exists: bool,
    /// Every option the statement carries, in written order.
    pub options: Vec<SequenceOptionMutation>,
    /// At most one statement form beyond the options.
    pub action: Option<AlterSequenceActionMutation>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterSequenceActionMutation {
    OwnerTo(crate::_internal::analysis::facts::RoleFact),
    RenameTo(ObjectId),
    SetSchema(ObjectId),
}

/// One resolved `ALTER SEQUENCE` option.
///
/// The options of a statement form one bag rather than a clause sequence:
/// PostgreSQL rejects a repeated option, then cross-checks the merged result.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum SequenceOptionMutation {
    As(String),
    Cache(i64),
    Cycle(bool),
    Increment(i64),
    Logged(bool),
    MaxValue(Option<i64>),
    MinValue(Option<i64>),
    OwnedBy(Option<(ObjectId, String)>),
    SequenceName(String),
    Start(i64),
    Restart(Option<i64>),
}

impl SequenceOptionMutation {
    /// The name PostgreSQL keys a repeated option on.
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::As(_) => "as",
            Self::Cache(_) => "cache",
            Self::Cycle(_) => "cycle",
            Self::Increment(_) => "increment",
            Self::Logged(_) => "logged",
            Self::MaxValue(_) => "maxvalue",
            Self::MinValue(_) => "minvalue",
            Self::OwnedBy(_) => "owned_by",
            Self::SequenceName(_) => "sequence_name",
            Self::Start(_) => "start",
            Self::Restart(_) => "restart",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropSequenceMutation {
    pub ids: Vec<ObjectId>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateExtensionMutation {
    pub name: String,
    pub if_not_exists: bool,
    pub schema: Option<String>,
    pub version: Option<String>,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterExtensionMutation {
    pub name: String,
    pub action: AlterExtensionActionMutation,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterExtensionActionMutation {
    Add(crate::_internal::model::extension::ExtensionMember),
    Drop(crate::_internal::model::extension::ExtensionMember),
    Update { version: Option<String> },
    SetSchema { new_schema: String },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropExtensionMutation {
    pub names: Vec<String>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateDomainMutation {
    pub id: ObjectId,
    pub base_type: String,
    pub collation: Option<WrittenName>,
    pub default: Option<DomainDefaultFact>,
    pub constraints: Vec<DomainConstraintFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterDomainMutation {
    pub id: ObjectId,
    pub action: Option<crate::_internal::analysis::facts::AlterDomainActionFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropDomainMutation {
    pub ids: Vec<ObjectId>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropTypeMutation {
    pub ids: Vec<ObjectId>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateTypeMutation {
    pub id: ObjectId,
    pub kind: TypeKind,
    pub multirange_name: Option<ObjectId>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterTypeMutation {
    pub id: ObjectId,
    pub action: AlterTypeActionMutation,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterTypeActionMutation {
    AddValue {
        new_value: String,
        neighbor: Option<String>,
        before: bool,
        if_not_exists: bool,
    },
    RenameValue {
        old_value: String,
        new_value: String,
    },
    OwnerTo {
        new_owner: crate::_internal::analysis::facts::RoleFact,
    },
    AddAttribute {
        name: String,
        data_type: String,
        collation: Option<String>,
        cascade: bool,
    },
    DropAttribute {
        name: String,
        if_exists: bool,
        cascade: bool,
    },
    AlterAttributeType {
        name: String,
        data_type: String,
        collation: Option<String>,
        cascade: bool,
    },
    RenameAttribute {
        old_name: String,
        new_name: String,
        cascade: bool,
    },
    SetOptions {
        options: crate::_internal::model::types::BaseTypeOptions,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateTable {
    pub id: ObjectId,
    pub if_not_exists: bool,
    pub as_select: bool,
    pub with_no_data: bool,
    pub as_select_columns_known: bool,
    pub persistence: PersistenceMutation,
    pub on_commit: Option<OnCommitMutation>,
    pub columns: Vec<ColumnMutation>,
    pub foreign_keys: Vec<FkMutation>,
    pub table_constraints: Vec<TableConstraintFact>,
    pub partition_by: Option<String>,
    /// Column keys resolved at visitor time — `(resolved_name, raw_spelling)`.
    /// Empty when the key uses unsupported expressions or there is no
    /// partition clause; callers fall back to `partition_by` in that case.
    pub partition_keys: Vec<(String, String)>,
    pub partition_strategy: Option<String>,
    pub partition_of: Option<ObjectId>,
    pub partition_bound: Option<String>,
    pub inherits: Vec<ObjectId>,
    /// Source tables and the supported column-property selection for `LIKE`.
    /// Object-producing options (constraints, indexes, and identity) remain
    /// rejected until their complete lifecycles are represented.
    pub like_sources: Vec<LikeSourceMutation>,
    pub of_type: Option<ObjectId>,
    pub access_method: Option<String>,
    pub tablespace: Option<String>,
    pub options: Vec<crate::_internal::analysis::facts::AttributeFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct LikeSourceMutation {
    pub relation: ObjectId,
    pub properties: crate::_internal::analysis::facts::LikePropertiesFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ColumnMutation {
    pub name: String,
    pub ty: Option<String>,
    pub type_modifier: Option<i32>,
    pub not_null: bool,
    pub is_primary_key: bool,
    pub primary_key_constraint_name: Option<String>,
    pub primary_key_is_deferrable: bool,
    pub is_unique: bool,
    pub unique_constraint_name: Option<String>,
    pub unique_is_deferrable: bool,
    pub default: Option<ExprIr>,
    pub generation: crate::_internal::analysis::facts::ColumnGeneration,
    pub identity_sequence: Option<IdentitySequenceOptionsMutation>,
    pub generated_expr: Option<ExprIr>,
    pub generated_expr_sql: Option<String>,
    pub collation: Option<String>,
    pub conflicting_nullability: bool,
    pub unique_nulls_not_distinct: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct IdentitySequenceOptionsMutation {
    pub data_type: Option<String>,
    pub start_value: Option<i64>,
    pub increment: Option<i64>,
    pub min_value: Option<Option<i64>>,
    pub max_value: Option<Option<i64>>,
    pub cache_size: Option<i64>,
    pub cycle: Option<bool>,
    pub persistence: Option<bool>,
    pub sequence_name: Option<ObjectId>,
    #[serde(default)]
    pub duplicate_option: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct FkMutation {
    pub constraint_name: Option<String>,
    pub to_table: ObjectId,
    pub from_columns: Vec<String>,
    pub to_columns: Vec<String>,
    pub on_delete_cascade: bool,
    pub on_update_cascade: bool,
    pub has_explicit_on_delete: bool,
    pub on_delete_restrict: bool,
    pub on_update_restrict: bool,
    pub is_deferrable: bool,
    pub unsupported_period_action: Option<String>,
    pub not_enforced: bool,
    pub has_enforced_clause: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateView {
    pub id: ObjectId,
    pub or_replace: bool,
    pub depends_on: Vec<ObjectId>,
    pub routines: Vec<ViewRoutine>,
    pub cast_types: Vec<ObjectId>,
    pub column_dependencies: Vec<RoutineRelationDependency>,
    /// Projected columns, empty when the projection could not be derived.
    pub columns: Vec<ViewColumn>,
    /// Explicit output-column names, applied to the projection prefix.
    pub column_list: Vec<String>,
    pub projection_complete: bool,
    /// `WITH (...)` options, plus a `check_option` folded from
    /// `WITH [LOCAL] CHECK OPTION`.
    pub options: Vec<AttributeFact>,
    /// Whether the query is automatically updatable, which `check_option`
    /// requires.
    pub updatability: ViewUpdatabilityFact,
    /// An aggregate-only call form that PostgreSQL resolves to a scalar
    /// routine, which makes the view statement itself invalid.
    pub invalid_aggregate: Option<String>,
}

/// A view's output column. The type is only known when the projection is a
/// plain reference to a known column.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ViewColumn {
    pub name: String,
    /// Catalog type name, normalised the way `format_type` reports it.
    pub data_type: Option<String>,
    pub type_modifier: Option<i32>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateIndex {
    pub id: ObjectId,
    pub explicit_name: bool,
    pub table: ObjectId,
    pub if_not_exists: bool,
    pub concurrently: bool,
    /// `ON ONLY`: recursion into partitions is declined.
    pub only: bool,
    pub using_method: Option<String>,
    pub predicate: IndexPredicate,
    pub unique: bool,
    pub nulls_not_distinct: bool,
    pub key_columns: Vec<String>,
    /// Aligned with key positions; `Some` carries the parsed expression.
    pub key_expressions: Vec<Option<ExprIr>>,
    /// True when any index key is an unparenthesized constant literal (rejected by PostgreSQL).
    pub has_bare_literal_key: bool,
    pub key_orders: Vec<IndexOrder>,
    pub key_opclasses: Vec<Option<WrittenName>>,
    pub key_collations: Vec<Option<WrittenName>>,
    pub included_columns: Vec<String>,
    pub tablespace: Option<String>,
    pub options: Vec<crate::_internal::analysis::facts::AttributeFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterTable {
    pub id: ObjectId,
    pub only: bool,
    pub if_exists: bool,
    pub action: AlterTableActionMutation,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Rename {
    pub old_id: ObjectId,
    pub new_id: ObjectId,
    pub if_exists: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropTable {
    pub ids: Vec<ObjectId>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropIndex {
    pub ids: Vec<ObjectId>,
    pub if_exists: bool,
    pub concurrently: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SearchPathChange {
    pub target: SearchPathTarget,
    pub local: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct TimeoutSettingChange {
    pub setting: TimeoutSetting,
    pub value: TimeoutSettingValue,
    pub local: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SavepointMutation {
    pub name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ReleaseSavepointMutation {
    pub name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RollbackToSavepointMutation {
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoutineRelationDependency {
    pub relation: ObjectId,
    pub column: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RoutineReturnExprMutation {
    LiteralType(String),
    ExplicitCast(String),
    Column {
        relation: Option<ObjectId>,
        column: String,
    },
    ParameterType(String),
    RoutineCall(ObjectId),
    MultiColumn,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct RoutineBodyDependencies {
    pub relations: Vec<RoutineRelationDependency>,
    pub routines: Vec<ViewRoutine>,
    pub types: Vec<ObjectId>,
    pub unqualified_columns: Vec<String>,
    pub return_expr: Option<RoutineReturnExprMutation>,
    pub has_syntax_error: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateFunctionMutation {
    pub id: ObjectId,
    pub or_replace: bool,
    pub params: Vec<crate::_internal::analysis::facts::ParamFact>,
    pub return_type: Option<crate::_internal::analysis::facts::RetTypeFact>,
    pub options: Vec<crate::_internal::analysis::facts::FuncOptionFact>,
    pub body_dependencies: RoutineBodyDependencies,
    pub validation_dependencies: RoutineBodyDependencies,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterFunctionMutation {
    pub id: ObjectId,
    pub action: crate::_internal::analysis::facts::AlterFunctionAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropFunctionMutation {
    pub signatures: Vec<crate::_internal::analysis::facts::FunctionSigFact>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateProcedureMutation {
    pub id: ObjectId,
    pub or_replace: bool,
    pub params: Vec<crate::_internal::analysis::facts::ParamFact>,
    pub options: Vec<crate::_internal::analysis::facts::FuncOptionFact>,
    pub body_dependencies: RoutineBodyDependencies,
    pub validation_dependencies: RoutineBodyDependencies,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterProcedureMutation {
    pub id: ObjectId,
    pub action: crate::_internal::analysis::facts::AlterFunctionAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropProcedureMutation {
    pub signatures: Vec<crate::_internal::analysis::facts::FunctionSigFact>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateAggregateMutation {
    pub id: ObjectId,
    pub or_replace: bool,
    pub params: Vec<crate::_internal::analysis::facts::ParamFact>,
    pub kind: crate::_internal::model::aggregate::AggregateKind,
    pub direct_count: usize,
    /// The attribute list the parser retained, kept so the applied state can
    /// record what it does and does not model.
    pub definition: Vec<crate::_internal::analysis::facts::AggregateOptionFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterAggregateMutation {
    pub id: ObjectId,
    pub action: crate::_internal::analysis::facts::AlterFunctionAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropAggregateMutation {
    pub signatures: Vec<crate::_internal::analysis::facts::FunctionSigFact>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterRoutineMutation {
    pub id: ObjectId,
    pub action: crate::_internal::analysis::facts::AlterFunctionAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropRoutineMutation {
    pub signatures: Vec<crate::_internal::analysis::facts::FunctionSigFact>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreatePublicationMutation {
    pub name: String,
    pub scope: crate::_internal::analysis::facts::PublicationScope,
    pub all_sequences: bool,
    pub params: Vec<crate::_internal::analysis::facts::AttributeFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterPublicationMutation {
    pub name: String,
    pub action: crate::_internal::analysis::facts::AlterPublicationActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropPublicationMutation {
    pub names: Vec<String>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateSubscriptionMutation {
    pub name: Option<String>,
    pub connection: crate::_internal::analysis::facts::ConnectionTarget,
    pub publications: Vec<String>,
    pub params: Option<Vec<crate::_internal::analysis::facts::AttributeFact>>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterSubscriptionMutation {
    pub name: String,
    pub action: crate::_internal::analysis::facts::AlterSubscriptionActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropSubscriptionMutation {
    pub name: String,
    pub if_exists: bool,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub(crate) struct CreateRoleMutation {
    pub name: String,
    pub inherits: bool,
    pub can_login: bool,
    pub is_superuser: bool,
    pub can_create_db: bool,
    pub can_create_role: bool,
    pub can_replicate: bool,
    pub can_bypass_rls: bool,
    pub connection_limit: Option<i32>,
    pub valid_until: Option<String>,
    pub in_roles: Vec<crate::_internal::analysis::facts::RoleFact>,
    pub role_members: Vec<crate::_internal::analysis::facts::RoleFact>,
    pub admin_members: Vec<crate::_internal::analysis::facts::RoleFact>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub(crate) struct AlterRoleMutation {
    pub name: crate::_internal::analysis::facts::RoleFact,
    pub is_all_roles: bool,
    pub in_database: Option<String>,
    pub inherits: Option<bool>,
    pub can_login: Option<bool>,
    pub is_superuser: Option<bool>,
    pub can_create_db: Option<bool>,
    pub can_create_role: Option<bool>,
    pub can_replicate: Option<bool>,
    pub can_bypass_rls: Option<bool>,
    pub connection_limit: Option<i32>,
    pub valid_until: Option<String>,
    pub rename_to: Option<String>,
    pub group_membership: Option<crate::_internal::analysis::facts::AlterGroupMembershipActionFact>,
    pub config_action: Option<crate::_internal::analysis::facts::AlterRoleConfigActionFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropRoleMutation {
    pub names: Vec<String>,
    pub if_exists: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ResolvedGrantTarget {
    Tables(Vec<ObjectId>),
    AllTablesInSchema(Vec<String>),
    Sequences(Vec<ObjectId>),
    AllSequencesInSchema(Vec<String>),
    Functions(Vec<ObjectId>),
    Procedures(Vec<ObjectId>),
    Routines(Vec<ObjectId>),
    AllFunctionsInSchema(Vec<String>),
    AllProceduresInSchema(Vec<String>),
    AllRoutinesInSchema(Vec<String>),
    Schemas(Vec<String>),
    Databases(Vec<String>),
    Domains(Vec<ObjectId>),
    Types(Vec<ObjectId>),
    Tablespaces(Vec<String>),
    ForeignDataWrappers(Vec<String>),
    ForeignServers(Vec<String>),
    Languages(Vec<String>),
    LargeObjects(Vec<String>),
    Parameters(Vec<String>),
    PropertyGraphs(Vec<ObjectId>),
    Roles(Vec<ObjectId>),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct GrantMutation {
    pub privileges: crate::_internal::analysis::facts::PrivilegeSpec,
    pub column_privileges: Vec<(
        crate::_internal::analysis::facts::PrivilegeFact,
        Vec<String>,
    )>,
    pub target: ResolvedGrantTarget,
    pub grantees: Vec<crate::_internal::analysis::facts::RoleFact>,
    pub with_grant_option: bool,
    pub role_options: Vec<crate::_internal::analysis::facts::RoleMembershipOptionFact>,
    pub granted_by: Option<crate::_internal::analysis::facts::RoleFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RevokeMutation {
    pub grant_option_only: bool,
    pub role_option: Option<crate::_internal::analysis::facts::RoleMembershipOptionFact>,
    pub privileges: crate::_internal::analysis::facts::PrivilegeSpec,
    pub column_privileges: Vec<(
        crate::_internal::analysis::facts::PrivilegeFact,
        Vec<String>,
    )>,
    pub target: ResolvedGrantTarget,
    pub revokees: Vec<crate::_internal::analysis::facts::RoleFact>,
    pub granted_by: Option<crate::_internal::analysis::facts::RoleFact>,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterDefaultPrivilegesMutation {
    pub for_roles: Vec<crate::_internal::analysis::facts::RoleFact>,
    pub in_schemas: Vec<String>,
    pub action: crate::_internal::analysis::facts::AlterDefaultPrivilegesActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ReassignOwnedMutation {
    pub old_roles: Vec<crate::_internal::analysis::facts::RoleFact>,
    pub new_role: crate::_internal::analysis::facts::RoleFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropOwnedMutation {
    pub roles: Vec<crate::_internal::analysis::facts::RoleFact>,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateDatabaseMutation {
    pub name: String,
    pub options: Vec<crate::_internal::analysis::facts::DatabaseOptionFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterDatabaseMutation {
    pub id: ObjectId,
    pub action: crate::_internal::analysis::facts::AlterDatabaseAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropDatabaseMutation {
    pub id: ObjectId,
    pub if_exists: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum OpaqueMutation {
    /// Squawk accepted the statement but safe-migrate has no typed extractor
    /// for it. Treating it as a no-op would leave later analysis falsely exact.
    UnsupportedStatement,
    DoBlock,
    Execute,
    PrepareTransaction,
    SetTransaction,
    SetConstraints,
    /// A statement named a catalog object that the baseline does not contain.
    /// `schema-drift` reports which object was missing.
    UnresolvedReference {
        object_kind: crate::_internal::report::violations::ObjectKind,
        object_name: String,
    },
    /// A syntax/version-level error that PostgreSQL rejects before execution,
    /// routed through `AnalysisState::apply` so transaction abort and savepoint
    /// recovery behave identically to state conflicts.
    SyntaxConflict(String),
    /// Dynamic PL/pgSQL `EXECUTE` statement using unquoted `||` concatenation or `format('%s', ...)`.
    DynamicExecuteConcatenation {
        detail: String,
    },
}

/// A single resolved target partition in `ALTER TABLE ... SPLIT PARTITION ... INTO (...)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SplitPartitionTargetMutation {
    pub id: ObjectId,
    pub bound: String,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterTableActionMutation {
    AddColumn {
        name: String,
        ty: Option<String>,
        if_not_exists: bool,
        not_null: bool,
        default: Option<ExprIr>,
        depends_on: Option<(ObjectId, String)>,
        generation: crate::_internal::analysis::facts::ColumnGeneration,
        identity_sequence: Option<IdentitySequenceOptionsMutation>,
        generated_expr: Option<ExprIr>,
        generated_expr_sql: Option<String>,
    },
    DropColumn {
        name: String,
        if_exists: bool,
        cascade: bool,
    },
    RenameColumn {
        from: String,
        to: String,
    },
    AddForeignKey {
        constraint_name: Option<String>,
        to_table: ObjectId,
        from_columns: Vec<String>,
        to_columns: Vec<String>,
        not_valid: bool,
        not_enforced: bool,
        has_enforced_clause: bool,
        on_delete_cascade: bool,
        on_update_cascade: bool,
        has_explicit_on_delete: bool,
        on_delete_restrict: bool,
        on_update_restrict: bool,
        is_deferrable: bool,
        unsupported_period_action: Option<String>,
        inline_with_add_column: bool,
    },
    AlterConstraint {
        name: Option<String>,
        deferrable: Option<bool>,
        initially_deferred: Option<bool>,
        enforced: Option<bool>,
        inherit: Option<bool>,
    },
    RenameConstraint {
        old_name: String,
        new_name: String,
    },
    DropConstraint {
        name: String,
        if_exists: bool,
        cascade: bool,
    },
    AddCheckConstraint {
        constraint_name: Option<String>,
        definition: String,
        expr: Option<ExprIr>,
        columns: Vec<String>,
        columns_complete: bool,
        not_valid: bool,
        not_enforced: bool,
        has_enforced_clause: bool,
        has_subquery: bool,
        is_deferrable: bool,
        no_inherit: bool,
    },
    AddUniqueConstraint {
        constraint_name: Option<String>,
        columns: Vec<String>,
        using_index: Option<ObjectId>,
        nulls_not_distinct: bool,
        without_overlaps: bool,
        is_deferrable: bool,
    },
    AddPrimaryKeyConstraint {
        constraint_name: Option<String>,
        columns: Vec<String>,
        using_index: Option<ObjectId>,
        without_overlaps: bool,
        is_deferrable: bool,
    },
    AddExcludeConstraint {
        constraint_name: Option<String>,
        using_method: Option<String>,
        columns: Vec<String>,
        referenced_columns: Vec<String>,
        columns_complete: bool,
        not_enforced: bool,
    },
    SetNotNull {
        column: String,
    },
    AddNotNullConstraint {
        constraint_name: Option<String>,
        column: String,
        not_valid: bool,
        no_inherit: bool,
    },
    DropNotNull {
        column: String,
    },
    SetType {
        column: String,
        ty: String,
        has_using: bool,
        using_is_identity_cast: bool,
        has_collation: bool,
    },
    SetDefault {
        column: String,
        default: Option<ExprIr>,
    },
    AddIdentity {
        column: String,
        generation: crate::_internal::analysis::facts::ColumnGeneration,
        identity_sequence: IdentitySequenceOptionsMutation,
    },
    DropIdentity {
        column: String,
        if_exists: bool,
    },
    SetIdentityGeneration {
        column: String,
        generation: Option<crate::_internal::analysis::facts::ColumnGeneration>,
        sequence_options: Vec<SequenceOptionMutation>,
    },
    SetGeneratedExpression {
        column: String,
        expr: ExprIr,
        expression_sql: String,
    },
    SetColumnOptions {
        column: String,
        attributes: Vec<crate::_internal::analysis::facts::AttributeFact>,
    },
    ResetColumnOptions {
        column: String,
        attributes: Vec<crate::_internal::analysis::facts::AttributeFact>,
    },
    SetTableOptions {
        attributes: Vec<crate::_internal::analysis::facts::AttributeFact>,
    },
    ResetTableOptions {
        attributes: Vec<crate::_internal::analysis::facts::AttributeFact>,
    },
    AlterColumnInheritance,
    MergePartitions {
        sources: Vec<ObjectId>,
        target: ObjectId,
    },
    SplitPartition {
        source: ObjectId,
        targets: Vec<SplitPartitionTargetMutation>,
    },
    ValidateConstraint {
        constraint_name: String,
    },
    DisableTrigger {
        trigger_name: Option<String>,
    },
    EnableTrigger {
        trigger_name: Option<String>,
    },
    SetTriggerMode {
        trigger_name: Option<String>,
        mode: crate::_internal::model::trigger::TriggerEnableMode,
    },
    AttachPartition {
        child: ObjectId,
        strategy: Option<String>,
        bound: Option<String>,
    },
    DetachPartition {
        child: ObjectId,
        mode: crate::_internal::analysis::facts::DetachPartitionMode,
    },
    InheritTable {
        parent: ObjectId,
    },
    NoInheritTable {
        parent: ObjectId,
    },
    SetOfType {
        type_id: Option<ObjectId>,
    },
    SetStorage {
        column: String,
        mode: String,
    },
    SetCompression {
        column: String,
        method: Option<String>,
    },
    SetStatistics {
        column: String,
        target: Option<i32>,
    },
    DropGeneratedExpression {
        column: String,
        if_exists: bool,
    },
    SetAccessMethod {
        access_method: Option<String>,
    },
    SetTablespace {
        tablespace: String,
    },
    SetPersistence {
        persistence: crate::_internal::model::relation::Persistence,
    },
    SetCluster {
        index: Option<ObjectId>,
    },
    SetRowSecurity {
        enabled: bool,
    },
    SetForceRowSecurity {
        enabled: bool,
    },
    SetReplicaIdentity {
        option: ReplicaIdentityMutation,
    },
    SetRuleMode {
        rule_name: Option<String>,
        mode: crate::_internal::model::relation::RuleEnableMode,
    },
    OwnerTo {
        new_owner: crate::_internal::analysis::facts::RoleFact,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterIndexMutation {
    pub index_id: ObjectId,
    pub if_exists: bool,
    pub actions: Vec<AlterIndexActionMutation>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterIndexAllInTablespaceMutation {
    pub source_tablespace: String,
    pub target_tablespace: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterIndexActionMutation {
    RenameTo {
        new_id: ObjectId,
    },
    SetTablespace {
        tablespace_name: String,
    },
    AttachPartition {
        partition_id: ObjectId,
    },
    DependsOnExtension {
        extension_name: String,
    },
    NoDependsOnExtension {
        extension_name: String,
    },
    SetStatistics {
        /// The index column targeted, by name or 1-based number.
        column: crate::_internal::analysis::facts::IndexStatisticsColumn,
        target: crate::_internal::analysis::facts::StatisticsTarget,
    },
    SetOptions {
        options: Vec<crate::_internal::analysis::facts::AttributeFact>,
    },
    ResetOptions {
        options: Vec<crate::_internal::analysis::facts::AttributeFact>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CastMethodMutation {
    WithFunction(ObjectId),
    WithoutFunction,
    WithInout,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreateCastMutation {
    pub source_type: String,
    pub target_type: String,
    pub method: CastMethodMutation,
    pub context: crate::_internal::analysis::facts::CastContextFact,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DropCastMutation {
    pub source_type: String,
    pub target_type: String,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateStatisticsMutation {
    pub id: Option<ObjectId>,
    pub if_not_exists: bool,
    pub kinds: Vec<String>,
    pub columns: Vec<String>,
    pub name_elements: Vec<String>,
    pub expression_columns: Vec<String>,
    pub expressions: Vec<String>,
    pub expression_count: usize,
    pub expressions_sql: Option<String>,
    pub expression_routines: Vec<ViewRoutine>,
    pub expression_types: Vec<ObjectId>,
    pub expression_result_types: Vec<ObjectId>,
    pub table: ObjectId,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterStatisticsMutation {
    pub id: ObjectId,
    pub if_exists: bool,
    pub action: crate::_internal::analysis::facts::AlterStatisticsActionFact,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DropStatisticsMutation {
    pub ids: Vec<ObjectId>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AnalyzeTargetMutation {
    pub table_id: ObjectId,
    pub is_unqualified: bool,
    pub columns: Vec<String>,
    pub only: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AnalyzeMutation {
    pub options: Vec<crate::_internal::analysis::facts::AttributeFact>,
    pub targets: Vec<AnalyzeTargetMutation>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DmlReferencedColumnMutation {
    pub relation: ObjectId,
    pub column: String,
    pub candidate_group: Option<usize>,
    pub shadowable: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DmlMutation {
    pub kind: crate::_internal::analysis::facts::DmlKind,
    pub target_id: ObjectId,
    pub only: bool,
    pub target_is_cte: bool,
    pub explicit_target_columns:
        Option<Vec<crate::_internal::analysis::facts::DmlTargetColumnFact>>,
    pub insert_source: Option<crate::_internal::analysis::facts::DmlInsertSourceFact>,
    pub insert_source_relations: Vec<ObjectId>,
    pub overriding: Option<crate::_internal::analysis::facts::DmlOverridingKind>,
    pub on_conflict: Option<crate::_internal::analysis::facts::DmlOnConflictFact>,
    pub assignments: Vec<crate::_internal::analysis::facts::DmlAssignmentFact>,
    pub merge_actions: Vec<crate::_internal::analysis::facts::DmlMergeActionFact>,
    pub has_where: bool,
    pub where_is_const_false: bool,
    pub where_expr_ir: Option<crate::_internal::analysis::expr_ir::ExprIr>,
    pub has_from_or_using: bool,
    pub predicate_target_columns: Vec<String>,
    pub referenced_columns: Vec<DmlReferencedColumnMutation>,
    pub has_returning: bool,
    pub has_merge_not_matched_by_source: bool,
    pub has_nonzero_offset: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CopyMutation {
    pub target_id: Option<ObjectId>,
    pub columns: Vec<String>,
    pub is_from: bool,
    pub has_where: bool,
    pub is_query: bool,
    pub freeze: bool,
    pub format: Option<String>,
    pub on_error: Option<String>,
    pub reject_limit: Option<String>,
    pub header: Option<String>,
    pub force_array: bool,
    pub where_system_columns: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CallMutation {
    pub schema: Option<String>,
    pub name: String,
    pub arg_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExplainMutation {
    pub is_analyze: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PrepareMutation {
    pub name: String,
    pub body: Vec<Mutation>,
    pub query_relations: Vec<ObjectId>,
    pub query_columns: Vec<RoutineRelationDependency>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeallocateMutation {
    pub name: Option<String>,
}

impl Mutation {
    /// `None` for control flow, settings, synthetic mutations, and statements
    /// naming several targets; callers must then report an unknown subject.
    pub(crate) fn primary_object(&self) -> Option<(ObjectKind, String)> {
        let one = |kind: ObjectKind, id: &ObjectId| Some((kind, id.to_string()));
        let many = |kind: ObjectKind, ids: &[ObjectId]| match ids {
            [id] => Some((kind, id.to_string())),
            _ => None,
        };

        match self {
            Mutation::CreateSchema(m) => Some((ObjectKind::Schema, m.name.clone())),
            Mutation::CreateTable(m) => one(ObjectKind::Table, &m.id),
            Mutation::CreateView(m) => one(ObjectKind::View, &m.id),
            Mutation::CreateMaterializedView(m) => one(ObjectKind::MaterializedView, &m.id),
            Mutation::CreateIndex(m) => one(ObjectKind::Index, &m.id),
            Mutation::CreateType(m) => one(ObjectKind::Type, &m.id),
            Mutation::CreateDomain(m) => one(ObjectKind::Domain, &m.id),
            Mutation::CreateSequence(m) => one(ObjectKind::Sequence, &m.id),
            Mutation::CreateFunction(m) => one(ObjectKind::Function, &m.id),
            Mutation::CreateProcedure(m) => one(ObjectKind::Procedure, &m.id),
            Mutation::CreateAggregate(m) => one(ObjectKind::Function, &m.id),
            Mutation::CreatePublication(m) => Some((ObjectKind::Publication, m.name.clone())),
            Mutation::CreateSubscription(m) => {
                m.name.clone().map(|name| (ObjectKind::Subscription, name))
            }
            Mutation::CreateRole(m) => Some((ObjectKind::Role, m.name.clone())),
            Mutation::CreatePolicy(m) => Some((ObjectKind::Policy, policy_name(m))),
            Mutation::CreateTrigger(m) => Some((ObjectKind::Trigger, m.name.clone())),

            Mutation::AlterTable(m) => one(ObjectKind::Table, &m.id),
            Mutation::AlterIndex(m) => one(ObjectKind::Index, &m.index_id),
            Mutation::AlterIndexAllInTablespace(m) => {
                Some((ObjectKind::Index, m.source_tablespace.clone()))
            }
            Mutation::Rename(m) => one(ObjectKind::Table, &m.old_id),

            Mutation::DropTable(m) => many(ObjectKind::Table, &m.ids),
            Mutation::DropView(m) => many(ObjectKind::View, &m.ids),
            Mutation::DropIndex(m) => many(ObjectKind::Index, &m.ids),
            Mutation::DropType(m) => many(ObjectKind::Type, &m.ids),
            Mutation::DropDomain(m) => many(ObjectKind::Domain, &m.ids),
            Mutation::DropSequence(m) => many(ObjectKind::Sequence, &m.ids),
            Mutation::DropTrigger(m) => Some((ObjectKind::Trigger, m.name.clone())),

            Mutation::Reindex { target, .. } => Some(match target.as_ref()? {
                ReindexTargetMutation::Database(name) => (ObjectKind::Database, name.clone()),
                ReindexTargetMutation::Schema(name) => (ObjectKind::Schema, name.clone()),
                ReindexTargetMutation::System(name) => (
                    ObjectKind::Unknown,
                    name.clone().unwrap_or_else(|| "system".to_string()),
                ),
                ReindexTargetMutation::Table(id) => (ObjectKind::Table, id.to_string()),
                ReindexTargetMutation::Index(id) => (ObjectKind::Index, id.to_string()),
            }),
            Mutation::Vacuum { table_id, .. } | Mutation::Repack { table_id, .. } => table_id
                .as_ref()
                .map(|id| (ObjectKind::Table, id.to_string())),
            Mutation::Wait | Mutation::ValidateGuc { .. } => None,
            Mutation::Cluster(c) => c
                .table
                .as_ref()
                .map(|id| (ObjectKind::Table, id.to_string())),
            Mutation::LockTable(m) => relation_target(&m.targets),
            Mutation::Truncate(m) => relation_target(&m.targets),
            Mutation::Copy(m) => m
                .target_id
                .as_ref()
                .map(|id| (ObjectKind::Table, id.to_string())),
            Mutation::Call(m) => Some((
                ObjectKind::Procedure,
                match &m.schema {
                    Some(schema) => format!("{schema}.{}", m.name),
                    None => m.name.clone(),
                },
            )),
            Mutation::Dml(m) => one(ObjectKind::Table, &m.target_id),

            _ => None,
        }
    }
}

/// A policy is reported as `table.policy`, matching how PostgreSQL names it.
fn policy_name(m: &CreatePolicyMutation) -> String {
    format!("{}.{}", m.table.name, m.name)
}

/// Locking or truncating several relations has no single subject.
fn relation_target(targets: &[RelationTargetMutation]) -> Option<(ObjectKind, String)> {
    match targets {
        [RelationTargetMutation { id, .. }] => Some((ObjectKind::Table, id.to_string())),
        _ => None,
    }
}
