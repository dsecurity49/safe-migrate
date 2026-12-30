//! Rule `high-lock-risk`: predicts the PostgreSQL lock mode (`ACCESS EXCLUSIVE`, `SHARE`,
//! `SHARE UPDATE EXCLUSIVE`, etc.) acquired by each DDL operation and warns when reads or writes are blocked.

use crate::_internal::analysis::facts::{
    AlterDomainActionFact, DetachPartitionMode, DomainConstraintFact, LockModeFact,
};
use crate::_internal::analysis::graph::DependencyKind;
use crate::_internal::analysis::mutations::{
    AlterIndexActionMutation, AlterTableActionMutation, Mutation, ReindexTargetMutation,
};
use crate::_internal::analysis::state::{AnalysisState, PreState};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::constraint::ConstraintKind;
use crate::_internal::model::relation::Persistence;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleContext};
use std::collections::HashSet;

/// A lock a statement is expected to hold. Kept separate from scan/rewrite
/// cost so the lock warning survives even when row statistics say the table is
/// small.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LockTarget {
    pub relation: ObjectId,
    pub mode: LockModeFact,
    pub role: LockTargetRole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockTargetRole {
    Subject,
    Referenced,
    Referencing,
    Parent,
    Child,
    DefaultPartition,
    Index,
    MaterializedView,
}

impl LockTargetRole {
    fn label(self) -> &'static str {
        match self {
            Self::Subject => "table",
            Self::Referenced => "referenced table",
            Self::Referencing => "referencing table",
            Self::Parent => "parent table",
            Self::Child => "partition",
            Self::DefaultPartition => "default partition",
            Self::Index => "index",
            Self::MaterializedView => "materialized view",
        }
    }
}

/// Work PostgreSQL performs while it holds the predicted locks. The lock itself
/// lasts until the end of the transaction, so this only explains why the
/// statement is slow, not how long the lock is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockWork {
    MetadataOnly,
    TableScan,
    ConditionalTableScan,
    TableRewrite,
    IndexBuild,
}

impl LockWork {
    fn phrase(self) -> &'static str {
        match self {
            Self::MetadataOnly => "",
            Self::TableScan => ", scanning the table",
            Self::ConditionalTableScan => {
                ", scanning the table if the indexed columns are not already NOT NULL"
            }
            Self::TableRewrite => ", rewriting the table",
            Self::IndexBuild => ", building the index",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LockPrediction {
    pub object_kind: ObjectKind,
    pub object_name: String,
    pub operation: &'static str,
    pub work: LockWork,
    pub targets: Vec<LockTarget>,
}

const SET_STORAGE_OPERATION: &str = "Changing a column storage parameter";

pub(crate) struct LockRiskRule;

impl Rule for LockRiskRule {
    fn id(&self) -> &'static str {
        "lock-risk"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier3
    }

    fn recipe(&self) -> &'static str {
        "Set a bounded lock_timeout, run during a low-traffic window, and prefer concurrent or NOT VALID alternatives where PostgreSQL supports them."
    }

    fn evaluates_when_unresolved(
        &self,
        _transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        true
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        !matches!(
            mutation,
            Mutation::NoStateChange { .. }
                | Mutation::CheckTimeouts { .. }
                | Mutation::TimeoutSetting { .. }
                | Mutation::SearchPath(_)
                | Mutation::ResetSettings { .. }
                | Mutation::Sleep { .. }
                | Mutation::SetTransactionMode { .. }
                | Mutation::Discard { .. }
                | Mutation::CheckTxEnumCasts(_)
                | Mutation::BeginTransaction
                | Mutation::CommitTransaction
                | Mutation::CommitAndChain
                | Mutation::RollbackTransaction
                | Mutation::RollbackAndChain
                | Mutation::Savepoint(_)
                | Mutation::ReleaseSavepoint(_)
                | Mutation::RollbackToSavepoint(_)
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop()
            || (context.result().is_conflict()
                && !context
                    .result()
                    .conflict_reason()
                    .is_some_and(|r| r.contains("can only have storage PLAIN")))
        {
            return Vec::new();
        }

        predict_locks(context.mutation(), context.pre_state(), context.state())
            .into_iter()
            .filter_map(|prediction| {
                let targets = prediction
                    .targets
                    .into_iter()
                    .filter(|target| {
                        !target_is_session_private(
                            context.pre_state(),
                            context.state(),
                            &target.relation,
                        )
                    })
                    .collect::<Vec<_>>();
                if targets.is_empty() {
                    return None;
                }

                let rule_id = if prediction.operation == SET_STORAGE_OPERATION {
                    "set-storage-lock"
                } else {
                    self.id()
                };
                Some(Violation {
                    source_range: None,
                    rule_id,
                    object_kind: prediction.object_kind,
                    object_name: prediction.object_name,
                    tier: self.default_tier(),
                    reason: format_reason(prediction.operation, prediction.work, &targets),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                })
            })
            .collect()
    }

    fn not_evaluated_cause(
        &self,
        context: &RuleContext<'_>,
    ) -> Option<crate::_internal::analysis::evidence::EvidenceCode> {
        if context.result().is_noop() || context.result().is_conflict() {
            return None;
        }
        let predictions = predict_locks(context.mutation(), context.pre_state(), context.state());
        if !predictions.is_empty() {
            return None;
        }
        if mutation_targets_only_temporary_relations(context.mutation(), context.pre_state()) {
            return None;
        }
        lock_prediction_expected(context.mutation()).then_some(
            crate::_internal::analysis::evidence::EvidenceCode::LockPredictionUnavailable,
        )
    }
}

/// Whether every relation this mutation names is known to be temporary.
///
/// Temporary relations do not warrant a coverage gap: their locks are local to
/// the session and cannot block production traffic.
fn mutation_targets_only_temporary_relations(mutation: &Mutation, pre_state: &PreState) -> bool {
    let ids: Vec<&ObjectId> = match mutation {
        Mutation::DropTable(drop) => drop.ids.iter().collect(),
        Mutation::DropForeignTable { targets, .. } => targets.iter().collect(),
        Mutation::DropView(drop) => drop.ids.iter().collect(),
        Mutation::DropMaterializedView(drop) => drop.ids.iter().collect(),
        Mutation::AlterViewFamily(alter) => vec![&alter.id],
        Mutation::ChangeRelationOwner { id, .. }
        | Mutation::SetReloptions { id, .. }
        | Mutation::ResetReloptions { id, .. } => vec![id],
        Mutation::CreatePolicy(policy) => vec![&policy.table],
        Mutation::AlterPolicy(policy) => vec![&policy.table],
        Mutation::DropPolicy(policy) => vec![&policy.table],
        Mutation::CreateRule(rule) => vec![&rule.table],
        Mutation::AlterRule(rule) => vec![&rule.table],
        Mutation::DropRule(rule) => vec![&rule.table],
        Mutation::CreateTrigger(trigger) => vec![&trigger.table],
        Mutation::DropTrigger(trigger) => vec![&trigger.table],
        Mutation::RenameTrigger(trigger) => vec![&trigger.table],
        Mutation::Rename(rename) => vec![&rename.old_id],
        Mutation::Grant(grant) => match &grant.target {
            crate::_internal::analysis::mutations::ResolvedGrantTarget::Tables(ids) => {
                ids.iter().collect()
            }
            _ => return false,
        },
        Mutation::Revoke(revoke) => match &revoke.target {
            crate::_internal::analysis::mutations::ResolvedGrantTarget::Tables(ids) => {
                ids.iter().collect()
            }
            _ => return false,
        },
        _ => return false,
    };
    !ids.is_empty()
        && ids.iter().all(|id| {
            pre_state
                .relations
                .get(*id)
                .is_some_and(|relation| relation.persistence == Persistence::Temporary)
        })
}

/// Whether PostgreSQL can take a relation lock for this mutation.
///
/// Any prediction means the curated predictor covers the operation, including
/// temporary-only targets. This is the fallback for operations it does not
/// model at all.
fn lock_prediction_expected(mutation: &Mutation) -> bool {
    match mutation {
        Mutation::CreateTable(create) => {
            create.partition_of.is_some() || !create.foreign_keys.is_empty()
        }
        Mutation::CreateForeignTable { table, .. } => lock_prediction_expected(table),
        Mutation::DropForeignTable { .. } => true,
        Mutation::AlterTable(alter) => !alter_table_action_is_known_metadata_only(&alter.action),
        Mutation::CreateIndex(create) => !create.concurrently,
        Mutation::DropIndex(drop) => !drop.concurrently,
        Mutation::RefreshMaterializedView(refresh) => !refresh.concurrently,
        Mutation::Reindex { concurrently, .. } => !concurrently,
        Mutation::Vacuum { is_full, .. } => *is_full,
        Mutation::Repack { concurrently, .. } => !*concurrently,
        Mutation::Wait | Mutation::ValidateGuc { .. } => false,
        Mutation::DropTable(_)
        | Mutation::DropType(_)
        | Mutation::DropDomain(_)
        | Mutation::DropExtension(_)
        | Mutation::AlterIndex(_)
        | Mutation::AlterIndexAllInTablespace(_)
        | Mutation::AlterType(_) => true,
        Mutation::DropView(_)
        | Mutation::DropMaterializedView(_)
        | Mutation::AlterViewFamily(_)
        | Mutation::ChangeRelationOwner { .. }
        | Mutation::SetReloptions { .. }
        | Mutation::ResetReloptions { .. }
        | Mutation::CreatePolicy(_)
        | Mutation::AlterPolicy(_)
        | Mutation::DropPolicy(_)
        | Mutation::CreateTrigger(_)
        | Mutation::DropTrigger(_)
        | Mutation::RenameTrigger(_)
        | Mutation::Grant(_)
        | Mutation::Revoke(_)
        | Mutation::Rename(_) => false,
        Mutation::CreateSchema(_)
        | Mutation::AlterSchema(_)
        | Mutation::DropSchema(_)
        | Mutation::CreateView(_)
        | Mutation::CreateMaterializedView(_)
        | Mutation::CreateType(_)
        | Mutation::RenameType(_)
        | Mutation::CreateExtension(_)
        | Mutation::AlterExtension(_)
        | Mutation::CreateDomain(_)
        | Mutation::AlterDomain(_)
        | Mutation::RenameDomain(_)
        | Mutation::CreateSequence(_)
        | Mutation::AlterSequence(_)
        | Mutation::DropSequence(_)
        | Mutation::LockTable(_)
        | Mutation::Truncate(_)
        | Mutation::CommentOnRelation { .. }
        | Mutation::CommentOnColumn { .. }
        | Mutation::CommentOnSchema { .. }
        | Mutation::CommentOnType { .. }
        | Mutation::NoStateChange { .. }
        | Mutation::SetColumnDefault { .. }
        | Mutation::SearchPath(_)
        | Mutation::TimeoutSetting(_)
        | Mutation::ResetSettings(_)
        | Mutation::CheckTimeouts { .. }
        | Mutation::Sleep { .. }
        | Mutation::SetTransactionMode { .. }
        | Mutation::Discard { .. }
        | Mutation::CheckTxEnumCasts(_)
        | Mutation::BeginTransaction
        | Mutation::CommitTransaction
        | Mutation::CommitAndChain
        | Mutation::RollbackTransaction
        | Mutation::RollbackAndChain
        | Mutation::RollbackToSavepoint(_)
        | Mutation::Savepoint(_)
        | Mutation::ReleaseSavepoint(_)
        | Mutation::CreateFunction(_)
        | Mutation::AlterFunction(_)
        | Mutation::DropFunction(_)
        | Mutation::CreateProcedure(_)
        | Mutation::AlterProcedure(_)
        | Mutation::DropProcedure(_)
        | Mutation::CreateAggregate(_)
        | Mutation::AlterAggregate(_)
        | Mutation::DropAggregate(_)
        | Mutation::AlterRoutine(_)
        | Mutation::DropRoutine(_)
        | Mutation::CreateCast(_)
        | Mutation::DropCast(_)
        | Mutation::CreateStatistics(_)
        | Mutation::AlterStatistics(_)
        | Mutation::DropStatistics(_)
        | Mutation::Analyze(_)
        | Mutation::Dml(_)
        | Mutation::CreatePublication(_)
        | Mutation::AlterPublication(_)
        | Mutation::DropPublication(_)
        | Mutation::CreateSubscription(_)
        | Mutation::AlterSubscription(_)
        | Mutation::DropSubscription(_)
        | Mutation::CreateRole(_)
        | Mutation::AlterRole(_)
        | Mutation::DropRole(_)
        | Mutation::AlterDefaultPrivileges(_)
        | Mutation::ReassignOwned(_)
        | Mutation::DropOwned(_)
        | Mutation::CreateRule(_)
        | Mutation::AlterRule(_)
        | Mutation::DropRule(_)
        | Mutation::AlterTriggerExtensionDependency(_)
        | Mutation::CreateAccessMethod(_)
        | Mutation::DropAccessMethod(_)
        | Mutation::CreateTablespace(_)
        | Mutation::AlterTablespace(_)
        | Mutation::DropTablespace(_)
        | Mutation::Cluster(_)
        | Mutation::CreateEventTrigger(_)
        | Mutation::AlterEventTrigger(_)
        | Mutation::DropEventTrigger(_)
        | Mutation::AlterSystem(_)
        | Mutation::Copy(_)
        | Mutation::Call(_)
        | Mutation::Explain(_)
        | Mutation::Prepare(_)
        | Mutation::Deallocate(_)
        | Mutation::CreateDatabase(_)
        | Mutation::AlterDatabase(_)
        | Mutation::DropDatabase(_)
        | Mutation::SwitchRole { .. }
        | Mutation::CreateLanguage(_)
        | Mutation::AlterLanguage(_)
        | Mutation::DropLanguage(_)
        | Mutation::CreateTransform(_)
        | Mutation::DropTransform(_)
        | Mutation::CreateOperator(_)
        | Mutation::AlterOperator(_)
        | Mutation::DropOperator(_)
        | Mutation::CreateOperatorFamily(_)
        | Mutation::AlterOperatorFamily(_)
        | Mutation::DropOperatorFamily(_)
        | Mutation::CreateOperatorClass(_)
        | Mutation::AlterOperatorClass(_)
        | Mutation::DropOperatorClass(_)
        | Mutation::CreateCollation(_)
        | Mutation::AlterCollation(_)
        | Mutation::DropCollation(_)
        | Mutation::CreateConversion(_)
        | Mutation::AlterConversion(_)
        | Mutation::DropConversion(_)
        | Mutation::CreateTextSearch(_)
        | Mutation::AlterTextSearch(_)
        | Mutation::DropTextSearch(_)
        | Mutation::CreateForeignDataWrapper(_)
        | Mutation::AlterForeignDataWrapper(_)
        | Mutation::DropForeignDataWrapper(_)
        | Mutation::CreateServer(_)
        | Mutation::AlterServer(_)
        | Mutation::DropServer(_)
        | Mutation::CreateUserMapping(_)
        | Mutation::AlterUserMapping(_)
        | Mutation::DropUserMapping(_)
        | Mutation::AlterForeignTable { .. }
        | Mutation::ImportForeignSchema(_)
        | Mutation::CommentOnConstraint { .. }
        | Mutation::CommentOnFunction { .. }
        | Mutation::AlterMaterializedViewExtensionDependency { .. }
        | Mutation::Opaque(_) => false,
    }
}

/// Catalog-only actions that the lock predictor deliberately leaves silent.
/// They take brief locks but do not scan or rewrite table data.
fn alter_table_action_is_known_metadata_only(action: &AlterTableActionMutation) -> bool {
    if let AlterTableActionMutation::SetTableOptions { attributes }
    | AlterTableActionMutation::ResetTableOptions { attributes } = action
    {
        return !attributes
            .iter()
            .any(|a| a.namespace.is_none() && a.name.eq_ignore_ascii_case("user_catalog_table"));
    }
    matches!(
        action,
        AlterTableActionMutation::AddColumn { .. }
            | AlterTableActionMutation::AddIdentity { .. }
            | AlterTableActionMutation::DropIdentity { .. }
            | AlterTableActionMutation::SetIdentityGeneration { .. }
            | AlterTableActionMutation::DropColumn { .. }
            | AlterTableActionMutation::RenameColumn { .. }
            | AlterTableActionMutation::SetDefault { .. }
            | AlterTableActionMutation::SetColumnOptions { .. }
            | AlterTableActionMutation::ResetColumnOptions { .. }
            | AlterTableActionMutation::SetStatistics { .. }
            | AlterTableActionMutation::SetCompression { .. }
            | AlterTableActionMutation::DropGeneratedExpression { .. }
            | AlterTableActionMutation::AlterConstraint { .. }
            | AlterTableActionMutation::RenameConstraint { .. }
            | AlterTableActionMutation::SetRowSecurity { .. }
            | AlterTableActionMutation::SetForceRowSecurity { .. }
            | AlterTableActionMutation::SetReplicaIdentity { .. }
            | AlterTableActionMutation::SetRuleMode { .. }
            | AlterTableActionMutation::SetTriggerMode { .. }
            | AlterTableActionMutation::EnableTrigger { .. }
            | AlterTableActionMutation::DisableTrigger { .. }
            | AlterTableActionMutation::SetCluster { .. }
            | AlterTableActionMutation::OwnerTo { .. }
            | AlterTableActionMutation::DropNotNull { .. }
            | AlterTableActionMutation::AlterColumnInheritance
            | AlterTableActionMutation::SetOfType { .. }
            | AlterTableActionMutation::DropConstraint { .. }
            | AlterTableActionMutation::InheritTable { .. }
            | AlterTableActionMutation::NoInheritTable { .. }
    )
}

/// Return whether `id` (or the relation an index belongs to) is invisible to
/// other sessions: either a session-local `TEMPORARY` relation or a relation
/// created earlier in the current uncommitted transaction.
fn target_is_session_private(pre_state: &PreState, state: &AnalysisState, id: &ObjectId) -> bool {
    is_session_private(pre_state, state, id)
        || relation_for_index(pre_state, id)
            .is_some_and(|relation| is_session_private(pre_state, state, &relation))
}

fn is_session_private(pre_state: &PreState, state: &AnalysisState, id: &ObjectId) -> bool {
    pre_state.relations.get(id).is_some_and(|relation| {
        relation.persistence == Persistence::Temporary
            || (state.in_transaction() && relation.created_at_tx_depth > 0)
    })
}

fn format_reason(operation: &str, work: LockWork, targets: &[LockTarget]) -> String {
    let mut groups: Vec<(LockModeFact, Vec<String>)> = Vec::new();
    for target in targets {
        let label = format!("{} {}", target.role.label(), target.relation);
        if let Some((_, labels)) = groups.iter_mut().find(|(mode, _)| *mode == target.mode) {
            labels.push(label);
        } else {
            groups.push((target.mode, vec![label]));
        }
    }

    let locks = groups
        .iter()
        .map(|(mode, labels)| format!("{} on {}", mode.sql_name(), labels.join(" and ")))
        .collect::<Vec<_>>()
        .join(", ");
    let impact = if targets.iter().any(|target| target.mode.blocks_reads()) {
        "This blocks reads and writes."
    } else if targets.iter().any(|target| target.mode.blocks_writes()) {
        "This blocks writes."
    } else {
        "This blocks concurrent DDL."
    };

    format!(
        "{operation} takes {locks}{}. {impact} The lock is held until the transaction ends.",
        work.phrase()
    )
}

/// Return whether `mutation` is predicted to acquire an `ACCESS EXCLUSIVE`
/// lock on at least one non-temporary relation (including metadata-only
/// `ALTER TABLE` actions and `DROP`/`RENAME`/`REINDEX`/`VACUUM FULL`/`CLUSTER`
/// statements that still queue behind active readers even without a baseline).
pub(crate) fn acquires_access_exclusive(
    mutation: &Mutation,
    pre_state: &PreState,
    state: &AnalysisState,
) -> bool {
    let direct = match mutation {
        Mutation::CreateTable(ct) => ct
            .partition_of
            .as_ref()
            .is_some_and(|parent| !target_is_session_private(pre_state, state, parent)),
        Mutation::AlterTable(alter) => {
            !target_is_session_private(pre_state, state, &alter.id)
                && AnalysisState::alter_table_strong_lock_mode(&alter.action)
                    == Some(LockModeFact::AccessExclusive)
        }
        Mutation::DropTable(drop) => drop
            .ids
            .iter()
            .any(|id| !target_is_session_private(pre_state, state, id)),
        Mutation::DropForeignTable { targets, .. } => targets
            .iter()
            .any(|id| !target_is_session_private(pre_state, state, id)),
        Mutation::DropView(drop) => drop
            .ids
            .iter()
            .any(|id| !target_is_session_private(pre_state, state, id)),
        Mutation::DropMaterializedView(drop) => drop
            .ids
            .iter()
            .any(|id| !target_is_session_private(pre_state, state, id)),
        Mutation::DropIndex(drop) if !drop.concurrently => drop
            .ids
            .iter()
            .any(|id| !target_is_session_private(pre_state, state, id)),
        Mutation::LockTable(lock) if !lock.nowait && lock.mode == LockModeFact::AccessExclusive => {
            lock.targets
                .iter()
                .any(|target| !target_is_session_private(pre_state, state, &target.id))
        }
        Mutation::Vacuum {
            table_id,
            is_full: true,
            ..
        }
        | Mutation::Repack {
            table_id,
            concurrently: false,
            ..
        } => table_id
            .as_ref()
            .is_none_or(|id| !target_is_session_private(pre_state, state, id)),
        Mutation::Cluster(cluster) => cluster
            .table
            .as_ref()
            .is_none_or(|id| !target_is_session_private(pre_state, state, id)),
        Mutation::Reindex {
            target,
            concurrently: false,
        } => match target {
            Some(ReindexTargetMutation::Table(id) | ReindexTargetMutation::Index(id)) => {
                !target_is_session_private(pre_state, state, id)
            }
            _ => true,
        },
        Mutation::CreatePolicy(p) => !target_is_session_private(pre_state, state, &p.table),
        Mutation::AlterPolicy(p) => !target_is_session_private(pre_state, state, &p.table),
        Mutation::DropPolicy(p) => !target_is_session_private(pre_state, state, &p.table),
        Mutation::CreateRule(r) => !target_is_session_private(pre_state, state, &r.table),
        Mutation::AlterRule(r) => !target_is_session_private(pre_state, state, &r.table),
        Mutation::DropRule(r) => !target_is_session_private(pre_state, state, &r.table),
        Mutation::ChangeRelationOwner { id, .. } | Mutation::SetColumnDefault { id, .. } => {
            !target_is_session_private(pre_state, state, id)
        }
        Mutation::AlterIndex(alter) => {
            // ALTER INDEX ... RENAME TO acquires SHARE UPDATE EXCLUSIVE (not ACCESS EXCLUSIVE).
            !target_is_session_private(pre_state, state, &alter.index_id)
                && alter
                    .actions
                    .iter()
                    .any(|action| matches!(action, AlterIndexActionMutation::SetTablespace { .. }))
        }
        Mutation::AlterViewFamily(alter) => {
            !target_is_session_private(pre_state, state, &alter.id)
                && alter
                    .actions
                    .iter()
                    .any(|action| acquires_access_exclusive(action, pre_state, state))
        }
        Mutation::Rename(rename) => !target_is_session_private(pre_state, state, &rename.old_id),
        _ => false,
    };
    if direct {
        return true;
    }
    predict_locks(mutation, pre_state, state)
        .iter()
        .any(|prediction| {
            prediction.targets.iter().any(|target| {
                target.mode == LockModeFact::AccessExclusive
                    && !target_is_session_private(pre_state, state, &target.relation)
            })
        })
}

/// Return whether every relation lock acquired by `mutation` is strictly on
/// session-private relations (temporary tables or relations created earlier in
/// the current uncommitted transaction).
pub(crate) fn mutation_targets_only_session_private(
    mutation: &Mutation,
    pre_state: &PreState,
    state: &AnalysisState,
) -> bool {
    let direct_ok = match mutation {
        Mutation::CreateIndex(create) => target_is_session_private(pre_state, state, &create.table),
        Mutation::DropIndex(drop) => {
            !drop.ids.is_empty()
                && drop
                    .ids
                    .iter()
                    .all(|id| target_is_session_private(pre_state, state, id))
        }
        Mutation::AlterIndex(alter) => target_is_session_private(pre_state, state, &alter.index_id),
        Mutation::DropTable(drop) => {
            !drop.ids.is_empty()
                && drop
                    .ids
                    .iter()
                    .all(|id| target_is_session_private(pre_state, state, id))
        }
        Mutation::DropForeignTable { targets, .. } => {
            !targets.is_empty()
                && targets
                    .iter()
                    .all(|id| target_is_session_private(pre_state, state, id))
        }
        Mutation::DropView(drop) => {
            !drop.ids.is_empty()
                && drop
                    .ids
                    .iter()
                    .all(|id| target_is_session_private(pre_state, state, id))
        }
        Mutation::DropMaterializedView(drop) => {
            !drop.ids.is_empty()
                && drop
                    .ids
                    .iter()
                    .all(|id| target_is_session_private(pre_state, state, id))
        }
        Mutation::Truncate(truncate) => {
            !truncate.targets.is_empty()
                && truncate
                    .targets
                    .iter()
                    .all(|target| target_is_session_private(pre_state, state, &target.id))
        }
        Mutation::AlterTable(alter) => {
            target_is_session_private(pre_state, state, &alter.id)
                && match &alter.action {
                    AlterTableActionMutation::AddForeignKey { to_table, .. } => {
                        target_is_session_private(pre_state, state, to_table)
                    }
                    AlterTableActionMutation::AttachPartition { child, .. }
                    | AlterTableActionMutation::DetachPartition { child, .. } => {
                        target_is_session_private(pre_state, state, child)
                    }
                    AlterTableActionMutation::InheritTable { parent }
                    | AlterTableActionMutation::NoInheritTable { parent } => {
                        target_is_session_private(pre_state, state, parent)
                    }
                    _ => true,
                }
        }
        Mutation::AlterViewFamily(alter) => target_is_session_private(pre_state, state, &alter.id),
        Mutation::CreateTable(ct) => {
            !ct.as_select
                && ct
                    .partition_of
                    .as_ref()
                    .is_none_or(|parent| target_is_session_private(pre_state, state, parent))
                && ct
                    .foreign_keys
                    .iter()
                    .all(|fk| target_is_session_private(pre_state, state, &fk.to_table))
                && ct
                    .inherits
                    .iter()
                    .all(|parent| target_is_session_private(pre_state, state, parent))
                && ct
                    .like_sources
                    .iter()
                    .all(|source| target_is_session_private(pre_state, state, &source.relation))
        }
        Mutation::Reindex {
            target: Some(ReindexTargetMutation::Table(id) | ReindexTargetMutation::Index(id)),
            ..
        } => target_is_session_private(pre_state, state, id),
        _ => false,
    };
    if !direct_ok {
        return false;
    }
    predict_locks(mutation, pre_state, state)
        .iter()
        .all(|prediction| {
            prediction
                .targets
                .iter()
                .all(|target| target_is_session_private(pre_state, state, &target.relation))
        })
}

/// Translate a mutation into the locks PostgreSQL would take.
fn predict_locks(
    mutation: &Mutation,
    pre_state: &PreState,
    state: &AnalysisState,
) -> Vec<LockPrediction> {
    match mutation {
        Mutation::CreateForeignTable { table, .. } => predict_locks(table, pre_state, state),
        Mutation::CreateTable(create) => {
            let mut predictions = Vec::new();
            if let Some(parent) = &create.partition_of {
                let mut targets = vec![LockTarget {
                    relation: parent.clone(),
                    mode: LockModeFact::AccessExclusive,
                    role: LockTargetRole::Parent,
                }];
                let defaults: Vec<_> = state
                    .default_partitions_of(parent)
                    .into_iter()
                    .filter(|d| d != &create.id)
                    .collect();
                let has_default = !defaults.is_empty();
                for default in defaults {
                    targets.push(LockTarget {
                        relation: default,
                        mode: LockModeFact::AccessExclusive,
                        role: LockTargetRole::Subject,
                    });
                }
                predictions.push(LockPrediction {
                    object_kind: ObjectKind::Table,
                    object_name: parent.to_string(),
                    operation: if has_default {
                        "Creating a partition on a parent with a DEFAULT partition (scans default partition)"
                    } else {
                        "Creating a partition attached to a partitioned table"
                    },
                    work: if has_default {
                        LockWork::TableScan
                    } else {
                        LockWork::MetadataOnly
                    },
                    targets,
                });
            }
            if !create.foreign_keys.is_empty() {
                let mut seen = HashSet::new();
                let mut fk_targets = Vec::new();
                for fk in &create.foreign_keys {
                    if fk.to_table != create.id && seen.insert(fk.to_table.clone()) {
                        fk_targets.push(LockTarget {
                            relation: fk.to_table.clone(),
                            mode: LockModeFact::ShareRowExclusive,
                            role: LockTargetRole::Referenced,
                        });
                    }
                }
                if !fk_targets.is_empty() {
                    predictions.push(LockPrediction {
                        object_kind: ObjectKind::Table,
                        object_name: create.id.to_string(),
                        operation: "Creating a table with a FOREIGN KEY constraint",
                        work: LockWork::MetadataOnly,
                        targets: fk_targets,
                    });
                }
            }
            predictions
        }
        Mutation::AlterTable(alter) => {
            predict_alter_table(&alter.id, &alter.action, pre_state, state)
        }
        Mutation::AlterDomain(alter) => {
            let Some(action) = &alter.action else {
                return Vec::new();
            };
            if !domain_action_takes_share_lock(action) {
                return Vec::new();
            }
            // Validating a domain constraint scans every table using the domain.
            let targets = state
                .relations_using_domain(&alter.id)
                .into_iter()
                .map(|relation| LockTarget {
                    relation: relation.id.clone(),
                    mode: LockModeFact::Share,
                    role: LockTargetRole::Subject,
                })
                .collect();
            vec![LockPrediction {
                object_kind: ObjectKind::Domain,
                object_name: alter.id.to_string(),
                operation: "Adding or validating a domain constraint",
                work: LockWork::TableScan,
                targets,
            }]
        }
        Mutation::CreateIndex(create) if !create.concurrently => {
            let work = if create.only
                && pre_state
                    .relations
                    .get(&create.table)
                    .is_some_and(|r| r.partition_type.is_some())
            {
                LockWork::MetadataOnly
            } else {
                LockWork::IndexBuild
            };
            let mut targets = vec![LockTarget {
                relation: create.table.clone(),
                mode: LockModeFact::Share,
                role: LockTargetRole::Subject,
            }];
            if !create.only {
                let mut seen = HashSet::from([create.table.clone()]);
                for descendant in state.local.graph.partition_descendants(&create.table) {
                    if seen.insert(descendant.clone()) {
                        targets.push(LockTarget {
                            relation: descendant,
                            mode: LockModeFact::Share,
                            role: LockTargetRole::Child,
                        });
                    }
                }
            }
            vec![LockPrediction {
                object_kind: ObjectKind::Index,
                object_name: create.id.to_string(),
                operation: "Creating an index without CONCURRENTLY",
                work,
                targets,
            }]
        }
        Mutation::DropIndex(drop) if !drop.concurrently => drop
            .ids
            .iter()
            .filter_map(|index| {
                // The lock lands on the table, so resolve the owning relation
                // from the pre-state graph.
                let table = relation_for_index(pre_state, index)?;
                Some(LockPrediction {
                    object_kind: ObjectKind::Index,
                    object_name: index.to_string(),
                    operation: "Dropping an index without CONCURRENTLY",
                    work: LockWork::MetadataOnly,
                    targets: vec![LockTarget {
                        relation: table,
                        mode: LockModeFact::AccessExclusive,
                        role: LockTargetRole::Subject,
                    }],
                })
            })
            .collect(),
        Mutation::Reindex {
            target: Some(target),
            concurrently: false,
        } => predict_reindex(target, pre_state, state),
        Mutation::RefreshMaterializedView(refresh) if !refresh.concurrently => {
            vec![LockPrediction {
                object_kind: ObjectKind::MaterializedView,
                object_name: refresh.id.to_string(),
                operation: "Refreshing a materialized view without CONCURRENTLY",
                work: if refresh.with_no_data {
                    LockWork::MetadataOnly
                } else {
                    LockWork::TableRewrite
                },
                targets: vec![LockTarget {
                    relation: refresh.id.clone(),
                    mode: LockModeFact::AccessExclusive,
                    role: LockTargetRole::MaterializedView,
                }],
            }]
        }
        Mutation::Vacuum {
            table_id: Some(table),
            is_full: true,
            ..
        } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: table.to_string(),
            operation: "Running VACUUM FULL",
            work: LockWork::TableRewrite,
            targets: vec![LockTarget {
                relation: table.clone(),
                mode: LockModeFact::AccessExclusive,
                role: LockTargetRole::Subject,
            }],
        }],
        Mutation::Repack {
            table_id: Some(table),
            concurrently: false,
            ..
        } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: table.to_string(),
            operation: "Running REPACK",
            work: LockWork::TableRewrite,
            targets: vec![LockTarget {
                relation: table.clone(),
                mode: LockModeFact::AccessExclusive,
                role: LockTargetRole::Subject,
            }],
        }],
        Mutation::Cluster(crate::_internal::analysis::mutations::ClusterMutation {
            table: Some(table),
            ..
        }) => {
            let mut targets = vec![LockTarget {
                relation: table.clone(),
                mode: LockModeFact::AccessExclusive,
                role: LockTargetRole::Subject,
            }];
            let mut seen = HashSet::from([table.clone()]);
            for descendant in state.local.graph.partition_descendants(table) {
                push_partition_target(&mut targets, &mut seen, descendant, LockTargetRole::Child);
            }
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: table.to_string(),
                operation: "Running CLUSTER",
                work: LockWork::TableRewrite,
                targets,
            }]
        }
        Mutation::Truncate(truncate) => truncate
            .targets
            .iter()
            .map(|target| {
                let mut targets = vec![LockTarget {
                    relation: target.id.clone(),
                    mode: LockModeFact::AccessExclusive,
                    role: LockTargetRole::Subject,
                }];
                if !target.only {
                    let mut seen_parts = HashSet::from([target.id.clone()]);
                    for descendant in state.local.graph.partition_descendants(&target.id) {
                        push_partition_target(
                            &mut targets,
                            &mut seen_parts,
                            descendant,
                            LockTargetRole::Child,
                        );
                    }
                }
                if truncate.cascade {
                    let mut worklist = std::collections::VecDeque::new();
                    let mut visited = std::collections::HashSet::new();
                    let root = state.local.graph.resolve_rename(&target.id).clone();
                    visited.insert(root.clone());
                    worklist.push_back(root);
                    while let Some(current) = worklist.pop_front() {
                        for edge in state.local.graph.edges() {
                            if matches!(
                                edge.kind,
                                crate::_internal::analysis::graph::DependencyKind::ForeignKey { .. }
                            ) && state.local.graph.resolve_rename(&edge.referenced) == &current
                            {
                                let dep = state.local.graph.resolve_rename(&edge.dependent).clone();
                                if visited.insert(dep.clone()) {
                                    targets.push(LockTarget {
                                        relation: dep.clone(),
                                        mode: LockModeFact::AccessExclusive,
                                        role: LockTargetRole::Subject,
                                    });
                                    worklist.push_back(dep);
                                }
                            }
                        }
                    }
                }
                LockPrediction {
                    object_kind: ObjectKind::Table,
                    object_name: target.id.to_string(),
                    operation: if truncate.cascade {
                        "Truncating a table with CASCADE (also locks and wipes FK-referencing tables)"
                    } else {
                        "Truncating a table"
                    },
                    work: LockWork::MetadataOnly,
                    targets,
                }
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Predict the locks for one ALTER TABLE action and its referenced tables.
fn predict_alter_table(
    subject: &ObjectId,
    action: &AlterTableActionMutation,
    pre_state: &PreState,
    state: &AnalysisState,
) -> Vec<LockPrediction> {
    let subject_target = |mode| LockTarget {
        relation: subject.clone(),
        mode,
        role: LockTargetRole::Subject,
    };

    match action {
        AlterTableActionMutation::AddCheckConstraint {
            not_valid,
            not_enforced,
            ..
        } => {
            let (operation, work) = if *not_enforced {
                (
                    "Adding a CHECK constraint as NOT ENFORCED",
                    LockWork::MetadataOnly,
                )
            } else if *not_valid {
                (
                    "Adding a CHECK constraint as NOT VALID",
                    LockWork::MetadataOnly,
                )
            } else {
                ("Adding a valid CHECK constraint", LockWork::TableScan)
            };
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation,
                work,
                targets: vec![subject_target(LockModeFact::AccessExclusive)],
            }]
        }
        AlterTableActionMutation::AddForeignKey {
            not_valid,
            not_enforced,
            to_table,
            inline_with_add_column,
            ..
        } => {
            let (operation, work) = if *not_enforced {
                (
                    "Adding a FOREIGN KEY constraint as NOT ENFORCED",
                    LockWork::MetadataOnly,
                )
            } else if *not_valid {
                (
                    "Adding a FOREIGN KEY constraint as NOT VALID",
                    LockWork::MetadataOnly,
                )
            } else {
                ("Adding a valid FOREIGN KEY constraint", LockWork::TableScan)
            };
            let child_mode = if *inline_with_add_column {
                LockModeFact::AccessExclusive
            } else {
                LockModeFact::ShareRowExclusive
            };
            let mut targets = vec![
                subject_target(child_mode),
                LockTarget {
                    relation: to_table.clone(),
                    mode: LockModeFact::ShareRowExclusive,
                    role: LockTargetRole::Referenced,
                },
            ];
            let mut seen = HashSet::from([subject.clone(), to_table.clone()]);
            for descendant in state.local.graph.partition_descendants(subject) {
                if seen.insert(descendant.clone()) {
                    targets.push(LockTarget {
                        relation: descendant,
                        mode: child_mode,
                        role: LockTargetRole::Child,
                    });
                }
            }
            for descendant in state.local.graph.partition_descendants(to_table) {
                if seen.insert(descendant.clone()) {
                    targets.push(LockTarget {
                        relation: descendant,
                        mode: LockModeFact::ShareRowExclusive,
                        role: LockTargetRole::Referenced,
                    });
                }
            }
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation,
                work,
                targets,
            }]
        }
        AlterTableActionMutation::AddNotNullConstraint { not_valid, .. } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: subject.to_string(),
            operation: if *not_valid {
                "Adding a NOT NULL constraint as NOT VALID"
            } else {
                "Adding a valid NOT NULL constraint"
            },
            work: if *not_valid {
                LockWork::MetadataOnly
            } else {
                LockWork::TableScan
            },
            targets: vec![subject_target(LockModeFact::AccessExclusive)],
        }],
        AlterTableActionMutation::SetNotNull { .. } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: subject.to_string(),
            operation: "Setting a column NOT NULL",
            work: LockWork::MetadataOnly,
            targets: vec![subject_target(LockModeFact::AccessExclusive)],
        }],
        AlterTableActionMutation::AddUniqueConstraint {
            using_index: None, ..
        }
        | AlterTableActionMutation::AddPrimaryKeyConstraint {
            using_index: None, ..
        } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: subject.to_string(),
            operation: "Adding a UNIQUE or PRIMARY KEY constraint",
            work: LockWork::IndexBuild,
            targets: vec![
                subject_target(LockModeFact::AccessExclusive),
                subject_target(LockModeFact::Share),
            ],
        }],
        AlterTableActionMutation::AddUniqueConstraint {
            using_index: Some(_),
            ..
        } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: subject.to_string(),
            operation: "Adding a UNIQUE constraint using an existing index",
            work: LockWork::MetadataOnly,
            targets: vec![subject_target(LockModeFact::AccessExclusive)],
        }],
        AlterTableActionMutation::AddPrimaryKeyConstraint {
            constraint_name,
            columns,
            using_index: Some(index),
            ..
        } => {
            // PostgreSQL adds NOT NULL to each indexed column that is still
            // nullable, which scans the table. Resolved columns with no
            // nullable member keep the ALTER metadata-only.
            let key_columns = if columns.is_empty() {
                index_columns_for_constraint(state, subject, index, constraint_name.as_deref())
            } else {
                Some(columns.clone())
            };
            let nullable = key_columns
                .as_deref()
                .and_then(|columns| columns_are_nullable(pre_state, subject, columns));
            let work = match nullable {
                Some(true) => LockWork::TableScan,
                Some(false) => LockWork::MetadataOnly,
                None => LockWork::ConditionalTableScan,
            };
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation: "Adding a PRIMARY KEY constraint using an existing index",
                work,
                targets: vec![subject_target(LockModeFact::AccessExclusive)],
            }]
        }
        AlterTableActionMutation::AddExcludeConstraint { .. } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: subject.to_string(),
            operation: "Adding an EXCLUDE constraint",
            work: LockWork::IndexBuild,
            targets: vec![
                subject_target(LockModeFact::AccessExclusive),
                subject_target(LockModeFact::Share),
            ],
        }],
        AlterTableActionMutation::ValidateConstraint { constraint_name } => {
            let mut subject_mode = LockModeFact::ShareUpdateExclusive;
            if state
                .local
                .compound_alter_access_exclusive_targets
                .contains(subject)
            {
                subject_mode = LockModeFact::AccessExclusive;
            } else if state.in_transaction()
                && let Some(prior) = crate::_internal::rules::dml::DmlAfterAccessExclusiveLockRule::strongest_prior_lock_on(
                    state, subject,
                )
                && prior.severity_rank() > subject_mode.severity_rank()
            {
                subject_mode = prior;
            }
            let mut targets = vec![subject_target(subject_mode)];
            if is_foreign_key(state, subject, constraint_name)
                && let Some(referenced) = foreign_key_target(state, subject, constraint_name)
            {
                targets.push(LockTarget {
                    relation: referenced,
                    mode: LockModeFact::RowShare,
                    role: LockTargetRole::Referenced,
                });
            }
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation: "Validating a constraint",
                work: LockWork::TableScan,
                targets,
            }]
        }
        AlterTableActionMutation::SetStorage { .. } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: subject.to_string(),
            operation: SET_STORAGE_OPERATION,
            work: LockWork::MetadataOnly,
            targets: vec![subject_target(LockModeFact::AccessExclusive)],
        }],
        AlterTableActionMutation::SetAccessMethod { .. } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: subject.to_string(),
            operation: "Changing a table access method",
            work: LockWork::TableRewrite,
            targets: vec![subject_target(LockModeFact::AccessExclusive)],
        }],
        AlterTableActionMutation::SetPersistence { .. } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: subject.to_string(),
            operation: "Changing table persistence",
            work: LockWork::TableRewrite,
            targets: vec![subject_target(LockModeFact::AccessExclusive)],
        }],
        AlterTableActionMutation::SetGeneratedExpression { column, .. } => {
            let work = match pre_state.relations.get(subject) {
                Some(relation) => match relation.generated_columns.get(column) {
                    Some(generated)
                        if generated.kind
                            == crate::_internal::model::relation::GeneratedColumnKind::Virtual =>
                    {
                        if relation
                            .get_column(column)
                            .is_some_and(|col| !col.is_nullable)
                        {
                            LockWork::TableScan
                        } else {
                            LockWork::MetadataOnly
                        }
                    }
                    _ => LockWork::TableRewrite,
                },
                None => LockWork::TableRewrite,
            };
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation: "Changing a generated column expression",
                work,
                targets: vec![subject_target(LockModeFact::AccessExclusive)],
            }]
        }
        // Rewrite cost is reported by TypeChangeRewriteRule; keep lock-risk focused on lock mode.
        AlterTableActionMutation::SetType { .. } => vec![LockPrediction {
            object_kind: ObjectKind::Table,
            object_name: subject.to_string(),
            operation: "Changing a column type",
            work: LockWork::MetadataOnly,
            targets: vec![subject_target(LockModeFact::AccessExclusive)],
        }],
        AlterTableActionMutation::AttachPartition { child, .. } => {
            let mut targets = vec![
                LockTarget {
                    relation: subject.clone(),
                    mode: LockModeFact::ShareUpdateExclusive,
                    role: LockTargetRole::Parent,
                },
                LockTarget {
                    relation: child.clone(),
                    mode: LockModeFact::AccessExclusive,
                    role: LockTargetRole::Child,
                },
            ];
            let mut seen = HashSet::from([child.clone()]);
            for descendant in state.local.graph.partition_descendants(child) {
                push_partition_target(&mut targets, &mut seen, descendant, LockTargetRole::Child);
            }
            for default in state.default_partitions_of(subject) {
                for descendant in std::iter::once(default.clone())
                    .chain(state.local.graph.partition_descendants(&default))
                {
                    push_partition_target(
                        &mut targets,
                        &mut seen,
                        descendant,
                        LockTargetRole::DefaultPartition,
                    );
                }
            }
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation: "Attaching a partition",
                work: LockWork::TableScan,
                targets,
            }]
        }
        AlterTableActionMutation::DetachPartition { child, mode } => {
            // DETACH PARTITION CONCURRENTLY and FINALIZE were added in PG 14.
            // CONCURRENTLY/FINALIZE hold SHARE UPDATE EXCLUSIVE on the parent;
            // immediate DETACH holds ACCESS EXCLUSIVE on both sides.
            let parent_mode = match mode {
                DetachPartitionMode::Immediate => LockModeFact::AccessExclusive,
                DetachPartitionMode::Concurrently | DetachPartitionMode::Finalize => {
                    LockModeFact::ShareUpdateExclusive
                }
            };
            let mut targets = vec![
                LockTarget {
                    relation: subject.clone(),
                    mode: parent_mode,
                    role: LockTargetRole::Parent,
                },
                LockTarget {
                    relation: child.clone(),
                    mode: LockModeFact::AccessExclusive,
                    role: LockTargetRole::Child,
                },
            ];
            if *mode == DetachPartitionMode::Immediate {
                let mut seen = HashSet::from([subject.clone(), child.clone()]);
                for default in state.default_partitions_of(subject) {
                    if default != *child {
                        for descendant in std::iter::once(default.clone())
                            .chain(state.local.graph.partition_descendants(&default))
                        {
                            push_partition_target(
                                &mut targets,
                                &mut seen,
                                descendant,
                                LockTargetRole::DefaultPartition,
                            );
                        }
                    }
                }
            }
            if matches!(
                *mode,
                DetachPartitionMode::Immediate | DetachPartitionMode::Concurrently
            ) {
                for referencing in referencing_tables(state, subject) {
                    targets.push(LockTarget {
                        relation: referencing,
                        mode: LockModeFact::Share,
                        role: LockTargetRole::Referencing,
                    });
                }
            }
            let has_scan_target = targets.iter().any(|t| {
                matches!(
                    t.role,
                    LockTargetRole::DefaultPartition | LockTargetRole::Referencing
                )
            });
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation: "Detaching a partition",
                work: if has_scan_target {
                    LockWork::TableScan
                } else {
                    LockWork::MetadataOnly
                },
                targets,
            }]
        }
        AlterTableActionMutation::MergePartitions { sources, .. } => {
            let mut targets = vec![LockTarget {
                relation: subject.clone(),
                mode: LockModeFact::AccessExclusive,
                role: LockTargetRole::Parent,
            }];
            let mut seen = HashSet::from([subject.clone()]);
            for src in sources {
                push_partition_target(&mut targets, &mut seen, src.clone(), LockTargetRole::Child);
            }
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation: "Merging partitions",
                work: LockWork::TableRewrite,
                targets,
            }]
        }
        AlterTableActionMutation::DropConstraint { name, .. } => {
            let is_fk = pre_state
                .constraints
                .get(&(subject.clone(), name.clone()))
                .is_some_and(|c| c.kind == ConstraintKind::ForeignKey);
            if !is_fk {
                return Vec::new();
            }
            let mut targets = vec![subject_target(LockModeFact::AccessExclusive)];
            if let Some(referenced) = pre_state
                .foreign_key_targets
                .get(&(subject.clone(), name.clone()))
                && referenced != subject
            {
                targets.push(LockTarget {
                    relation: referenced.clone(),
                    mode: LockModeFact::AccessExclusive,
                    role: LockTargetRole::Referenced,
                });
            }
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation: "Dropping a FOREIGN KEY constraint",
                work: LockWork::MetadataOnly,
                targets,
            }]
        }
        AlterTableActionMutation::SplitPartition { source, .. } => {
            let mut targets = vec![LockTarget {
                relation: subject.clone(),
                mode: LockModeFact::AccessExclusive,
                role: LockTargetRole::Parent,
            }];
            let mut seen = HashSet::from([subject.clone()]);
            push_partition_target(
                &mut targets,
                &mut seen,
                source.clone(),
                LockTargetRole::Child,
            );
            vec![LockPrediction {
                object_kind: ObjectKind::Table,
                object_name: subject.to_string(),
                operation: "Splitting a partition",
                work: LockWork::TableRewrite,
                targets,
            }]
        }
        _ => Vec::new(),
    }
}

fn predict_reindex(
    target: &ReindexTargetMutation,
    pre_state: &PreState,
    state: &AnalysisState,
) -> Vec<LockPrediction> {
    match target {
        ReindexTargetMutation::Table(table) => {
            // PostgreSQL rebuilds every index of the table, including indexes
            // on its partitions, and takes ACCESS EXCLUSIVE on each one.
            let mut tables = HashSet::from([table.clone()]);
            tables.extend(state.local.graph.partition_descendants(table));
            let predictions = pre_state
                .indexes
                .iter()
                .filter(|edge| tables.contains(&edge.referenced))
                .map(|edge| predict_reindexed_index(pre_state, &edge.dependent))
                .collect::<Vec<_>>();
            if predictions.is_empty() {
                vec![LockPrediction {
                    object_kind: ObjectKind::Table,
                    object_name: table.to_string(),
                    operation: "Reindexing a table without CONCURRENTLY",
                    work: LockWork::IndexBuild,
                    targets: vec![LockTarget {
                        relation: table.clone(),
                        mode: LockModeFact::Share,
                        role: LockTargetRole::Subject,
                    }],
                }]
            } else {
                predictions
            }
        }
        ReindexTargetMutation::Index(index) => {
            vec![predict_reindexed_index(pre_state, index)]
        }
        ReindexTargetMutation::Schema(schema) => pre_state
            .indexes
            .iter()
            .filter(|edge| edge.dependent.schema.as_str() == schema.as_str())
            .map(|edge| predict_reindexed_index(pre_state, &edge.dependent))
            .collect(),
        ReindexTargetMutation::Database(_) => pre_state
            .indexes
            .iter()
            .map(|edge| predict_reindexed_index(pre_state, &edge.dependent))
            .collect(),
        // REINDEX SYSTEM cannot run inside a transaction block and is not
        // modeled as a migration statement with an advisory.
        ReindexTargetMutation::System(_) => Vec::new(),
    }
}

fn predict_reindexed_index(pre_state: &PreState, index: &ObjectId) -> LockPrediction {
    let mut targets = Vec::new();
    if let Some(table) = relation_for_index(pre_state, index) {
        targets.push(LockTarget {
            relation: table,
            mode: LockModeFact::Share,
            role: LockTargetRole::Subject,
        });
    }
    targets.push(LockTarget {
        relation: index.clone(),
        mode: LockModeFact::AccessExclusive,
        role: LockTargetRole::Index,
    });
    LockPrediction {
        object_kind: ObjectKind::Index,
        object_name: index.to_string(),
        operation: "Reindexing an index without CONCURRENTLY",
        work: LockWork::IndexBuild,
        targets,
    }
}

fn push_partition_target(
    targets: &mut Vec<LockTarget>,
    seen: &mut HashSet<ObjectId>,
    relation: ObjectId,
    role: LockTargetRole,
) {
    if seen.insert(relation.clone()) {
        targets.push(LockTarget {
            relation,
            mode: LockModeFact::AccessExclusive,
            role,
        });
    }
}

fn referencing_tables(state: &AnalysisState, target: &ObjectId) -> Vec<ObjectId> {
    let mut tables = Vec::new();
    for edge in state.local.graph.edges() {
        if !matches!(edge.kind, DependencyKind::ForeignKey { .. }) {
            continue;
        }
        if edge.referenced != *target {
            continue;
        }
        let dependent = state.local.graph.resolve_rename(&edge.dependent).clone();
        if !tables.contains(&dependent) {
            tables.push(dependent);
        }
    }
    tables
}

fn is_foreign_key(state: &AnalysisState, table: &ObjectId, constraint_name: &str) -> bool {
    state
        .local
        .constraints
        .get(&(table.clone(), constraint_name.to_string()))
        .is_some_and(|constraint| constraint.kind == ConstraintKind::ForeignKey)
}

fn foreign_key_target(
    state: &AnalysisState,
    table: &ObjectId,
    constraint_name: &str,
) -> Option<ObjectId> {
    state.local.graph.edges().iter().find_map(|edge| {
        if edge.dependent != *table {
            return None;
        }
        match &edge.kind {
            DependencyKind::ForeignKey {
                constraint_name: Some(name),
                ..
            } if name == constraint_name => Some(edge.referenced.clone()),
            _ => None,
        }
    })
}

fn index_columns_for_constraint(
    state: &AnalysisState,
    subject: &ObjectId,
    index: &ObjectId,
    constraint_name: Option<&str>,
) -> Option<Vec<String>> {
    let adopted = ObjectId::new(&index.schema, constraint_name.unwrap_or(&index.name));
    state.local.graph.edges().iter().find_map(|edge| {
        let dependent = state.local.graph.resolve_rename(&edge.dependent);
        if *dependent != *index && *dependent != adopted {
            return None;
        }
        if edge.referenced != *subject {
            return None;
        }
        match &edge.kind {
            DependencyKind::IndexOnRelation {
                dependency_columns,
                dependency_columns_known: true,
                ..
            } => Some(dependency_columns.clone()),
            _ => None,
        }
    })
}

fn columns_are_nullable(
    pre_state: &PreState,
    subject: &ObjectId,
    columns: &[String],
) -> Option<bool> {
    let relation = pre_state.relations.get(subject)?;
    if !relation.columns_complete {
        return None;
    }
    let mut nullable = false;
    for name in columns {
        let column = relation
            .columns
            .iter()
            .find(|column| column.name == *name)?;
        let proven_not_null = !column.is_nullable
            || crate::_internal::rules::constraints::table_has_validated_not_null_check(
                pre_state, subject, name,
            );
        nullable |= !proven_not_null;
    }
    Some(nullable)
}

fn domain_action_takes_share_lock(action: &AlterDomainActionFact) -> bool {
    match action {
        AlterDomainActionFact::AddConstraint(DomainConstraintFact::Check(check)) => {
            !check.not_valid
        }
        AlterDomainActionFact::AddConstraint(DomainConstraintFact::NotNull { .. })
        | AlterDomainActionFact::SetNotNull
        | AlterDomainActionFact::ValidateConstraint { .. } => true,
        _ => false,
    }
}

fn relation_for_index(pre_state: &PreState, index: &ObjectId) -> Option<ObjectId> {
    pre_state
        .indexes
        .iter()
        .find(|edge| edge.dependent == *index)
        .map(|edge| edge.referenced.clone())
}

/// Returns `true` when an `ALTER TABLE` action performs a full table heap rewrite
/// on an existing non-temporary baseline table.
pub(crate) fn alter_table_action_rewrites_table(
    subject: &ObjectId,
    action: &AlterTableActionMutation,
    pre_state: &PreState,
    state: &AnalysisState,
) -> bool {
    let Some(rel) = pre_state.relations.get(subject) else {
        return false;
    };
    if rel.persistence == Persistence::Temporary
        || rel.generation > 0
        || rel.kind == crate::_internal::model::relation::RelationKind::ForeignTable
    {
        return false;
    }
    match action {
        AlterTableActionMutation::SetType {
            column,
            ty,
            has_using,
            using_is_identity_cast,
            ..
        } => {
            if rel.generated_columns.get(column).is_some_and(|g| {
                g.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual
            }) {
                return false;
            }
            let col_info = rel.columns.iter().find(|c| c.name == *column);
            let old_ty = col_info.and_then(|c| c.data_type.as_ref());
            let pg_version = state.pg_version().conservative_num();
            let type_safe = (!has_using || *using_is_identity_cast)
                && old_ty
                    .map(|o| {
                        let resolved_old = col_info
                            .and_then(|c| c.type_id.clone())
                            .or_else(|| state.resolve_type_reference(o));
                        let resolved_new = state.resolve_type_reference(ty);
                        let same_resolved_type = match (&resolved_old, &resolved_new) {
                            (Some(ro), Some(rn)) => ro == rn,
                            (None, None) => o.trim() == ty.trim(),
                            _ => false,
                        };
                        if same_resolved_type {
                            return true;
                        }
                        let unwrapped_old = state.unwrap_domain_base_type(o, false);
                        let unwrapped_new = state.unwrap_domain_base_type(ty, true);
                        crate::_internal::rules::destructive::TypeChangeRewriteRule::is_type_change_safe(
                            &unwrapped_old,
                            &unwrapped_new,
                            pg_version,
                            state.builtin_types(),
                            state.effective_timezone_is_utc(),
                        )
                    })
                    .unwrap_or(false);
            !type_safe
        }
        AlterTableActionMutation::SetPersistence { .. }
        | AlterTableActionMutation::SetAccessMethod { .. }
        | AlterTableActionMutation::SetTablespace { .. } => true,
        AlterTableActionMutation::SetGeneratedExpression { column, .. } => {
            rel.generated_columns.get(column).is_none_or(|g| {
                g.kind != crate::_internal::model::relation::GeneratedColumnKind::Virtual
            })
        }
        _ => false,
    }
}

pub(crate) struct CompoundAlterMixedLocksRule;

impl Rule for CompoundAlterMixedLocksRule {
    fn id(&self) -> &'static str {
        "compound-alter-mixed-locks"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Split ACCESS EXCLUSIVE subcommands and weaker-lock subcommands (such as VALIDATE CONSTRAINT, ATTACH PARTITION, or SET storage parameters) into separate ALTER TABLE statements so PostgreSQL does not hold ACCESS EXCLUSIVE across the weaker-lock work."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::AlterTable(_))
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() || context.result().is_noop() {
            return Vec::new();
        }
        let Mutation::AlterTable(alter) = context.mutation() else {
            return Vec::new();
        };
        let state = context.state();
        let pre_state = context.pre_state();
        if !state
            .local
            .compound_alter_mixed_lock_targets
            .contains(&alter.id)
        {
            return Vec::new();
        }
        if AnalysisState::alter_table_strong_lock_mode(&alter.action)
            == Some(LockModeFact::AccessExclusive)
        {
            return Vec::new();
        }
        if target_is_session_private(pre_state, state, &alter.id)
            || pre_state
                .relations
                .get(&alter.id)
                .is_some_and(|r| r.generation > 0 || r.persistence == Persistence::Temporary)
        {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: alter.id.to_string(),
            tier: self.default_tier(),
            reason: format!(
                "Compound ALTER TABLE on {} combines an ACCESS EXCLUSIVE subcommand with a weaker-lock subcommand, escalating the entire statement to ACCESS EXCLUSIVE",
                alter.id
            ),
            recipe: self.recipe(),
            dedup_key: Some(format!(
                "{}_{}_{}",
                self.id(),
                alter.id,
                state.local.current_statement_seq
            )),
            sql: None,
        }]
    }
}

pub(crate) struct UnmergedTableRewriteRule;

impl Rule for UnmergedTableRewriteRule {
    fn id(&self) -> &'static str {
        "unmerged-table-rewrite"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Combine consecutive rewriting ALTER TABLE actions on the same table into a single compound ALTER TABLE statement so PostgreSQL rewrites the table once instead of multiple times."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::AlterTable(_))
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() || context.result().is_noop() {
            return Vec::new();
        }
        let Mutation::AlterTable(alter) = context.mutation() else {
            return Vec::new();
        };
        let state = context.state();
        let pre_state = context.pre_state();
        if !alter_table_action_rewrites_table(&alter.id, &alter.action, pre_state, state) {
            return Vec::new();
        }
        let Some(&prev_seq) = state.local.table_rewrite_statements.get(&alter.id) else {
            return Vec::new();
        };
        if prev_seq == state.local.current_statement_seq {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: alter.id.to_string(),
            tier: self.default_tier(),
            reason: format!(
                "Separate ALTER TABLE statements rewrite {} multiple times in the same migration",
                alter.id
            ),
            recipe: self.recipe(),
            dedup_key: Some(format!(
                "{}_{}_{}",
                self.id(),
                alter.id,
                state.local.current_statement_seq
            )),
            sql: None,
        }]
    }
}
