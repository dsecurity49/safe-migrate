//! Lint rule trait ([`Rule`]), evaluation context ([`RuleContext`]), capability requirements, and shared table-size helpers.

pub(crate) mod conflict;
pub(crate) mod constraints;
pub(crate) mod destructive;
pub(crate) mod dml;
pub(crate) mod drift;
pub(crate) mod expressions;
pub(crate) mod functions;
pub(crate) mod idempotency;
pub(crate) mod indexes;
pub(crate) mod locks;
pub(crate) mod opaque;
pub(crate) mod partitions;
pub(crate) mod policies;
pub(crate) mod registry;
pub(crate) mod replication;
pub(crate) mod security;
pub(crate) mod temporal;
pub(crate) mod timeouts;
pub(crate) mod transactions;
pub(crate) mod triggers;
pub(crate) mod views;

use crate::_internal::analysis::graph::DependencyKind;
use crate::_internal::analysis::mutations::{AlterTableActionMutation, Mutation};
use crate::_internal::analysis::state::{AnalysisState, CascadeResult, MutationResult};
use crate::_internal::report::violations::{Violation, ViolationTier};
use crate::api::config::Config;

/// Read-only inputs supplied to a rule for one analyzed mutation.
///
/// Keeping this bundle immutable prevents the engine from accidentally
/// evaluating a rule against state from a different statement and provides a
/// single extension point for evidence/capability metadata.
#[derive(Clone, Copy)]
pub(crate) struct TransitionRecord<'a> {
    mutation: &'a Mutation,
    result: &'a MutationResult,
    pre_state: &'a crate::_internal::analysis::state::PreState,
    cascade_closure: Option<&'a CascadeResult>,
}

impl<'a> TransitionRecord<'a> {
    pub(crate) fn new(
        mutation: &'a Mutation,
        result: &'a MutationResult,
        pre_state: &'a crate::_internal::analysis::state::PreState,
        cascade_closure: Option<&'a CascadeResult>,
    ) -> Self {
        Self {
            mutation,
            result,
            pre_state,
            cascade_closure,
        }
    }

    pub(crate) fn mutation(&self) -> &'a Mutation {
        self.mutation
    }

    pub(crate) fn pre_state(&self) -> &'a crate::_internal::analysis::state::PreState {
        self.pre_state
    }
}

pub(crate) struct RuleContext<'a> {
    pub(crate) transition: TransitionRecord<'a>,
    pub(crate) state: &'a AnalysisState,
    pub(crate) config: &'a Config,
}

/// Semantic state surfaces a rule must account for before claiming an exact
/// result. Declarations are checked centrally so new rules cannot silently
/// depend on an untracked part of the transition state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuleCapability {
    BaselineRelations,
    CatalogDependencies,
    RowStatistics,
    TransactionState,
    FunctionCatalog,
}

impl RuleCapability {
    pub(crate) fn available(self, state: &AnalysisState) -> bool {
        if self == Self::TransactionState {
            return state.evidence().iter().all(|record| {
                record.code != crate::_internal::analysis::evidence::EvidenceCode::TransactionStateUnknown
            });
        }
        if !state.baseline_is_available() {
            return false;
        }
        let family = match self {
            Self::BaselineRelations | Self::RowStatistics => {
                crate::_internal::db::cache::CatalogFamily::Relations
            }
            Self::CatalogDependencies => crate::_internal::db::cache::CatalogFamily::Dependencies,
            Self::FunctionCatalog => crate::_internal::db::cache::CatalogFamily::Routines,
            Self::TransactionState => {
                unreachable!("TransactionState is not tied to a single catalog family")
            }
        };
        state.baseline_has_coverage(family)
    }

    /// Check capability availability for the concrete transition being
    /// evaluated. Catalog-family coverage alone cannot prove row statistics:
    /// PostgreSQL legitimately reports an unknown estimate for an individual
    /// relation that has never been analyzed. Keep that uncertainty scoped to
    /// rules whose finding actually depends on the affected relation.
    pub(crate) fn available_for(
        self,
        state: &AnalysisState,
        mutation: &crate::_internal::analysis::mutations::Mutation,
        pre_state: &crate::_internal::analysis::state::PreState,
    ) -> bool {
        if self != Self::RowStatistics {
            return self.available(state);
        }
        if !self.available(state) {
            return false;
        }

        let mut targets = Vec::new();
        match mutation {
            Mutation::AlterTable(alter) => {
                if let AlterTableActionMutation::AttachPartition { child, .. } = &alter.action {
                    targets.extend(state.partition_scan_relations(child));
                    for default in state.default_partitions_of(&alter.id) {
                        targets.extend(state.partition_scan_relations(&default));
                    }
                } else {
                    targets.push(alter.id.clone());
                }
                if let AlterTableActionMutation::AddForeignKey { to_table, .. } = &alter.action {
                    targets.push(to_table.clone());
                }
            }
            Mutation::CreateIndex(create) => {
                targets.push(create.table.clone());
            }
            Mutation::RefreshMaterializedView(refresh) => {
                targets.push(refresh.id.clone());
            }
            Mutation::Dml(dml) => {
                targets.push(dml.target_id.clone());
                let is_delete = dml.kind == crate::_internal::analysis::facts::DmlKind::Delete
                    || dml.merge_actions.iter().any(|a| {
                        matches!(a, crate::_internal::analysis::facts::DmlMergeActionFact::Delete)
                    });
                let mut visited = std::collections::HashSet::from([dml.target_id.clone()]);
                let mut queue = std::collections::VecDeque::from([dml.target_id.clone()]);
                while let Some(curr) = queue.pop_front() {
                    for edge in state.local.graph.edges() {
                        if edge.referenced != curr {
                            continue;
                        }
                        if let DependencyKind::ForeignKey {
                            constraint_name, ..
                        } = &edge.kind
                        {
                            let child_id = &edge.dependent;
                            if let Some(cname) = constraint_name
                                && pre_state
                                    .constraints
                                    .get(&(child_id.clone(), cname.clone()))
                                    .is_some_and(|c| !c.enforced)
                            {
                                continue;
                            }
                            targets.push(child_id.clone());
                            if is_delete
                                && let Some(cname) = constraint_name
                                && pre_state
                                    .relations
                                    .get(child_id)
                                    .is_some_and(|r| r.on_delete_cascade_fks.contains(cname))
                                && visited.insert(child_id.clone())
                            {
                                queue.push_back(child_id.clone());
                            }
                        }
                    }
                }
            }
            Mutation::AlterDomain(alter) => {
                targets.extend(
                    state
                        .relations_using_domain(&alter.id)
                        .into_iter()
                        .map(|relation| relation.id.clone()),
                );
            }
            Mutation::AlterType(alter) => {
                if let crate::_internal::analysis::mutations::AlterTypeActionMutation::AlterAttributeType {
                    name, ..
                } = &alter.action
                {
                    targets.extend(
                        pre_state
                            .relations
                            .values()
                            .filter(|relation| {
                                relation.of_type.as_ref() == Some(&alter.id)
                                    && relation.has_column(name)
                            })
                            .map(|relation| relation.id.clone()),
                    );
                }
            }
            Mutation::DropIndex(drop) => {
                for index_id in &drop.ids {
                    targets.extend(pre_state.indexes.iter().filter_map(|edge| {
                        if edge.dependent == *index_id {
                            if let DependencyKind::IndexOnRelation { .. } = edge.kind
                            {
                                Some(edge.referenced.clone())
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }));
                }
            }
            _ => {}
        }

        // A capability can be declared by a rule that has findings for a
        // different mutation family. In that case there is no relation-local
        // statistic to require.
        targets.into_iter().all(|id| {
            pre_state
                .relations
                .get(&id)
                .is_some_and(|relation| relation.estimated_rows.is_some())
        })
    }

    pub(crate) const fn evidence_code(self) -> crate::_internal::analysis::evidence::EvidenceCode {
        match self {
            Self::BaselineRelations
            | Self::CatalogDependencies
            | Self::RowStatistics
            | Self::FunctionCatalog => {
                crate::_internal::analysis::evidence::EvidenceCode::CatalogCoverageIncomplete
            }
            Self::TransactionState => {
                crate::_internal::analysis::evidence::EvidenceCode::TransactionStateUnknown
            }
        }
    }
}

pub(crate) const UNKNOWN_ROW_COUNT_SUFFIX: &str =
    " (unknown row count — run `safe-migrate sync` for size-aware tiering)";

pub(crate) const BASELINE_STATS_CAPABILITIES: &[RuleCapability] = &[
    RuleCapability::BaselineRelations,
    RuleCapability::RowStatistics,
];
pub(crate) const BASELINE_RELATION_CAPABILITIES: &[RuleCapability] =
    &[RuleCapability::BaselineRelations];
pub(crate) const FUNCTION_CAPABILITIES: &[RuleCapability] = &[RuleCapability::FunctionCatalog];
pub(crate) const FUNCTION_DEPENDENCY_CAPABILITIES: &[RuleCapability] = &[
    RuleCapability::FunctionCatalog,
    RuleCapability::CatalogDependencies,
];
pub(crate) const BASELINE_STATS_DEPENDENCY_CAPABILITIES: &[RuleCapability] = &[
    RuleCapability::BaselineRelations,
    RuleCapability::CatalogDependencies,
    RuleCapability::RowStatistics,
];
pub(crate) const TRANSACTION_CAPABILITIES: &[RuleCapability] = &[RuleCapability::TransactionState];

impl<'a> RuleContext<'a> {
    #[cfg(test)]
    pub(crate) fn new(
        mutation: &'a Mutation,
        result: &'a MutationResult,
        pre_state: &'a crate::_internal::analysis::state::PreState,
        state: &'a AnalysisState,
        config: &'a Config,
        cascade_closure: Option<&'a CascadeResult>,
    ) -> Self {
        Self::from_transition(
            TransitionRecord::new(mutation, result, pre_state, cascade_closure),
            state,
            config,
        )
    }

    pub(crate) fn from_transition(
        transition: TransitionRecord<'a>,
        state: &'a AnalysisState,
        config: &'a Config,
    ) -> Self {
        Self {
            transition,
            state,
            config,
        }
    }

    pub(crate) fn mutation(&self) -> &Mutation {
        self.transition.mutation
    }

    pub(crate) fn result(&self) -> &MutationResult {
        self.transition.result
    }

    pub(crate) fn pre_state(&self) -> &crate::_internal::analysis::state::PreState {
        self.transition.pre_state
    }

    pub(crate) fn state(&self) -> &AnalysisState {
        self.state
    }

    pub(crate) fn config(&self) -> &Config {
        self.config
    }

    pub(crate) fn cascade_closure(&self) -> Option<&CascadeResult> {
        self.transition.cascade_closure
    }
}

/// Supported rule interface. Implementations receive one immutable context
/// object, so future inputs can be added without another argument explosion.
pub(crate) trait Rule {
    fn id(&self) -> &'static str;
    fn default_tier(&self) -> ViolationTier;
    fn recipe(&self) -> &'static str;

    /// Returns `true` when this rule can evaluate or emit a coverage gap for `mutation`.
    /// Used to keep `not_evaluated` scoped to rules that actually apply to the statement.
    fn is_relevant_to(&self, mutation: &Mutation) -> bool;

    /// Whether this rule can still state findings when the post-state is
    /// unresolved. A rule opts in only for transitions it can answer from the
    /// statement and pre-state alone. The engine records a `NotEvaluated` entry
    /// for every transition the rule declines, so this stays the single
    /// decision rather than a guard inside `evaluate`; `transition` omits the
    /// post-state because the decision must not depend on it.
    fn evaluates_when_unresolved(&self, _transition: &TransitionRecord<'_>) -> bool {
        false
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        &[]
    }

    /// A cause means this rule ran but deliberately did not assess the
    /// transition. The engine records it under `not_evaluated`, so silence is
    /// not mistaken for a safe result.
    fn not_evaluated_cause(
        &self,
        _context: &RuleContext<'_>,
    ) -> Option<crate::_internal::analysis::evidence::EvidenceCode> {
        None
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation>;
}
