use crate::_internal::analysis::facts::{DmlConflictActionFact, DmlKind, DmlMergeActionFact};
use crate::_internal::analysis::graph::DependencyKind;
use crate::_internal::analysis::mutations::{AlterTableActionMutation, Mutation};
use crate::_internal::analysis::transaction::StateChange;
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::relation::Persistence;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{
    BASELINE_STATS_CAPABILITIES, Rule, RuleCapability, RuleContext, TransitionRecord,
};
use std::collections::{HashSet, VecDeque};

const DML_TOPOLOGY_CAPABILITIES: &[RuleCapability] = &[
    RuleCapability::BaselineRelations,
    RuleCapability::CatalogDependencies,
    RuleCapability::RowStatistics,
];

const DML_TRANSACTION_CAPABILITIES: &[RuleCapability] = &[
    RuleCapability::BaselineRelations,
    RuleCapability::RowStatistics,
    RuleCapability::TransactionState,
];

pub(crate) struct UnboundedDmlRule;

impl Rule for UnboundedDmlRule {
    fn id(&self) -> &'static str {
        "unbounded-dml"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Add a selective WHERE clause or batch the UPDATE/DELETE across primary-key ranges outside the migration transaction."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
    }

    fn evaluates_when_unresolved(&self, _transition: &TransitionRecord<'_>) -> bool {
        true
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };
        if !matches!(dml.kind, DmlKind::Update | DmlKind::Delete)
            || dml.has_where
            || dml.has_from_or_using
        {
            return Vec::new();
        }
        let rel = context.pre_state().relations.get(&dml.target_id);
        if rel.is_some_and(|r| r.generation > 0 || r.persistence == Persistence::Temporary) {
            return Vec::new();
        }

        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        let (tier, row_desc) = match rel.and_then(|r| r.estimated_rows) {
            Some(rows) if rows >= tier1 => (ViolationTier::Tier1, format!("~{rows} rows")),
            Some(rows) if rows >= tier2 => (ViolationTier::Tier2, format!("~{rows} rows")),
            Some(rows) => {
                let tier = if dml.kind == DmlKind::Delete && rows > 0 {
                    ViolationTier::Tier2
                } else {
                    ViolationTier::Tier3
                };
                (tier, format!("~{rows} rows"))
            }
            None => (ViolationTier::Tier1, "unknown row count".to_string()),
        };

        let op = match dml.kind {
            DmlKind::Update => "UPDATE",
            DmlKind::Delete => "DELETE",
            _ => unreachable!(),
        };
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: dml.target_id.to_string(),
            tier,
            reason: format!(
                "Unbounded {op} without a WHERE clause on table \"{}\" ({row_desc}) locks and rewrites or deletes every tuple in one transaction",
                dml.target_id
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct UnindexedDmlScanRule;

impl Rule for UnindexedDmlScanRule {
    fn id(&self) -> &'static str {
        "unindexed-dml-scan"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Create a supporting index CONCURRENTLY on the filter column(s) before running bulk UPDATE/DELETE/MERGE statements on large tables."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };
        if !matches!(dml.kind, DmlKind::Update | DmlKind::Delete | DmlKind::Merge)
            || dml.predicate_target_columns.is_empty()
        {
            return Vec::new();
        }
        let Some(rel) = context.pre_state().relations.get(&dml.target_id) else {
            return Vec::new();
        };
        if rel.generation > 0 || rel.persistence == Persistence::Temporary {
            return Vec::new();
        }
        let Some(rows) = rel.estimated_rows else {
            return Vec::new();
        };
        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        if rows < tier2 {
            return Vec::new();
        }

        let pred_set: HashSet<&str> = dml
            .predicate_target_columns
            .iter()
            .map(String::as_str)
            .collect();

        let has_supporting_index = context.pre_state().indexes.iter().any(|edge| {
            if edge.referenced != dml.target_id {
                return false;
            }
            let DependencyKind::IndexOnRelation {
                definition,
                dependency_columns,
                ..
            } = &edge.kind
            else {
                return false;
            };
            if !definition.is_usable() && !definition.unestablished {
                return false;
            }
            if let Some(first_key) = definition.key_column_names().first()
                && pred_set.contains(first_key.as_str())
            {
                return true;
            }
            (definition.has_expression_keys()
                || definition
                    .method
                    .as_deref()
                    .is_some_and(|m| !m.eq_ignore_ascii_case("btree")))
                && dependency_columns
                    .iter()
                    .any(|c| pred_set.contains(c.as_str()))
        });

        if has_supporting_index {
            return Vec::new();
        }

        let tier = if rows >= tier1 {
            ViolationTier::Tier1
        } else {
            ViolationTier::Tier2
        };
        let op = match dml.kind {
            DmlKind::Update => "UPDATE",
            DmlKind::Delete => "DELETE",
            DmlKind::Merge => "MERGE",
            DmlKind::Insert => unreachable!(),
        };
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: dml.target_id.to_string(),
            tier,
            reason: format!(
                "{op} predicate on table \"{}\" (~{rows} rows) references only unindexed column(s) ({}), forcing a full sequential scan",
                dml.target_id,
                dml.predicate_target_columns.join(", ")
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct UnindexedFkCascadeScanRule;

impl Rule for UnindexedFkCascadeScanRule {
    fn id(&self) -> &'static str {
        "unindexed-fk-cascade-scan"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Create an index CONCURRENTLY on the referencing child table's foreign-key column(s) before deleting from or updating referenced key columns on the parent table."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        DML_TOPOLOGY_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };

        let mut updated_cols: HashSet<&str> = HashSet::new();
        let is_delete = dml.kind == DmlKind::Delete
            || dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Delete));
        if dml.kind == DmlKind::Update {
            for a in &dml.assignments {
                for c in &a.columns {
                    updated_cols.insert(c.name.as_str());
                }
            }
        }
        if let Some(oc) = &dml.on_conflict
            && let DmlConflictActionFact::DoUpdate { assignments, .. } = &oc.action
        {
            for a in assignments {
                for c in &a.columns {
                    updated_cols.insert(c.name.as_str());
                }
            }
        }
        for action in &dml.merge_actions {
            if let DmlMergeActionFact::Update { assignments } = action {
                for a in assignments {
                    for c in &a.columns {
                        updated_cols.insert(c.name.as_str());
                    }
                }
            }
        }
        if !is_delete && updated_cols.is_empty() {
            return Vec::new();
        }

        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        let mut violations = Vec::new();

        for edge in context.state().local.graph.edges() {
            if edge.referenced != dml.target_id {
                continue;
            }
            let DependencyKind::ForeignKey {
                constraint_name,
                from_columns,
                to_columns,
                ..
            } = &edge.kind
            else {
                continue;
            };
            if from_columns.is_empty() {
                continue;
            }
            if !is_delete
                && !to_columns
                    .iter()
                    .any(|tc| updated_cols.contains(tc.as_str()))
            {
                continue;
            }

            let child_id = &edge.dependent;
            let Some(child_rel) = context.pre_state().relations.get(child_id) else {
                continue;
            };
            let Some(child_rows) = child_rel.estimated_rows else {
                continue;
            };
            if child_rows < tier2 {
                continue;
            }

            let fk_col_set: HashSet<&str> = from_columns.iter().map(String::as_str).collect();
            let child_has_fk_index = context.pre_state().indexes.iter().any(|idx_edge| {
                if &idx_edge.referenced != child_id {
                    return false;
                }
                let DependencyKind::IndexOnRelation { definition, .. } = &idx_edge.kind else {
                    return false;
                };
                if !definition.is_usable() && !definition.unestablished {
                    return false;
                }
                let key_names = definition.key_column_names();
                if key_names.len() < fk_col_set.len() {
                    return false;
                }
                let prefix_set: HashSet<&str> = key_names
                    .iter()
                    .take(fk_col_set.len())
                    .map(String::as_str)
                    .collect();
                prefix_set == fk_col_set
            });

            if !child_has_fk_index {
                let tier = if child_rows >= tier1 {
                    ViolationTier::Tier1
                } else {
                    ViolationTier::Tier2
                };
                let fk_label = constraint_name
                    .as_deref()
                    .map(|n| format!(" (constraint \"{n}\")"))
                    .unwrap_or_default();
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: child_id.to_string(),
                    tier,
                    reason: format!(
                        "Modifying parent table \"{}\" triggers a foreign-key check on child table \"{}\"{fk_label} (~{child_rows} rows) whose referencing column(s) ({}) have no supporting index",
                        dml.target_id,
                        child_id,
                        from_columns.join(", ")
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                });
            }
        }

        violations
    }
}

pub(crate) struct CascadingDeleteBlastRadiusRule;

impl Rule for CascadingDeleteBlastRadiusRule {
    fn id(&self) -> &'static str {
        "cascading-delete-blast-radius"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Delete child rows in bounded batches from leaf tables upward before deleting parent rows."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        DML_TOPOLOGY_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };
        let is_delete = dml.kind == DmlKind::Delete
            || dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Delete));
        if !is_delete {
            return Vec::new();
        }

        let mut visited = HashSet::from([dml.target_id.clone()]);
        let mut queue = VecDeque::from([dml.target_id.clone()]);
        let mut cascaded_children: Vec<(ObjectId, u64)> = Vec::new();
        let mut total_cascaded_rows: u64 = 0;

        while let Some(parent_id) = queue.pop_front() {
            for edge in context.state().local.graph.edges() {
                if edge.referenced != parent_id {
                    continue;
                }
                let DependencyKind::ForeignKey {
                    constraint_name: Some(cname),
                    ..
                } = &edge.kind
                else {
                    continue;
                };
                let child_id = &edge.dependent;
                let Some(child_rel) = context.pre_state().relations.get(child_id) else {
                    continue;
                };
                if !child_rel.on_delete_cascade_fks.contains(cname) {
                    continue;
                }
                if visited.insert(child_id.clone()) {
                    let rows = child_rel.estimated_rows.unwrap_or(0);
                    total_cascaded_rows = total_cascaded_rows.saturating_add(rows);
                    cascaded_children.push((child_id.clone(), rows));
                    queue.push_back(child_id.clone());
                }
            }
        }

        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        if cascaded_children.is_empty() || total_cascaded_rows < tier2 {
            return Vec::new();
        }

        let tier = if total_cascaded_rows >= tier1 {
            ViolationTier::Tier1
        } else {
            ViolationTier::Tier2
        };
        let chain_desc = cascaded_children
            .iter()
            .map(|(id, r)| format!("{id} (~{r} rows)"))
            .collect::<Vec<_>>()
            .join(" -> ");

        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: dml.target_id.to_string(),
            tier,
            reason: format!(
                "DELETE on \"{}\" cascades via ON DELETE CASCADE to {} (~{total_cascaded_rows} cumulative child rows)",
                dml.target_id, chain_desc
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct DmlAfterAccessExclusiveLockRule;

impl DmlAfterAccessExclusiveLockRule {
    fn transaction_has_prior_ddl_on(
        state: &crate::_internal::analysis::state::AnalysisState,
        table_id: &ObjectId,
    ) -> bool {
        state.local.transactions.iter().any(|frame| {
            frame.undo_log.iter().any(|change| {
                matches!(
                    change,
                    StateChange::TransactionTableActivity {
                        id,
                        is_dml: false,
                    } if id == table_id
                )
            })
        })
    }

    fn transaction_has_prior_dml_on(
        state: &crate::_internal::analysis::state::AnalysisState,
        table_id: &ObjectId,
    ) -> bool {
        state.local.transactions.iter().any(|frame| {
            frame.undo_log.iter().any(|change| {
                matches!(
                    change,
                    StateChange::TransactionTableActivity {
                        id,
                        is_dml: true,
                    } if id == table_id
                )
            })
        })
    }
}

impl Rule for DmlAfterAccessExclusiveLockRule {
    fn id(&self) -> &'static str {
        "dml-after-access-exclusive-lock"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Split schema DDL and bulk data backfills into separate transactions so AccessExclusiveLock is not held across data modifications."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        DML_TRANSACTION_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() || !context.state().in_transaction() {
            return Vec::new();
        }

        let target_and_is_dml: Option<(&ObjectId, bool)> = match context.mutation() {
            Mutation::Dml(dml) => Some((&dml.target_id, true)),
            Mutation::AlterTable(alter) => {
                if matches!(
                    alter.action,
                    AlterTableActionMutation::ValidateConstraint { .. }
                ) {
                    None
                } else {
                    Some((&alter.id, false))
                }
            }
            Mutation::CreateIndex(ci) if !ci.concurrently => Some((&ci.table, false)),
            _ => None,
        };
        let Some((table_id, current_is_dml)) = target_and_is_dml else {
            return Vec::new();
        };

        let Some(rel) = context.pre_state().relations.get(table_id) else {
            return Vec::new();
        };
        if rel.generation > 0 || rel.persistence == Persistence::Temporary {
            return Vec::new();
        }
        let Some(rows) = rel.estimated_rows else {
            return Vec::new();
        };
        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        if rows < tier2 {
            return Vec::new();
        }

        let combined = if current_is_dml {
            Self::transaction_has_prior_ddl_on(context.state(), table_id)
        } else {
            Self::transaction_has_prior_dml_on(context.state(), table_id)
        };
        if !combined {
            return Vec::new();
        }

        let tier = if rows >= tier1 {
            ViolationTier::Tier1
        } else {
            ViolationTier::Tier2
        };

        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: table_id.to_string(),
            tier,
            reason: format!(
                "Executing DML and strong-lock DDL on table \"{table_id}\" (~{rows} rows) in the same transaction holds table locks across the entire data modification"
            ),
            recipe: self.recipe(),
            dedup_key: Some(format!("{}:{table_id}", self.id())),
            sql: None,
        }]
    }
}
