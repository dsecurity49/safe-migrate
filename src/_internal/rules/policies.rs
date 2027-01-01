//! Rule `restrictive-policy`: warns when a `CREATE POLICY ... AS RESTRICTIVE` policy is added to a table
//! that has no permissive policies, which causes PostgreSQL RLS to deny all rows.

use crate::_internal::analysis::mutations::Mutation;

use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleContext};

pub(crate) struct RestrictivePolicyRule;

impl Rule for RestrictivePolicyRule {
    fn id(&self) -> &'static str {
        "restrictive-policy"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }
    fn recipe(&self) -> &'static str {
        "Ensure a PERMISSIVE policy grants baseline access first and verify every application and worker role satisfies the RESTRICTIVE predicate."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CreatePolicy(policy) if !policy.permissive)
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mut violations = Vec::new();

        if let Mutation::CreatePolicy(policy) = context.mutation()
            && !policy.permissive
        {
            let no_permissive_on_rls = context
                .pre_state()
                .relations
                .get(&policy.table)
                .is_some_and(|rel| {
                    rel.row_security == Some(true)
                        && (rel.policies.is_empty()
                            || rel
                                .policies
                                .iter()
                                .all(|p| rel.policy_permissive.get(p) == Some(&false)))
                });
            let (tier, reason) = if no_permissive_on_rls {
                (
                    ViolationTier::Tier1,
                    format!(
                        "Adding RESTRICTIVE policy {} on {} while ROW LEVEL SECURITY is enabled with no PERMISSIVE policies denies all rows",
                        policy.name, policy.table
                    ),
                )
            } else {
                (
                    self.default_tier(),
                    format!(
                        "Adding RESTRICTIVE policy {} on {}",
                        policy.name, policy.table
                    ),
                )
            };
            violations.push(Violation {
                source_range: None,
                rule_id: self.id(),

                object_kind: ObjectKind::Policy,
                object_name: format!("{} on {}", policy.name, policy.table),
                tier,
                reason,
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            });
        }

        violations
    }
}

const RLS_DEFAULT_DENY_CAPABILITIES: &[crate::_internal::rules::RuleCapability] = &[
    crate::_internal::rules::RuleCapability::BaselineRelations,
    crate::_internal::rules::RuleCapability::TransactionState,
];

pub(crate) struct RlsDefaultDenyRule;

impl RlsDefaultDenyRule {
    fn evaluate_table(
        &self,
        context: &RuleContext<'_>,
        table_id: &crate::_internal::ast::identifiers::ObjectId,
        forced: bool,
        committed_permissive: bool,
    ) -> Option<Violation> {
        let state = context.state();
        if let Some(crate::_internal::model::relation::RelationOverlay::Present(rel)) =
            state.local.relations.get(table_id)
        {
            if rel.persistence == crate::_internal::model::relation::Persistence::Temporary {
                return None;
            }
            if !forced && rel.row_security != Some(true) {
                return None;
            }
            if forced && rel.force_row_security != Some(true) {
                return None;
            }
            let has_permissive = rel
                .policies
                .iter()
                .any(|p| rel.policy_permissive.get(p) != Some(&false));
            if has_permissive {
                return None;
            }
            let is_nonempty_baseline = rel.generation == 0 && rel.estimated_rows.unwrap_or(1) > 0;
            // FORCE ROW LEVEL SECURITY only takes effect once ENABLE ROW LEVEL SECURITY is active.
            let rls_active = !forced || rel.row_security == Some(true);
            let tier = if rls_active && is_nonempty_baseline {
                ViolationTier::Tier1
            } else {
                ViolationTier::Tier2
            };
            let reason = if forced {
                format!(
                    "Forcing ROW LEVEL SECURITY on {} without any PERMISSIVE policies blocks all rows, including for the table owner",
                    table_id
                )
            } else if rel.policies.is_empty() {
                format!(
                    "Enabling ROW LEVEL SECURITY on {} with no policies blocks all rows for non-owner roles",
                    table_id
                )
            } else {
                format!(
                    "Enabling ROW LEVEL SECURITY on {} with only RESTRICTIVE policies blocks all rows for non-owner roles",
                    table_id
                )
            };
            return Some(Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Table,
                object_name: table_id.to_string(),
                tier,
                reason,
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            });
        }

        if !state.baseline_is_available() && !committed_permissive {
            let reason = if forced {
                format!(
                    "Forcing ROW LEVEL SECURITY on {} without a synced baseline: cannot verify existing policies; ensure at least one PERMISSIVE policy exists or all queries including table-owner access will be denied",
                    table_id
                )
            } else {
                format!(
                    "Enabling ROW LEVEL SECURITY on {} without a synced baseline: cannot verify existing policies; ensure at least one PERMISSIVE policy exists or all non-owner queries will be denied",
                    table_id
                )
            };
            return Some(Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Table,
                object_name: table_id.to_string(),
                tier: ViolationTier::Tier2,
                reason,
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            });
        }

        None
    }
}

impl Rule for RlsDefaultDenyRule {
    fn id(&self) -> &'static str {
        "rls-default-deny"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Create at least one PERMISSIVE RLS policy before or in the same transaction as ENABLE/FORCE ROW LEVEL SECURITY."
    }

    fn required_capabilities(&self) -> &'static [crate::_internal::rules::RuleCapability] {
        RLS_DEFAULT_DENY_CAPABILITIES
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CommitTransaction | Mutation::CommitAndChain
        ) || matches!(
            mutation,
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    crate::_internal::analysis::mutations::AlterTableActionMutation::SetRowSecurity {
                        enabled: true
                    } | crate::_internal::analysis::mutations::AlterTableActionMutation::SetForceRowSecurity {
                        enabled: true
                    }
                )
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() || context.result().is_noop() {
            return Vec::new();
        }
        let state = context.state();
        match context.mutation() {
            Mutation::AlterTable(alter) => {
                let forced = match alter.action {
                    crate::_internal::analysis::mutations::AlterTableActionMutation::SetRowSecurity {
                        enabled: true,
                    } => false,
                    crate::_internal::analysis::mutations::AlterTableActionMutation::SetForceRowSecurity {
                        enabled: true,
                    } => true,
                    _ => return Vec::new(),
                };
                // Inside a transaction, defer until COMMIT so policies created in the same
                // transaction satisfy RLS without false positives.
                if state.in_transaction() {
                    return Vec::new();
                }
                self.evaluate_table(context, &alter.id, forced, false)
                    .into_iter()
                    .collect()
            }
            Mutation::CommitTransaction | Mutation::CommitAndChain => {
                if state.local.committed_rls_checks.is_empty() {
                    return Vec::new();
                }
                let mut seen = std::collections::HashSet::new();
                let mut violations = Vec::new();
                // Prefer ENABLE (non-forced) over FORCE when both appear for the same table in one tx.
                let mut per_table: Vec<(crate::_internal::ast::identifiers::ObjectId, bool)> =
                    Vec::new();
                for (id, forced) in &state.local.committed_rls_checks {
                    if let Some(existing) = per_table.iter_mut().find(|(t, _)| t == id) {
                        existing.1 = existing.1 && *forced;
                    } else {
                        per_table.push((id.clone(), *forced));
                    }
                }
                for (table_id, forced) in per_table {
                    if !seen.insert(table_id.clone()) {
                        continue;
                    }
                    let committed_permissive = state
                        .local
                        .committed_rls_permissive_tables
                        .contains(&table_id);
                    if let Some(v) =
                        self.evaluate_table(context, &table_id, forced, committed_permissive)
                    {
                        violations.push(v);
                    }
                }
                violations
            }
            _ => Vec::new(),
        }
    }
}
