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
        "Adding a RESTRICTIVE policy narrows access for all users. This can silently make rows invisible that were previously accessible."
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
