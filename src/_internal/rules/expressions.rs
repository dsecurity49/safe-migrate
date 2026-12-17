//! Rule `volatile-default`: warns when a column default uses a volatile function (`random()`, `gen_random_uuid()`, etc.).

use crate::_internal::analysis::mutations::Mutation;

use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleContext};

pub(crate) struct VolatileDefaultRule;

impl Rule for VolatileDefaultRule {
    fn id(&self) -> &'static str {
        "volatile-default"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier3
    }
    fn recipe(&self) -> &'static str {
        "Using volatile functions such as random() or gen_random_uuid() as defaults can cause unexpected behavior in logical replication or caching."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateTable(c) => c.columns.iter().any(|col| col.default.is_some()),
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                crate::_internal::analysis::mutations::AlterTableActionMutation::AddColumn {
                    default: Some(_),
                    ..
                } | crate::_internal::analysis::mutations::AlterTableActionMutation::SetDefault {
                    default: Some(_),
                    ..
                }
            ),
            _ => false,
        }
    }

    /// Inspects `CREATE TABLE` and `ALTER TABLE ... ADD COLUMN / SET DEFAULT` expressions for volatile functions.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // The statement was skipped, so no default was created.
        if context.result().is_noop() {
            return vec![];
        }
        let mut violations = Vec::new();

        if let Mutation::CreateTable(c) = context.mutation() {
            for col in &c.columns {
                if let Some(def) = &col.default
                    && context.state().expr_calls_volatile_function(def)
                {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: c.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!("Volatile default expression on {}.{}", c.id, col.name),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
        }

        if let Mutation::AlterTable(a) = context.mutation() {
            match &a.action {
                crate::_internal::analysis::mutations::AlterTableActionMutation::AddColumn {
                    name,
                    default: Some(def),
                    ..
                } if context.state().expr_calls_volatile_function(def) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: a.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!("Volatile default expression on {}.{}", a.id, name),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
                crate::_internal::analysis::mutations::AlterTableActionMutation::SetDefault {
                    column,
                    default: Some(def),
                } if context.state().expr_calls_volatile_function(def) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: a.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!("Volatile default expression on {}.{}", a.id, column),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
                _ => {}
            }
        }

        violations
    }
}
