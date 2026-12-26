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

pub(crate) struct VolatileCheckConstraintRule;

impl Rule for VolatileCheckConstraintRule {
    fn id(&self) -> &'static str {
        "volatile-check-constraint"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Avoid volatile functions (such as now(), clock_timestamp(), or random()) in CHECK constraints; enforce time-dependent invariants in triggers or application logic so existing rows remain valid during pg_dump/pg_restore and updates."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateTable(c) => c.table_constraints.iter().any(|tc| {
                matches!(
                    tc,
                    crate::_internal::analysis::facts::TableConstraintFact::Check {
                        expr: Some(_),
                        ..
                    }
                )
            }),
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                crate::_internal::analysis::mutations::AlterTableActionMutation::AddCheckConstraint {
                    expr: Some(_),
                    ..
                }
            ),
            Mutation::CreateDomain(d) => d.constraints.iter().any(|c| {
                matches!(
                    c,
                    crate::_internal::analysis::facts::DomainConstraintFact::Check(_)
                )
            }),
            Mutation::AlterDomain(d) => matches!(
                &d.action,
                Some(
                    crate::_internal::analysis::facts::AlterDomainActionFact::AddConstraint(
                        crate::_internal::analysis::facts::DomainConstraintFact::Check(_)
                    )
                )
            ),
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let mut violations = Vec::new();
        match context.mutation() {
            Mutation::CreateTable(c) => {
                for tc in &c.table_constraints {
                    if let crate::_internal::analysis::facts::TableConstraintFact::Check {
                        constraint_name,
                        expr: Some(expr),
                        ..
                    } = tc
                        && context.state().expr_calls_non_immutable_function(expr)
                    {
                        let label = constraint_name
                            .as_deref()
                            .map(|n| format!("CHECK constraint '{n}'"))
                            .unwrap_or_else(|| "CHECK constraint".to_string());
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: c.id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "{label} on {} calls a non-immutable function, which can invalidate existing rows over time and break dumps/restores",
                                c.id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
            }
            Mutation::AlterTable(a) => {
                if let crate::_internal::analysis::mutations::AlterTableActionMutation::AddCheckConstraint {
                    constraint_name,
                    expr: Some(expr),
                    ..
                } = &a.action
                    && context.state().expr_calls_non_immutable_function(expr)
                {
                    let label = constraint_name
                        .as_deref()
                        .map(|n| format!("CHECK constraint '{n}'"))
                        .unwrap_or_else(|| "CHECK constraint".to_string());
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: a.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "{label} on {} calls a non-immutable function, which can invalidate existing rows over time and break dumps/restores",
                            a.id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
            Mutation::CreateDomain(d) => {
                for c in &d.constraints {
                    if let crate::_internal::analysis::facts::DomainConstraintFact::Check(check) = c
                        && context.state().expr_calls_non_immutable_function(&check.expression)
                    {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Type,
                            object_name: d.id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Domain CHECK constraint on {} calls a non-immutable function",
                                d.id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
            }
            Mutation::AlterDomain(d) => {
                if let Some(
                    crate::_internal::analysis::facts::AlterDomainActionFact::AddConstraint(
                        crate::_internal::analysis::facts::DomainConstraintFact::Check(check),
                    ),
                ) = &d.action
                    && context.state().expr_calls_non_immutable_function(&check.expression)
                {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Type,
                        object_name: d.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Domain CHECK constraint on {} calls a non-immutable function",
                            d.id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
            _ => {}
        }
        violations
    }
}

pub(crate) struct BanSetDefaultRule;

impl Rule for BanSetDefaultRule {
    fn id(&self) -> &'static str {
        "ban-set-default"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier3
    }

    fn recipe(&self) -> &'static str {
        "Changing a column default silently alters omitted values written by N-1 application instances. Have writers specify the value explicitly before changing the column default."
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
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    crate::_internal::analysis::mutations::AlterTableActionMutation::SetDefault {
                        default: Some(_),
                        ..
                    }
                )
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        if let Mutation::AlterTable(alter) = context.mutation()
            && let crate::_internal::analysis::mutations::AlterTableActionMutation::SetDefault {
                column,
                default: Some(_),
            } = &alter.action
        {
            let is_baseline_column = match context.pre_state().relations.get(&alter.id) {
                Some(rel) => {
                    rel.persistence != crate::_internal::model::relation::Persistence::Temporary
                        && rel.generation == 0
                        && !rel.migration_added_columns.contains(column)
                }
                None => !context.state().baseline_is_available(),
            };
            if is_baseline_column {
                return vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: alter.id.column_name(column),
                    tier: self.default_tier(),
                    reason: format!(
                        "Changing DEFAULT on baseline column {}.{} alters omitted values written by N-1 application instances",
                        alter.id, column
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }];
            }
        }
        Vec::new()
    }
}
