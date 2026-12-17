//! Rule `idempotency`: warns when `CREATE`, `ALTER`, or `DROP` statements omit `IF NOT EXISTS` or `IF EXISTS` guards.

use crate::_internal::analysis::mutations::{AlterTableActionMutation, Mutation};
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleContext};

pub(crate) struct IdempotencyRule;

impl Rule for IdempotencyRule {
    fn id(&self) -> &'static str {
        "missing-idempotency"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier3
    }
    fn recipe(&self) -> &'static str {
        "Use IF EXISTS or IF NOT EXISTS to prevent migration failures on partial re-runs."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        matches!(transition.mutation, Mutation::DropRole(_))
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateSchema(c) => !c.if_not_exists,
            Mutation::CreateTable(c) => !c.if_not_exists,
            Mutation::CreateView(c) => !c.or_replace,
            Mutation::CreateMaterializedView(c) => !c.if_not_exists,
            Mutation::CreateIndex(c) => !c.if_not_exists,
            Mutation::CreateSequence(c) => !c.if_not_exists,
            Mutation::CreateExtension(c) => !c.if_not_exists,
            Mutation::CreateFunction(c) => !c.or_replace,
            Mutation::CreateProcedure(c) => !c.or_replace,
            Mutation::CreateTrigger(c) => !c.or_replace,
            Mutation::CreateRule(c) => !c.or_replace,
            Mutation::CreateStatistics(c) => !c.if_not_exists,
            Mutation::DropSchema(d) => !d.if_exists,
            Mutation::DropTable(d) => !d.if_exists,
            Mutation::DropView(d) => !d.if_exists,
            Mutation::DropMaterializedView(d) => !d.if_exists,
            Mutation::DropIndex(d) => !d.if_exists,
            Mutation::DropSequence(d) => !d.if_exists,
            Mutation::DropExtension(d) => !d.if_exists,
            Mutation::DropDomain(d) => !d.if_exists,
            Mutation::DropType(d) => !d.if_exists,
            Mutation::DropFunction(d) => !d.if_exists,
            Mutation::DropProcedure(d) => !d.if_exists,
            Mutation::DropRoutine(d) => !d.if_exists,
            Mutation::DropCast(d) => !d.if_exists,
            Mutation::DropPolicy(d) => !d.if_exists,
            Mutation::DropTrigger(d) => !d.if_exists,
            Mutation::DropRule(d) => !d.if_exists,
            Mutation::DropRole(d) => !d.if_exists,
            Mutation::DropPublication(d) => !d.if_exists,
            Mutation::DropStatistics(d) => !d.if_exists,
            Mutation::AlterType(a) => matches!(
                a.action,
                crate::_internal::analysis::mutations::AlterTypeActionMutation::AddValue {
                    if_not_exists: false,
                    ..
                }
            ),
            Mutation::AlterTable(alter) => matches!(
                alter.action,
                AlterTableActionMutation::AddColumn {
                    if_not_exists: false,
                    ..
                } | AlterTableActionMutation::DropColumn {
                    if_exists: false,
                    ..
                } | AlterTableActionMutation::DropConstraint {
                    if_exists: false,
                    ..
                }
            ),
            _ => false,
        }
    }

    /// Checks DDL mutations for missing `IF EXISTS`, `IF NOT EXISTS`, or `OR REPLACE` idempotency clauses.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // Idempotency is syntactic, so a skipped mutation still needs an explicit guard.

        let mut violations = Vec::new();

        let mut add_violation = |obj: ObjectKind, name: String, reason: String| {
            violations.push(Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: obj,
                object_name: name,
                tier: self.default_tier(),
                reason,
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            });
        };

        match context.mutation() {
            // Creation Guards
            Mutation::CreateTable(c) if !c.if_not_exists => {
                add_violation(
                    ObjectKind::Table,
                    c.id.to_string(),
                    format!("CREATE TABLE {} without IF NOT EXISTS", c.id),
                );
            }
            Mutation::CreateView(c) if !c.or_replace => {
                add_violation(
                    ObjectKind::View,
                    c.id.to_string(),
                    format!("CREATE VIEW {} without OR REPLACE", c.id),
                );
            }
            Mutation::CreateSchema(c) if !c.if_not_exists => {
                add_violation(
                    ObjectKind::Schema,
                    c.name.clone(),
                    format!("CREATE SCHEMA {} without IF NOT EXISTS", c.name),
                );
            }
            Mutation::CreateIndex(c) if !c.if_not_exists => {
                add_violation(
                    ObjectKind::Index,
                    c.id.to_string(),
                    format!("CREATE INDEX {} without IF NOT EXISTS", c.id),
                );
            }
            Mutation::CreateSequence(c) if !c.if_not_exists => {
                add_violation(
                    ObjectKind::Sequence,
                    c.id.to_string(),
                    format!("CREATE SEQUENCE {} without IF NOT EXISTS", c.id),
                );
            }
            Mutation::CreateExtension(c) if !c.if_not_exists => {
                add_violation(
                    ObjectKind::Extension,
                    c.name.clone(),
                    format!("CREATE EXTENSION {} without IF NOT EXISTS", c.name),
                );
            }
            Mutation::CreateMaterializedView(c) if !c.if_not_exists => {
                add_violation(
                    ObjectKind::MaterializedView,
                    c.id.to_string(),
                    format!("CREATE MATERIALIZED VIEW {} without IF NOT EXISTS", c.id),
                );
            }
            Mutation::CreateFunction(c) if !c.or_replace => {
                add_violation(
                    ObjectKind::Function,
                    c.id.to_string(),
                    format!("CREATE FUNCTION {} without OR REPLACE", c.id),
                );
            }
            Mutation::CreateTrigger(c) if !c.or_replace => {
                add_violation(
                    ObjectKind::Trigger,
                    format!("{} on {}", c.name, c.table),
                    format!("CREATE TRIGGER {} on {} without OR REPLACE", c.name, c.table),
                );
            }
            Mutation::AlterType(a) => {
                if let crate::_internal::analysis::mutations::AlterTypeActionMutation::AddValue {
                    new_value,
                    if_not_exists: false,
                    ..
                } = &a.action
                {
                    add_violation(
                        ObjectKind::Type,
                        a.id.to_string(),
                        format!(
                            "ALTER TYPE {} ADD VALUE '{}' without IF NOT EXISTS",
                            a.id, new_value
                        ),
                    );
                }
            }
            Mutation::CreateStatistics(c) if !c.if_not_exists => {
                let (name, reason) = match &c.id {
                    Some(id) => (
                        id.to_string(),
                        format!("CREATE STATISTICS {} without IF NOT EXISTS", id),
                    ),
                    None => (
                        c.table.to_string(),
                        format!(
                            "CREATE STATISTICS on {} without explicit statistics name and IF NOT EXISTS",
                            c.table
                        ),
                    ),
                };
                add_violation(ObjectKind::Table, name, reason);
            }

            // Drop Guards
            Mutation::DropTable(d) if !d.if_exists => {
                for id in &d.ids {
                    add_violation(
                        ObjectKind::Table,
                        id.to_string(),
                        format!("DROP TABLE {} without IF EXISTS", id),
                    );
                }
            }
            Mutation::DropSchema(d) if !d.if_exists => {
                for name in &d.names {
                    add_violation(
                        ObjectKind::Schema,
                        name.clone(),
                        format!("DROP SCHEMA {} without IF EXISTS", name),
                    );
                }
            }
            Mutation::DropIndex(d) if !d.if_exists => {
                for id in &d.ids {
                    add_violation(
                        ObjectKind::Index,
                        id.to_string(),
                        format!("DROP INDEX {} without IF EXISTS", id),
                    );
                }
            }
            Mutation::DropPolicy(d) if !d.if_exists => {
                add_violation(
                    ObjectKind::Policy,
                    format!("{} on {}", d.name, d.table),
                    format!("DROP POLICY {} on {} without IF EXISTS", d.name, d.table),
                );
            }
            Mutation::DropTrigger(d) if !d.if_exists => {
                add_violation(
                    ObjectKind::Trigger,
                    format!("{} on {}", d.name, d.table),
                    format!("DROP TRIGGER {} on {} without IF EXISTS", d.name, d.table),
                );
            }

            // Drop Guards (Vector targets)
            Mutation::DropSequence(d) if !d.if_exists => {
                for id in &d.ids {
                    add_violation(
                        ObjectKind::Sequence,
                        id.to_string(),
                        format!("DROP SEQUENCE {} without IF EXISTS", id),
                    );
                }
            }
            Mutation::DropView(d) if !d.if_exists => {
                for id in &d.ids {
                    add_violation(
                        ObjectKind::View,
                        id.to_string(),
                        format!("DROP VIEW {} without IF EXISTS", id),
                    );
                }
            }
            Mutation::DropMaterializedView(d) if !d.if_exists => {
                for id in &d.ids {
                    add_violation(
                        ObjectKind::MaterializedView,
                        id.to_string(),
                        format!("DROP MATERIALIZED VIEW {} without IF EXISTS", id),
                    );
                }
            }
            Mutation::DropDomain(d) if !d.if_exists => {
                for id in &d.ids {
                    add_violation(
                        ObjectKind::Domain,
                        id.to_string(),
                        format!("DROP DOMAIN {} without IF EXISTS", id),
                    );
                }
            }
            Mutation::DropFunction(d) if !d.if_exists => {
                for sig in &d.signatures {
                    add_violation(
                        ObjectKind::Function,
                        sig.name.name.resolve(),
                        format!("DROP FUNCTION {} without IF EXISTS", sig.name.name.resolve()),
                    );
                }
            }
            Mutation::CreateProcedure(p) if !p.or_replace => {
                add_violation(
                    ObjectKind::Function,
                    p.id.to_string(),
                    format!("CREATE PROCEDURE {} without OR REPLACE", p.id),
                );
            }
            Mutation::DropProcedure(d) if !d.if_exists => {
                for sig in &d.signatures {
                    add_violation(
                        ObjectKind::Function,
                        sig.name.name.resolve(),
                        format!("DROP PROCEDURE {} without IF EXISTS", sig.name.name.resolve()),
                    );
                }
            }
            Mutation::CreateRule(r) if !r.or_replace => {
                add_violation(
                    ObjectKind::Table,
                    format!("{} on {}", r.name, r.table),
                    format!("CREATE RULE {} on {} without OR REPLACE", r.name, r.table),
                );
            }
            Mutation::DropRule(d) if !d.if_exists => {
                add_violation(
                    ObjectKind::Table,
                    format!("{} on {}", d.name, d.table),
                    format!("DROP RULE {} on {} without IF EXISTS", d.name, d.table),
                );
            }
            Mutation::DropPublication(d) if !d.if_exists => {
                for name in &d.names {
                    add_violation(
                        ObjectKind::Publication,
                        name.clone(),
                        format!("DROP PUBLICATION {} without IF EXISTS", name),
                    );
                }
            }
            Mutation::DropType(d) if !d.if_exists => {
                for id in &d.ids {
                    add_violation(
                        ObjectKind::Type,
                        id.to_string(),
                        format!("DROP TYPE {} without IF EXISTS", id),
                    );
                }
            }
            Mutation::DropRole(d) if !d.if_exists => {
                for name in &d.names {
                    add_violation(
                        ObjectKind::Role,
                        name.clone(),
                        format!("DROP ROLE {} without IF EXISTS", name),
                    );
                }
            }
            Mutation::DropExtension(d) if !d.if_exists => {
                for name in &d.names {
                    add_violation(
                        ObjectKind::Extension,
                        name.clone(),
                        format!("DROP EXTENSION {} without IF EXISTS", name),
                    );
                }
            }
            Mutation::DropCast(d) if !d.if_exists => {
                let pair = format!("({} AS {})", d.source_type, d.target_type);
                add_violation(
                    ObjectKind::Type,
                    pair.clone(),
                    format!("DROP CAST {} without IF EXISTS", pair),
                );
            }
            Mutation::DropStatistics(d) if !d.if_exists => {
                for id in &d.ids {
                    add_violation(
                        ObjectKind::Table,
                        id.to_string(),
                        format!("DROP STATISTICS {} without IF EXISTS", id),
                    );
                }
            }
            Mutation::DropRoutine(d) if !d.if_exists => {
                for sig in &d.signatures {
                    let id = if sig.name.schema.is_none()
                        && !(sig.params.len() == 1
                            && matches!(sig.params[0].as_str(), "\0ambiguous" | "\0omitted"))
                    {
                        let sig_name =
                            format!("{}({})", sig.name.name.resolve(), sig.params.join(","));
                        context
                            .state()
                            .routine_search_path()
                            .into_iter()
                            .filter_map(|e| e.searched_schema().map(str::to_string))
                            .map(|s| {
                                crate::_internal::ast::identifiers::ObjectId::new(
                                    s,
                                    sig_name.clone(),
                                )
                            })
                            .find(|cand| context.pre_state().functions.contains_key(cand))
                            .unwrap_or_else(|| context.state().routine_signature_id(sig))
                    } else {
                        context.state().routine_signature_id(sig)
                    };
                    let name = id.to_string();
                    add_violation(
                        ObjectKind::Function,
                        name.clone(),
                        format!("DROP ROUTINE {} without IF EXISTS", name),
                    );
                }
            }

            // Alter Table Action Guards
            Mutation::AlterTable(a) => match &a.action {
                crate::_internal::analysis::mutations::AlterTableActionMutation::DropConstraint {
                    name,
                    if_exists: false,
                    ..
                } => {
                    add_violation(
                        ObjectKind::Table,
                        format!("{}.{}", a.id, name),
                        format!("DROP CONSTRAINT {} on {} without IF EXISTS", name, a.id),
                    );
                }
                AlterTableActionMutation::AddColumn {
                    name,
                    if_not_exists,
                    ..
                } if !*if_not_exists => {
                    add_violation(
                        ObjectKind::Table,
                        a.id.column_name(name),
                        format!(
                            "ALTER TABLE {} ADD COLUMN {} without IF NOT EXISTS",
                            a.id, name
                        ),
                    );
                }
                AlterTableActionMutation::DropColumn {
                    name, if_exists, ..
                } if !*if_exists => {
                    add_violation(
                        ObjectKind::Table,
                        a.id.column_name(name),
                        format!(
                            "ALTER TABLE {} DROP COLUMN {} without IF EXISTS",
                            a.id, name
                        ),
                    );
                }
                _ => {}
            },
            _ => {}
        }

        violations
    }
}
