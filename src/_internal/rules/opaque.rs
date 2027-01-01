//! Rule `opaque-dynamic-sql`: warns when a migration executes `DO $$...$$`, `EXECUTE`, or unmodeled SQL
//! whose schema effects cannot be statically proven.

use crate::_internal::analysis::mutations::{Mutation, OpaqueMutation};
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleContext, TransitionRecord};

pub(crate) struct OpaqueDynamicSqlRule;

impl Rule for OpaqueDynamicSqlRule {
    fn id(&self) -> &'static str {
        "opaque-dynamic-sql"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }
    fn recipe(&self) -> &'static str {
        "Replace dynamic DDL inside DO/EXECUTE blocks with plain declarative SQL so locks and drift can be checked statically, and manually review unmodeled transaction statements."
    }

    fn evaluates_when_unresolved(&self, _transition: &TransitionRecord<'_>) -> bool {
        // The mutation is opaque by construction; nothing later resolves it.
        true
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::Opaque(_))
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // A missing baseline object is `schema-drift`'s concern, not opaque SQL.
        if matches!(
            context.mutation(),
            Mutation::Opaque(
                OpaqueMutation::UnresolvedReference { .. }
                    | OpaqueMutation::SyntaxConflict(_)
                    | OpaqueMutation::DynamicExecuteConcatenation { .. }
            )
        ) {
            return Vec::new();
        }

        let Mutation::Opaque(op) = context.mutation() else {
            return Vec::new();
        };

        let (block_type, recipe) = match op {
            OpaqueMutation::UnsupportedStatement => (
                "unsupported SQL statement",
                "This SQL statement is not modeled. Review its PostgreSQL behavior before deploying.",
            ),
            OpaqueMutation::DoBlock => ("DO block", self.recipe()),
            OpaqueMutation::Execute => ("EXECUTE statement", self.recipe()),
            OpaqueMutation::PrepareTransaction => ("PREPARE TRANSACTION", self.recipe()),
            OpaqueMutation::SetTransaction => ("SET TRANSACTION", self.recipe()),
            OpaqueMutation::SetConstraints => ("SET CONSTRAINTS", self.recipe()),
            OpaqueMutation::UnresolvedReference { .. }
            | OpaqueMutation::SyntaxConflict(_)
            | OpaqueMutation::DynamicExecuteConcatenation { .. } => {
                return Vec::new();
            }
        };

        // The statement is deliberately unmodeled, so it has no catalog object
        // to name; `object_name` reports that honestly instead of inventing one.
        vec![Violation {
            source_range: None,
            rule_id: self.id(),

            object_kind: ObjectKind::Opaque,
            object_name: "opaque statement".to_string(),
            tier: self.default_tier(),
            reason: format!("Encountered opaque {}", block_type),
            recipe,
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct DynamicExecuteConcatenationRule;

impl Rule for DynamicExecuteConcatenationRule {
    fn id(&self) -> &'static str {
        "dynamic-execute-concatenation"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Build dynamic SQL in PL/pgSQL EXECUTE with format('%I' / '%L', ...), quote_ident()/quote_literal(), or parameterized EXECUTE ... USING $1 instead of raw `||` concatenation or `%s`."
    }

    fn evaluates_when_unresolved(&self, _transition: &TransitionRecord<'_>) -> bool {
        true
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::Opaque(OpaqueMutation::DynamicExecuteConcatenation { .. })
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let Mutation::Opaque(OpaqueMutation::DynamicExecuteConcatenation { detail }) =
            context.mutation()
        else {
            return Vec::new();
        };
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Opaque,
            object_name: "EXECUTE".to_string(),
            tier: self.default_tier(),
            reason: detail.clone(),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}
