//! Rule `schema-drift`: reports references to tables, views, indexes, sequences, types, schemas,
//! or routines that are provably absent from the synchronized baseline catalog.

use crate::_internal::analysis::mutations::Mutation;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{
    BASELINE_RELATION_CAPABILITIES, Rule, RuleCapability, RuleContext, TransitionRecord,
};

pub(crate) struct DriftDetectionRule;

impl DriftDetectionRule {
    fn resolve_pre_state_routine_id(
        state: &crate::_internal::analysis::state::AnalysisState,
        pre_state: &crate::_internal::analysis::state::PreState,
        signature: &crate::_internal::analysis::facts::FunctionSigFact,
    ) -> crate::_internal::ast::identifiers::ObjectId {
        let signature_name = format!(
            "{}({})",
            signature.name.name.resolve(),
            signature.params.join(",")
        );
        if let Some(schema) = &signature.name.schema {
            return crate::_internal::ast::identifiers::ObjectId::new(
                schema.resolve(),
                signature_name,
            );
        }
        for entry in state.routine_search_path() {
            let Some(schema) = entry.searched_schema() else {
                continue;
            };
            let candidate =
                crate::_internal::ast::identifiers::ObjectId::new(schema, signature_name.clone());
            if pre_state.functions.contains_key(&candidate) {
                return candidate;
            }
        }
        state.routine_signature_id(signature)
    }
}

impl Rule for DriftDetectionRule {
    fn id(&self) -> &'static str {
        "schema-drift"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "This migration references a database object that does not exist in the production baseline. If this object exists in production, sync the cache with `safe-migrate sync`. If it does not, this migration may fail."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn evaluates_when_unresolved(&self, _transition: &TransitionRecord<'_>) -> bool {
        // This rule's finding *is* the missing evidence, so it must speak when
        // the post-state is unknown.
        true
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::Opaque(
                crate::_internal::analysis::mutations::OpaqueMutation::UnresolvedReference {
                    ..
                },
            )
            | Mutation::Rename(_)
            | Mutation::AlterType(_)
            | Mutation::AlterDomain(_)
            | Mutation::AlterExtension(_)
            | Mutation::AlterFunction(_)
            | Mutation::AlterRoutine(_)
            | Mutation::AlterProcedure(_) => true,
            Mutation::DropTable(d) => !d.if_exists,
            Mutation::AlterTable(a) => !a.if_exists,
            Mutation::DropView(d) => !d.if_exists,
            Mutation::DropMaterializedView(d) => !d.if_exists,
            Mutation::DropSequence(d) => !d.if_exists,
            Mutation::DropFunction(d) => !d.if_exists,
            Mutation::DropIndex(d) => !d.if_exists,
            Mutation::DropDomain(d) => !d.if_exists,
            Mutation::DropType(d) => !d.if_exists,
            Mutation::AlterSequence(a) => !a.if_exists,
            Mutation::DropExtension(d) => !d.if_exists,
            Mutation::DropProcedure(d) => !d.if_exists,
            Mutation::AlterStatistics(a) => !a.if_exists,
            Mutation::DropStatistics(d) => !d.if_exists,
            Mutation::DropRoutine(d) => !d.if_exists,
            Mutation::CreateTable(c) => c.partition_of.is_some(),
            _ => false,
        }
    }

    fn not_evaluated_cause(
        &self,
        context: &RuleContext<'_>,
    ) -> Option<crate::_internal::analysis::evidence::EvidenceCode> {
        if context.state().baseline_is_available() || !self.is_relevant_to(context.mutation()) {
            return None;
        }
        if context.result().unresolved_cause().is_some()
            || matches!(
                context.mutation(),
                Mutation::Opaque(
                    crate::_internal::analysis::mutations::OpaqueMutation::UnresolvedReference { .. }
                )
            )
        {
            return Some(crate::_internal::analysis::evidence::EvidenceCode::BaselineUnavailable);
        }
        None
    }

    /// Checks resolved mutations against authoritative baseline presence to report missing schemas,
    /// tables, views, indexes, sequences, types, or routines before execution.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // A missing cache is not proof that production lacks an object. Keep
        // the stateful analyzer useful offline without turning every ALTER or
        // DROP into a false blocking baseline-drift finding.
        if !context.state().baseline_is_available() {
            return Vec::new();
        }

        let pre_state = context.pre_state();
        let state = context.state();

        let mut violations = Vec::new();

        match context.mutation() {
            Mutation::Opaque(
                crate::_internal::analysis::mutations::OpaqueMutation::UnresolvedReference {
                    object_kind,
                    object_name,
                },
            ) => {
                violations.push(Violation { source_range: None,
                    rule_id: self.id(),

                    object_kind: object_kind.clone(),
                    object_name: object_name.clone(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Migration references {} \"{}\" which does not exist in the production baseline",
                        object_kind,
                        object_name
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,

                });
            }
            Mutation::DropTable(d) => {
                if !d.if_exists {
                    for id in &d.ids {
                        if !pre_state.relations.contains_key(id) {
                            violations.push(Violation { source_range: None,
                                rule_id: self.id(),

                                object_kind: ObjectKind::Table,
                                object_name: id.to_string(),
                                tier: self.default_tier(),
                                reason: format!(
                                    "Migration DROPs table \"{}\" which does not exist in the production baseline",
                                    id
                                ),
                                recipe: self.recipe(),
                                dedup_key: None,
                                sql: None,

                            });
                        }
                    }
                }
            }
            Mutation::AlterTable(a) => {
                if !a.if_exists && !pre_state.relations.contains_key(&a.id) {
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: a.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Migration ALTERs table \"{}\" which does not exist in the production baseline",
                            a.id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                                    sql: None,

                    });
                }
            }
            Mutation::DropView(d) => {
                for id in &d.ids {
                    if !d.if_exists && !pre_state.relations.contains_key(id) {
                        violations.push(Violation { source_range: None,
                            rule_id: self.id(),

                            object_kind: ObjectKind::View,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs view \"{}\" which does not exist in the production baseline",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                                            sql: None,

                        });
                    }
                }
            }
            Mutation::DropMaterializedView(d) => {
                for id in &d.ids {
                    if !d.if_exists && !pre_state.relations.contains_key(id) {
                        violations.push(Violation { source_range: None,
                            rule_id: self.id(),

                            object_kind: ObjectKind::MaterializedView,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs materialized view \"{}\" which does not exist in the production baseline",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                                            sql: None,

                        });
                    }
                }
            }
            Mutation::DropSequence(d) => {
                for id in &d.ids {
                    if !d.if_exists && !pre_state.sequences.contains_key(id) {
                        violations.push(Violation { source_range: None,
                            rule_id: self.id(),

                            object_kind: ObjectKind::Sequence,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs sequence \"{}\" which does not exist in the production baseline",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                                            sql: None,

                        });
                    }
                }
            }
            Mutation::DropFunction(d) => {
                for sig in &d.signatures {
                    if sig.params.first().map(String::as_str) == Some("\0ambiguous") {
                        continue;
                    }
                    let id = Self::resolve_pre_state_routine_id(state, pre_state, sig);
                    if !d.if_exists && !pre_state.functions.contains_key(&id) {
                        violations.push(Violation { source_range: None,
                            rule_id: self.id(),

                            object_kind: ObjectKind::Function,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs function \"{}\" which does not exist in the production baseline",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                                            sql: None,

                        });
                    }
                }
            }
            Mutation::DropIndex(d) => {
                for id in &d.ids {
                    if !d.if_exists && !pre_state.indexes.iter().any(|idx| idx.dependent == *id) {
                        violations.push(Violation { source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Index,
                        object_name: id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Migration DROPs index \"{}\" which does not exist in the production baseline",
                            id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                                    sql: None,

                        });
                    }
                }
            }
            Mutation::DropDomain(d) => {
                for id in &d.ids {
                    if !d.if_exists && !pre_state.types.contains_key(id) {
                        violations.push(Violation { source_range: None,
                            rule_id: self.id(),

                            object_kind: ObjectKind::Domain,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs domain \"{}\" which does not exist in the production baseline",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                                            sql: None,

                        });
                    }
                }
            }
            Mutation::DropType(d) => {
                for id in &d.ids {
                    if !d.if_exists && !pre_state.types.contains_key(id) {
                        violations.push(Violation { source_range: None,
                            rule_id: self.id(),

                            object_kind: ObjectKind::Type,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs type \"{}\" which does not exist in the production baseline",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,

                        });
                    }
                }
            }
            Mutation::Rename(r) => {
                if !pre_state.relations.contains_key(&r.old_id)
                    && !pre_state.types.contains_key(&r.old_id)
                    && !pre_state.sequences.contains_key(&r.old_id)
                    && !pre_state
                        .indexes
                        .iter()
                        .any(|idx| idx.dependent == r.old_id)
                {
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table, // Or general
                        object_name: r.old_id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Migration RENAMEs object \"{}\" which does not exist in the production baseline",
                            r.old_id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,

                    });
                }
            }
            Mutation::AlterType(a) if !pre_state.types.contains_key(&a.id) => {
                violations.push(Violation { source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Type,
                    object_name: a.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Migration ALTERs type \"{}\" which does not exist in the production baseline",
                        a.id
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                            sql: None,

                });
            }
            Mutation::AlterDomain(a) if !pre_state.types.contains_key(&a.id) => {
                violations.push(Violation { source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Domain,
                    object_name: a.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Migration ALTERs domain \"{}\" which does not exist in the production baseline",
                        a.id
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                            sql: None,

                });
            }
            Mutation::AlterSequence(a)
                if !a.if_exists && !pre_state.sequences.contains_key(&a.id) =>
            {
                violations.push(Violation { source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Sequence,
                    object_name: a.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Migration ALTERs sequence \"{}\" which does not exist in the production baseline",
                        a.id
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                            sql: None,

                });
            }
            Mutation::AlterExtension(a) if !pre_state.extensions.contains_key(&a.name) => {
                violations.push(Violation { source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Extension,
                    object_name: a.name.clone(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Migration ALTERs extension \"{}\" which does not exist in the production baseline",
                        a.name
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                            sql: None,

                });
            }
            Mutation::DropExtension(d) => {
                for name in &d.names {
                    if !d.if_exists && !pre_state.extensions.contains_key(name) {
                        violations.push(Violation { source_range: None,
                            rule_id: self.id(),

                            object_kind: ObjectKind::Extension,
                            object_name: name.clone(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs extension \"{}\" which does not exist in the production baseline",
                                name
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,

                        });
                    }
                }
            }
            Mutation::AlterFunction(f)
                if !f.id.name.ends_with("(\0ambiguous)")
                    && !pre_state.functions.contains_key(&f.id) =>
            {
                violations.push(Violation { source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Function,
                    object_name: f.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Migration ALTERs function \"{}\" which does not exist in the production baseline",
                        f.id
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                            sql: None,

                });
            }
            Mutation::DropProcedure(d) => {
                for signature in &d.signatures {
                    if signature.params.first().map(String::as_str) == Some("\0ambiguous") {
                        continue;
                    }
                    let id = Self::resolve_pre_state_routine_id(state, pre_state, signature);
                    let procedure_exists = pre_state.functions.get(&id).is_some_and(|routine| {
                        routine.routine_kind
                            == crate::_internal::model::function::RoutineKind::Procedure
                    });
                    if !d.if_exists && !procedure_exists {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),

                            object_kind: ObjectKind::Procedure,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs procedure \"{}\" which does not exist in the production baseline",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,

                        });
                    }
                }
            }
            Mutation::AlterRoutine(r)
                if !r.id.name.ends_with("(\0ambiguous)")
                    && !pre_state.functions.contains_key(&r.id) =>
            {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Function,
                    object_name: r.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Migration ALTERs routine \"{}\" which does not exist in the production baseline",
                        r.id
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                });
            }
            Mutation::AlterStatistics(a)
                if !a.if_exists
                    && !pre_state
                        .relations
                        .values()
                        .any(|rel| rel.extended_statistics.contains_key(&a.id)) =>
            {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: a.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Migration ALTERs statistics object \"{}\" which does not exist in the production baseline",
                        a.id
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                });
            }
            Mutation::DropStatistics(d) if !d.if_exists => {
                for id in &d.ids {
                    if !pre_state
                        .relations
                        .values()
                        .any(|rel| rel.extended_statistics.contains_key(id))
                    {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs statistics object \"{}\" which does not exist in the production baseline",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
            }
            Mutation::DropRoutine(d) => {
                for sig in &d.signatures {
                    if sig.params.first().map(String::as_str) == Some("\0ambiguous") {
                        continue;
                    }
                    let id = Self::resolve_pre_state_routine_id(state, pre_state, sig);
                    if !d.if_exists && !pre_state.functions.contains_key(&id) {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Function,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Migration DROPs routine \"{}\" which does not exist in the production baseline",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
            }
            Mutation::AlterProcedure(procedure)
                if !procedure.id.name.ends_with("(\0ambiguous)") =>
            {
                let procedure_exists =
                    pre_state
                        .functions
                        .get(&procedure.id)
                        .is_some_and(|routine| {
                            routine.routine_kind
                                == crate::_internal::model::function::RoutineKind::Procedure
                        });
                if !procedure_exists {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Procedure,
                        object_name: procedure.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Migration ALTERs procedure \"{}\" which does not exist in the production baseline",
                            procedure.id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,

                    });
                }
            }
            Mutation::CreateTable(c) => {
                // Warn if parent table doesn't exist for partitioned tables
                if let Some(parent_id) = &c.partition_of
                    && !pre_state.relations.contains_key(parent_id)
                {
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: c.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Migration creates {} as a partition of parent \"{}\" which does not exist in the production baseline. Parent must be created first.",
                            c.id, parent_id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,

                    });
                }
            }
            _ => {}
        }

        // When sync was deliberately scoped, an omitted schema is unknown,
        // not proof of production drift. Keep the warning, but make it a
        // coverage warning rather than a false Tier 1 absence claim.
        for violation in &mut violations {
            if let Some(schema) =
                state.baseline_scope_omits_displayed_object(&violation.object_name)
            {
                violation.tier = ViolationTier::Tier2;
                violation.reason = format!(
                    "Cache does not cover schema \"{}\"; safe-migrate cannot verify whether {} exists in the production baseline",
                    schema, violation.object_name
                );
                violation.recipe = "Run `safe-migrate sync --schemas ...` with this schema included, or use an unscoped sync, before treating this as a production-drift result.";
            }
        }

        violations
    }
}
