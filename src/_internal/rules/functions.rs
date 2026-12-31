//! Routine safety rules (`function-volatility` and `broken-compute-dependency`).
//!
//! Warns when a function declared `IMMUTABLE` is used by index expressions or generated columns,
//! or when replacing/altering a routine breaks dependent views, indexes, or computed columns.

use crate::_internal::analysis::mutations::Mutation;
use crate::_internal::analysis::state::MutationResult;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{
    FUNCTION_CAPABILITIES, FUNCTION_DEPENDENCY_CAPABILITIES, Rule, RuleCapability, RuleContext,
};

pub(crate) struct FunctionVolatilityRule;

impl Rule for FunctionVolatilityRule {
    fn id(&self) -> &'static str {
        "function-volatility-change"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }
    fn recipe(&self) -> &'static str {
        "Changing a function's volatility (for example, IMMUTABLE to STABLE or VOLATILE) does not automatically invalidate existing expression indexes or generated columns, silently breaking the optimizer contract and risking wrong query results or corrupt index lookups."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        FUNCTION_CAPABILITIES
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreateFunction(_) | Mutation::AlterFunction(_) | Mutation::AlterRoutine(_)
        )
    }

    /// Checks `CREATE/ALTER FUNCTION` mutations for `IMMUTABLE` volatility downgrades when indexes or generated columns depend on the function.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mut violations = Vec::new();

        let (target_id, new_opts, is_create_or_replace) = match context.mutation() {
            Mutation::AlterFunction(alter) => {
                if let crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(
                    new_opts,
                ) = &alter.action
                {
                    (&alter.id, new_opts, false)
                } else {
                    return violations;
                }
            }
            Mutation::AlterRoutine(alter) => {
                if let crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(
                    new_opts,
                ) = &alter.action
                {
                    (&alter.id, new_opts, false)
                } else {
                    return violations;
                }
            }
            Mutation::CreateFunction(create) if create.or_replace => {
                (&create.id, &create.options, true)
            }
            _ => return violations,
        };

        if let Some(old_func) = context.pre_state().functions.get(target_id)
            && let Some(nv) = new_opts
                .iter()
                .find_map(|opt| {
                    if let crate::_internal::analysis::facts::FuncOptionFact::Volatility(v) = opt {
                        match v {
                            crate::_internal::analysis::facts::VolatilityKind::Volatile => {
                                Some(crate::_internal::model::function::Volatility::Volatile)
                            }
                            crate::_internal::analysis::facts::VolatilityKind::Stable => {
                                Some(crate::_internal::model::function::Volatility::Stable)
                            }
                            crate::_internal::analysis::facts::VolatilityKind::Immutable => {
                                Some(crate::_internal::model::function::Volatility::Immutable)
                            }
                        }
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    is_create_or_replace
                        .then_some(crate::_internal::model::function::Volatility::Volatile)
                })
        {
            let ov = old_func.volatility.clone();
            if ov != nv {
                use crate::_internal::model::function::Volatility;
                let has_dependents = context
                    .state()
                    .local
                    .graph
                    .edges()
                    .iter()
                    .any(|e| e.referenced == *target_id);
                let (tier, detail) = match (&ov, &nv) {
                    (Volatility::Volatile | Volatility::Stable, Volatility::Immutable) => (
                        ViolationTier::Tier1,
                        "tightening to IMMUTABLE risks silently wrong cached/indexed results if the body is not truly immutable",
                    ),
                    (Volatility::Immutable, Volatility::Stable | Volatility::Volatile)
                        if has_dependents =>
                    {
                        (
                            ViolationTier::Tier1,
                            "loosening from IMMUTABLE breaks existing index, generated-column, or view invariants",
                        )
                    }
                    _ => (
                        ViolationTier::Tier2,
                        "changing volatility alters planner caching and optimization assumptions",
                    ),
                };
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Function,
                    object_name: target_id.to_string(),
                    tier,
                    reason: format!(
                        "Function {} volatility changed from {:?} to {:?} ({})",
                        target_id, ov, nv, detail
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

pub(crate) struct BrokenComputeRule;

impl Rule for BrokenComputeRule {
    fn id(&self) -> &'static str {
        "broken-compute"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Drop or replace the dependent triggers first. Use CASCADE only after reviewing every dependent object."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        FUNCTION_DEPENDENCY_CAPABILITIES
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreateFunction(_) | Mutation::DropFunction(_) | Mutation::DropRoutine(_)
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if let Mutation::CreateFunction(func) = context.mutation()
            && func.or_replace
            && !context.result().is_conflict()
            && let Some(idx_id) = context.state().index_depending_on_function(&func.id)
        {
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Function,
                object_name: func.id.to_string(),
                tier: ViolationTier::Tier1,
                reason: format!(
                    "Replacing IMMUTABLE function '{}' used by expression index '{}' can silently corrupt index lookups until REINDEX",
                    func.id, idx_id
                ),
                recipe: "Avoid changing the output semantics of an IMMUTABLE function used by an index, or schedule a REINDEX CONCURRENTLY immediately after.",
                dedup_key: None,
                sql: None,
            }];
        }
        if !matches!(context.result(), MutationResult::Conflict(_)) {
            return vec![];
        }
        let signatures = match context.mutation() {
            Mutation::DropFunction(drop) if !drop.cascade => Some(&drop.signatures),
            Mutation::DropRoutine(drop) if !drop.cascade => Some(&drop.signatures),
            _ => None,
        };
        let mut violations = Vec::new();
        if let Some(signatures) = signatures {
            for sig in signatures {
                let sig_str = format!("{}({})", sig.name.name.resolve(), sig.params.join(","));
                let schema = context.state().resolve_function_schema(&sig.name, &sig_str);
                let function_id =
                    crate::_internal::ast::identifiers::ObjectId::new(schema, sig_str);

                let affected = context
                    .state()
                    .local
                    .graph
                    .triggers_for_function(&function_id);

                if !affected.is_empty() {
                    let triggers_info: Vec<String> = affected
                        .iter()
                        .map(|t| format!("trigger {} on table {}", t.dependent, t.referenced))
                        .collect();

                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Function,
                        object_name: function_id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "PostgreSQL rejects this function drop because it is used by {}",
                            triggers_info.join(", ")
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
        }
        violations
    }
}
