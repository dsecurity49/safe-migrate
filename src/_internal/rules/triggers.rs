//! Rule `disable-trigger`: warns when `ALTER TABLE ... DISABLE TRIGGER` disables triggers in production.

use crate::_internal::analysis::mutations::{AlterTableActionMutation, Mutation};

use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleContext};

pub(crate) struct DisableTriggerRule;

impl Rule for DisableTriggerRule {
    fn id(&self) -> &'static str {
        "disable-trigger"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Disabling triggers can lead to data inconsistency and bypasses critical business logic. Use with extreme caution and ensure triggers are re-enabled."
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
                    AlterTableActionMutation::DisableTrigger { .. }
                        | AlterTableActionMutation::EnableTrigger { .. }
                )
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mut violations = Vec::new();

        if let Mutation::AlterTable(alter) = context.mutation() {
            match &alter.action {
                AlterTableActionMutation::DisableTrigger { trigger_name } => {
                    let name = trigger_name.as_deref().unwrap_or("ALL");
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Trigger,
                        object_name: format!("{} on {}", name, alter.id),
                        tier: self.default_tier(),
                        reason: format!("Disabling trigger {} on {}", name, alter.id),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
                AlterTableActionMutation::EnableTrigger { trigger_name } => {
                    let name = trigger_name.as_deref().unwrap_or("ALL");
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Trigger,
                        object_name: format!("{} on {}", name, alter.id),
                        tier: ViolationTier::Tier3, // Tier 3 because it is restorative
                        reason: format!("Enabling trigger {} on {}", name, alter.id),
                        recipe: "Re-enabling triggers restores business logic. Ensure state consistency was maintained during the disabled window.",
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

pub(crate) struct CreateTriggerOnHotTableRule;

impl Rule for CreateTriggerOnHotTableRule {
    fn id(&self) -> &'static str {
        "create-trigger-on-hot-table"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Set lock_timeout before CREATE TRIGGER (it acquires SHARE ROW EXCLUSIVE, blocking concurrent writes) and benchmark per-row trigger overhead on high-write tables."
    }

    fn required_capabilities(&self) -> &'static [crate::_internal::rules::RuleCapability] {
        crate::_internal::rules::BASELINE_STATS_CAPABILITIES
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CreateTrigger(_))
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::CreateTrigger(ct) = context.mutation() else {
            return Vec::new();
        };

        let baseline_available = context.state().baseline_is_available();
        let (rows, baseline_missing) = match context.pre_state().relations.get(&ct.table) {
            Some(rel) => {
                // Temp tables and tables created in this migration (generation > 0)
                // have no concurrent production writers to block on SHARE ROW EXCLUSIVE.
                if rel.persistence == crate::_internal::model::relation::Persistence::Temporary
                    || rel.generation > 0
                {
                    return Vec::new();
                }
                let r = context
                    .state()
                    .effective_estimated_rows(&ct.table, rel)
                    .unwrap_or(context.config().default_rows);
                (r, false)
            }
            None => {
                if baseline_available {
                    return Vec::new();
                }
                (context.config().default_rows, true)
            }
        };

        let tier1_threshold = context.config().rule_tier1_threshold(self.id());
        let tier2_threshold = context.config().rule_tier2_threshold(self.id());
        let tier = if rows >= tier1_threshold && !baseline_missing {
            ViolationTier::Tier1
        } else if rows >= tier2_threshold || baseline_missing {
            ViolationTier::Tier2
        } else {
            return Vec::new();
        };

        let granularity = if ct.row_level {
            "FOR EACH ROW"
        } else {
            "FOR EACH STATEMENT"
        };
        let mut reason = format!(
            "CREATE TRIGGER {} ({}) on baseline table {} acquires SHARE ROW EXCLUSIVE (blocking concurrent writes) and adds write-path execution overhead",
            ct.name, granularity, ct.table
        );
        if baseline_missing {
            reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
        }

        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Trigger,
            object_name: format!("{} on {}", ct.name, ct.table),
            tier,
            reason,
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}
