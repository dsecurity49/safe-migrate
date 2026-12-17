//! Index concurrency rules (`concurrent-index` and `require-concurrent-reindex`).
//!
//! Flags `CREATE INDEX`, `DROP INDEX`, and `REINDEX` operations on existing tables that omit `CONCURRENTLY`.

use crate::_internal::analysis::mutations::{Mutation, ReindexTargetMutation};

use crate::_internal::model::relation::Persistence;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{
    BASELINE_STATS_DEPENDENCY_CAPABILITIES, Rule, RuleCapability, RuleContext, TransitionRecord,
};

pub(crate) struct ConcurrentIndexRule;

impl Rule for ConcurrentIndexRule {
    fn id(&self) -> &'static str {
        "require-concurrent-index"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Index operations block writes (or both reads and writes) when executed synchronously. Add the CONCURRENTLY keyword."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_DEPENDENCY_CAPABILITIES
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateIndex(c) => !c.concurrently,
            Mutation::DropIndex(d) => !d.concurrently,
            _ => false,
        }
    }

    /// Flags `CREATE INDEX` and `DROP INDEX` statements without `CONCURRENTLY` on tables that were not
    /// newly created in the current migration.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // The statement was skipped, so no index was built or dropped.
        if context.result().is_noop() {
            return vec![];
        }
        let mut violations = Vec::new();

        match context.mutation() {
            Mutation::CreateIndex(create) if !create.concurrently => {
                if context.result().is_conflict()
                    && (context.pre_state().relations.contains_key(&create.table)
                        || context.state().relation_is_present(&create.table))
                {
                    return violations;
                }
                if create.only
                    && context
                        .pre_state()
                        .relations
                        .get(&create.table)
                        .is_some_and(|r| r.partition_type.is_some())
                {
                    return violations;
                }
                let baseline_available = context.state().baseline_is_available();
                let (is_temp, is_stale, baseline_missing, rows, tx_depth, confirmed_empty) =
                    match context.pre_state().relations.get(&create.table) {
                        Some(rel) => {
                            let eff_rows =
                                context.state().effective_estimated_rows(&create.table, rel);
                            let stale = rel.is_stale()
                                && context.state().baseline_relation_is_known(&create.table);
                            let empty = eff_rows == Some(0)
                                && (rel.generation > 0 || (baseline_available && !stale));
                            (
                                rel.persistence == Persistence::Temporary,
                                stale,
                                false,
                                eff_rows.unwrap_or(context.config().default_rows),
                                rel.created_at_tx_depth,
                                empty,
                            )
                        }
                        None => (
                            false,
                            context.state().baseline_covers_object(&create.table),
                            !baseline_available,
                            context.config().default_rows,
                            0,
                            false,
                        ),
                    };

                if is_temp
                    || confirmed_empty
                    || (tx_depth > 0 && tx_depth <= context.state().transaction_depth())
                {
                    return violations;
                }

                if is_stale {
                    let key = format!("{}_stale_{}", self.id(), create.table);
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Index,
                        object_name: create.id.to_string(),
                        tier: ViolationTier::Tier2,
                        reason: format!("Table {} statistics are stale. Lock evaluations may be inaccurate.", create.table),
                        recipe: "Run ANALYZE to ensure accurate row estimates before structural changes.",
                        dedup_key: Some(key),
                                    sql: None,

                    });
                }

                let tier1_threshold = context.config().rule_tier1_threshold(self.id());
                let tier2_threshold = context.config().rule_tier2_threshold(self.id());

                let tier = if rows >= tier1_threshold {
                    ViolationTier::Tier1
                } else if rows >= tier2_threshold {
                    ViolationTier::Tier2
                } else {
                    ViolationTier::Tier3
                };

                let mut reason = format!("Synchronous index creation on {}", create.table);
                if is_stale {
                    reason.push_str(" [WARNING: Based on offline/stale statistics]");
                } else if baseline_missing {
                    reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                }

                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier,
                    reason,
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                });
            }
            Mutation::DropIndex(drop) if !drop.concurrently => {
                let rule_id = "require-concurrent-drop-index";
                let tier1_threshold = context.config().rule_tier1_threshold(self.id());
                let tier2_threshold = context.config().rule_tier2_threshold(self.id());

                // DROP INDEX classification does not emit a stale-statistics finding.

                for id in &drop.ids {
                    if context.pre_state().relations.is_empty() {
                        let rows = context.config().default_rows;
                        let tier = if rows >= tier1_threshold {
                            ViolationTier::Tier1
                        } else if rows >= tier2_threshold {
                            ViolationTier::Tier2
                        } else {
                            ViolationTier::Tier3
                        };

                        violations.push(Violation {
                            source_range: None,
                            rule_id,

                            object_kind: ObjectKind::Index,
                            object_name: id.to_string(),
                            tier,
                            reason: if context.state().baseline_is_available() {
                                format!("Synchronous index drop for {}", id)
                            } else {
                                format!(
                                    "Synchronous index drop for {}{}",
                                    id,
                                    crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX
                                )
                            },
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,
                        });
                    } else {
                        let target_relations = context
                            .pre_state()
                            .indexes
                            .iter()
                            .filter_map(|idx| {
                                (idx.dependent == *id)
                                    .then(|| context.pre_state().relations.get(&idx.referenced))
                                    .flatten()
                            })
                            .collect::<Vec<_>>();
                        if context.result().is_conflict() && !target_relations.is_empty() {
                            continue;
                        }
                        if target_relations.is_empty() {
                            let rows = context.config().default_rows;
                            let tier = if rows >= tier1_threshold {
                                ViolationTier::Tier1
                            } else if rows >= tier2_threshold {
                                ViolationTier::Tier2
                            } else {
                                ViolationTier::Tier3
                            };
                            violations.push(Violation {
                                source_range: None,
                                rule_id,

                                object_kind: ObjectKind::Index,
                                object_name: id.to_string(),
                                tier,
                                reason: if context.state().baseline_is_available() {
                                    format!("Synchronous index drop for {}", id)
                                } else {
                                    format!(
                                        "Synchronous index drop for {}{}",
                                        id,
                                        crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX
                                    )
                                },
                                recipe: self.recipe(),
                                dedup_key: None,
                                sql: None,
                            });
                        }
                        for rel in target_relations {
                            if rel.persistence == Persistence::Temporary
                                || (rel.created_at_tx_depth > 0
                                    && rel.created_at_tx_depth
                                        <= context.state().transaction_depth())
                            {
                                continue;
                            }

                            let rows = rel.estimated_rows.unwrap_or(context.config().default_rows);
                            let tier = if rows >= tier1_threshold {
                                ViolationTier::Tier1
                            } else if rows >= tier2_threshold {
                                ViolationTier::Tier2
                            } else {
                                ViolationTier::Tier3
                            };

                            let reason = format!("Synchronous index drop for {} on {}", id, rel.id);

                            violations.push(Violation {
                                source_range: None,
                                rule_id,

                                object_kind: ObjectKind::Index,
                                object_name: id.to_string(),
                                tier,
                                reason,
                                recipe: self.recipe(),
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
        violations
    }
}

pub(crate) struct RequireConcurrentReindexRule;

impl Rule for RequireConcurrentReindexRule {
    fn id(&self) -> &'static str {
        "require-concurrent-reindex"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Reindexing a table or index without `concurrently` holds a lock that blocks writes (and reads, for some targets) for the duration. Use `CONCURRENTLY` where PostgreSQL allows it."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        &[]
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::Reindex {
                concurrently: false,
                ..
            }
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mut violations = Vec::new();

        if let Mutation::Reindex {
            target,
            concurrently,
        } = context.mutation()
            && !*concurrently
        {
            violations.extend(Self::evaluate_target(context, target.as_ref()));
        }

        violations
    }
}

impl RequireConcurrentReindexRule {
    /// Flag a non-concurrent REINDEX. Targets where PostgreSQL rejects
    /// `CONCURRENTLY` are exempt, since there is no correct alternative.
    fn evaluate_target(
        context: &RuleContext<'_>,
        target: Option<&ReindexTargetMutation>,
    ) -> Vec<Violation> {
        let Some(target) = target else {
            return vec![Violation {
                source_range: None,
                rule_id: RequireConcurrentReindexRule.id(),

                object_kind: ObjectKind::Unknown,
                object_name: "unknown".to_string(),
                tier: ViolationTier::Tier1,
                reason: "Synchronous REINDEX with no resolvable target".to_string(),
                recipe: RequireConcurrentReindexRule.recipe(),
                dedup_key: None,
                sql: None,
            }];
        };

        // REINDEX SYSTEM does not accept CONCURRENTLY, so demanding it is a false positive.
        if matches!(target, ReindexTargetMutation::System(_)) {
            return vec![];
        }

        // A temporary relation cannot be reindexed concurrently; the synchronous
        // form is the only legal statement, so there is nothing to report.
        if context.state().reindex_target_is_temporary(target) {
            return vec![];
        }

        if let ReindexTargetMutation::Index(id) = target
            && context.state().index_backs_exclusion_constraint(id)
        {
            return vec![];
        }

        let object_kind = match target {
            ReindexTargetMutation::Database(_) | ReindexTargetMutation::System(_) => {
                ObjectKind::Database
            }
            ReindexTargetMutation::Schema(_) => ObjectKind::Schema,
            ReindexTargetMutation::Table(_) => ObjectKind::Table,
            ReindexTargetMutation::Index(_) => ObjectKind::Index,
        };
        let target_name = target.object_name();
        let tier = Self::tier_for_target(context, target);
        let mut reason = format!("Synchronous REINDEX on {target_name}");
        let table_unknown_without_baseline = !context.state().baseline_is_available()
            && match target {
                ReindexTargetMutation::Table(id) => !context.pre_state().relations.contains_key(id),
                ReindexTargetMutation::Index(idx_id) => {
                    let table_id = context
                        .pre_state()
                        .indexes
                        .iter()
                        .find(|edge| &edge.dependent == idx_id)
                        .map(|edge| &edge.referenced);
                    table_id.is_none_or(|id| !context.pre_state().relations.contains_key(id))
                }
                ReindexTargetMutation::Schema(_)
                | ReindexTargetMutation::Database(_)
                | ReindexTargetMutation::System(_) => false,
            };
        if table_unknown_without_baseline {
            reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
        }

        vec![Violation {
            source_range: None,
            rule_id: RequireConcurrentReindexRule.id(),

            object_kind,
            object_name: target_name.clone(),
            tier,
            reason,
            recipe: RequireConcurrentReindexRule.recipe(),
            dedup_key: Some(format!(
                "{}_{}",
                RequireConcurrentReindexRule.id(),
                target_name
            )),
            sql: None,
        }]
    }

    /// Size-scale `REINDEX TABLE` / `REINDEX INDEX` against synced baseline row counts so
    /// empty or tiny tables emit `Tier3` instead of `Tier1`, while keeping `Tier1` for large
    /// tables, schemas, databases, unknown counts, and migration-created tables.
    fn tier_for_target(context: &RuleContext<'_>, target: &ReindexTargetMutation) -> ViolationTier {
        if !context.state().baseline_is_available() {
            return ViolationTier::Tier1;
        }
        let table_id = match target {
            ReindexTargetMutation::Table(id) => Some(id.clone()),
            ReindexTargetMutation::Index(idx_id) => context
                .pre_state()
                .indexes
                .iter()
                .find(|edge| &edge.dependent == idx_id)
                .map(|edge| edge.referenced.clone()),
            ReindexTargetMutation::Schema(_)
            | ReindexTargetMutation::Database(_)
            | ReindexTargetMutation::System(_) => None,
        };
        let Some(table_id) = table_id else {
            return ViolationTier::Tier1;
        };
        let Some(rel) = context.pre_state().relations.get(&table_id) else {
            return ViolationTier::Tier1;
        };
        if rel.generation > 0 {
            return ViolationTier::Tier1;
        }
        let Some(rows) = context.state().effective_estimated_rows(&table_id, rel) else {
            return ViolationTier::Tier1;
        };
        let tier1 = context
            .config()
            .rule_tier1_threshold(RequireConcurrentReindexRule.id());
        let tier2 = context
            .config()
            .rule_tier2_threshold(RequireConcurrentReindexRule.id());
        if rows >= tier1 {
            ViolationTier::Tier1
        } else if rows >= tier2 {
            ViolationTier::Tier2
        } else {
            ViolationTier::Tier3
        }
    }
}
