//! Transaction-boundary and table-locking rules (`concurrent-inside-transaction`,
//! `alter-type-add-value-in-transaction`, `explicit-lock-table`, and `vacuum-full`).

use crate::_internal::analysis::facts::LockModeFact;
use crate::_internal::analysis::mutations::{
    AlterTypeActionMutation, Mutation, ReindexTargetMutation,
};
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleCapability, RuleContext, TRANSACTION_CAPABILITIES};

pub(crate) struct ConcurrentInsideTransactionRule;

impl Rule for ConcurrentInsideTransactionRule {
    fn id(&self) -> &'static str {
        "concurrent-in-transaction"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "PostgreSQL does not allow concurrent operations (CREATE INDEX CONCURRENTLY, DROP INDEX CONCURRENTLY, REINDEX CONCURRENTLY, DETACH PARTITION CONCURRENTLY) inside a transaction block (BEGIN/COMMIT)."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        TRANSACTION_CAPABILITIES
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateIndex(c) => c.concurrently,
            Mutation::DropIndex(d) => d.concurrently,
            Mutation::Reindex {
                concurrently: true, ..
            }
            | Mutation::Repack {
                concurrently: true, ..
            } => true,
            Mutation::AlterTable(alter) => matches!(
                alter.action,
                crate::_internal::analysis::mutations::AlterTableActionMutation::DetachPartition {
                    mode: crate::_internal::analysis::facts::DetachPartitionMode::Concurrently,
                    ..
                }
            ),
            _ => false,
        }
    }

    /// Flags operations that PostgreSQL forbids inside an explicit `BEGIN ... COMMIT` transaction block
    /// (such as `CREATE/DROP INDEX CONCURRENTLY`, `REINDEX CONCURRENTLY`, `VACUUM`, `DETACH PARTITION CONCURRENTLY`,
    /// `CREATE/DROP DATABASE`, and `ALTER SYSTEM`).
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mut violations = Vec::new();

        if context.state().in_transaction() || context.result().is_concurrent_transaction_conflict()
        {
            match context.mutation() {
                Mutation::CreateIndex(c) if c.concurrently => {
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Index,
                        object_name: c.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!("CREATE INDEX CONCURRENTLY on {} inside a transaction block", c.table),
                        recipe: "Move CONCURRENTLY index creation outside of explicit transaction blocks.",
                        dedup_key: Some(format!("{}_{}", self.id(), c.id)),
                                    sql: None,

                    });
                }
                Mutation::DropIndex(d) if d.concurrently => {
                    for id in &d.ids {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),

                            object_kind: ObjectKind::Index,
                            object_name: id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "DROP INDEX CONCURRENTLY on {} inside a transaction block",
                                id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,

                        });
                    }
                }
                Mutation::Repack {
                    table_id,
                    concurrently: true,
                    ..
                } => {
                    let obj = table_id
                        .as_ref()
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "<all tables>".to_string());
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: obj.clone(),
                        tier: self.default_tier(),
                        reason: format!(
                            "REPACK (CONCURRENTLY) on {} inside a transaction block",
                            obj
                        ),
                        recipe: "Move REPACK (CONCURRENTLY) outside of explicit transaction blocks (PostgreSQL SQLSTATE 25001). Note: REPACK (CONCURRENTLY) still takes a brief ACCESS EXCLUSIVE lock for the final relation swap and does not preserve old MVCC snapshots.",
                        dedup_key: Some(format!("{}_repack_{}", self.id(), obj)),
                        sql: None,
                    });
                }
                Mutation::Reindex { target, concurrently: true }
                    // REINDEX SYSTEM does not support CONCURRENTLY at all, so it
                    // can never appear here as a valid concurrent form; skip it.
                    if !matches!(target, Some(ReindexTargetMutation::System(_))) =>
                {
                    let target_name = target
                        .as_ref()
                        .map(ReindexTargetMutation::object_name)
                        .unwrap_or_else(|| "unknown".to_string());
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: match target {
                            Some(
                                ReindexTargetMutation::Database(_) | ReindexTargetMutation::System(_),
                            ) => ObjectKind::Database,
                            Some(ReindexTargetMutation::Schema(_)) => ObjectKind::Schema,
                            Some(ReindexTargetMutation::Table(_)) => ObjectKind::Table,
                            _ => ObjectKind::Index,
                        },
                        object_name: target_name.clone(),
                        tier: self.default_tier(),
                        reason: format!(
                            "REINDEX CONCURRENTLY on {target_name} inside a transaction block"
                        ),
                        recipe: self.recipe(),
                        dedup_key: Some(format!("{}_{}", self.id(), target_name)),
                        sql: None,

                    });
                }
                Mutation::AlterTable(alter) => {
                    if let crate::_internal::analysis::mutations::AlterTableActionMutation::DetachPartition {
                        child,
                        mode: crate::_internal::analysis::facts::DetachPartitionMode::Concurrently,
                    } = &alter.action
                    {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: alter.id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "ALTER TABLE {} DETACH PARTITION {} CONCURRENTLY inside a transaction block",
                                alter.id, child
                            ),
                            recipe: "Move DETACH PARTITION CONCURRENTLY outside of explicit transaction blocks.",
                            dedup_key: Some(format!("{}_{}_{}", self.id(), alter.id, child)),
                            sql: None,
                        });
                    }
                }
                _ => {}
            }
        }

        violations
    }
}

pub(crate) struct AlterTypeAddValueRule;

impl Rule for AlterTypeAddValueRule {
    fn id(&self) -> &'static str {
        "alter-type-add-value-txn"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }
    fn recipe(&self) -> &'static str {
        "Commit before later statements use the new enum value, or put the dependent work in a later migration."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        TRANSACTION_CAPABILITIES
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
            Mutation::AlterType(alter)
                if matches!(alter.action, AlterTypeActionMutation::AddValue { .. })
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.state().in_transaction()
            && let Mutation::AlterType(alter) = context.mutation()
            && matches!(alter.action, AlterTypeActionMutation::AddValue { .. })
        {
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),

                object_kind: ObjectKind::Type,
                object_name: alter.id.to_string(),
                tier: self.default_tier(),
                reason: format!(
                    "ALTER TYPE {} ADD VALUE is inside a transaction; PostgreSQL does not allow the new value to be used until commit",
                    alter.id
                ),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            }];
        }
        vec![]
    }
}

pub(crate) struct VacuumFullRule;

pub(crate) struct LockTableRule;

impl Rule for LockTableRule {
    fn id(&self) -> &'static str {
        "table-lock"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Use the weakest lock mode that preserves correctness, set lock_timeout, and prefer NOWAIT when the migration can retry safely."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::LockTable(_))
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let Mutation::LockTable(lock) = context.mutation() else {
            return Vec::new();
        };
        let tier = match lock.mode {
            LockModeFact::AccessExclusive => ViolationTier::Tier1,
            LockModeFact::Exclusive | LockModeFact::ShareRowExclusive | LockModeFact::Share => {
                self.default_tier()
            }
            _ => return Vec::new(),
        };
        let mode = lock.mode.sql_name();
        lock.targets
            .iter()
            .map(|target| Violation {
                source_range: None,
                rule_id: self.id(),

                object_kind: ObjectKind::Table,
                object_name: target.id.to_string(),
                tier: tier.clone(),
                reason: format!(
                    "LOCK TABLE {} uses {}{}",
                    target.id,
                    mode,
                    if lock.nowait { " with NOWAIT" } else { "" }
                ),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            })
            .collect()
    }
}

impl Rule for VacuumFullRule {
    fn id(&self) -> &'static str {
        "vacuum-full"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "VACUUM FULL rewrites the entire table. Run this manually outside of migration pipelines."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        &[]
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
            Mutation::Vacuum { is_full: true, .. }
                | Mutation::Cluster(_)
                | Mutation::Repack {
                    concurrently: false,
                    ..
                }
        )
    }

    /// Flags `VACUUM FULL` and `CLUSTER` statements that rewrite tables under `ACCESS EXCLUSIVE` lock.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return vec![];
        }
        let rewrite_target: Option<(
            &Option<crate::_internal::ast::identifiers::ObjectId>,
            &str,
            &'static str,
        )> = match context.mutation() {
            Mutation::Vacuum {
                is_full: true,
                table_id,
                ..
            } => Some((
                table_id,
                "VACUUM FULL rewrites the entire table",
                self.recipe(),
            )),
            Mutation::Cluster(c) => Some((
                &c.table,
                "CLUSTER rewrites the entire table under an ACCESS EXCLUSIVE lock",
                "CLUSTER rewrites the entire table while holding an ACCESS EXCLUSIVE lock. Run online reorganization tools (such as pg_repack) outside migration pipelines.",
            )),
            Mutation::Repack {
                concurrently: false,
                table_id,
                ..
            } => Some((
                table_id,
                "REPACK rewrites the entire table under an ACCESS EXCLUSIVE lock",
                "REPACK without CONCURRENTLY rewrites the entire table while holding an ACCESS EXCLUSIVE lock. Use REPACK (CONCURRENTLY) outside a transaction block on PostgreSQL 19+ (note: final swap still takes a brief ACCESS EXCLUSIVE lock).",
            )),
            _ => None,
        };
        if let Some((table_id, reason_str, recipe_str)) = rewrite_target {
            let object_name = table_id
                .as_ref()
                .map(|id| id.to_string())
                .unwrap_or_else(|| "<all tables>".to_string());
            let tier = match (
                table_id.as_ref(),
                table_id
                    .as_ref()
                    .and_then(|id| context.pre_state().relations.get(id)),
            ) {
                (Some(id), Some(rel)) => {
                    let effective_rows = if rel.partition_type.is_some() {
                        let descendants = context.state().local.graph.partition_descendants(id);
                        if descendants.is_empty() {
                            None
                        } else {
                            let mut max_rows: Option<u64> = rel.estimated_rows;
                            let mut all_known = rel.estimated_rows.is_some();
                            for child in &descendants {
                                match context
                                    .pre_state()
                                    .relations
                                    .get(child)
                                    .and_then(|r| r.estimated_rows)
                                {
                                    Some(r) => {
                                        max_rows = Some(max_rows.map_or(r, |m| m.max(r)));
                                    }
                                    None => {
                                        all_known = false;
                                        break;
                                    }
                                }
                            }
                            if all_known { max_rows } else { None }
                        }
                    } else {
                        rel.estimated_rows
                    };
                    if let Some(rows) = effective_rows {
                        let tier1 = context.config().rule_tier1_threshold(self.id());
                        let tier2 = context.config().rule_tier2_threshold(self.id());
                        if rows >= tier1 {
                            ViolationTier::Tier1
                        } else if rows >= tier2 {
                            ViolationTier::Tier2
                        } else {
                            ViolationTier::Tier3
                        }
                    } else {
                        ViolationTier::Tier1
                    }
                }
                _ => ViolationTier::Tier1,
            };
            let mut reason = reason_str.to_string();
            if !context.state().baseline_is_available()
                && table_id
                    .as_ref()
                    .is_some_and(|id| !context.pre_state().relations.contains_key(id))
            {
                reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
            }
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),

                object_kind: ObjectKind::Table,
                object_name,
                tier,
                reason,
                recipe: recipe_str,
                dedup_key: None,
                sql: None,
            }];
        }
        vec![]
    }
}
