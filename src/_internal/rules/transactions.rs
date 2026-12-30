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
            | Mutation::Reindex {
                target:
                    Some(
                        ReindexTargetMutation::Database(_)
                        | ReindexTargetMutation::Schema(_)
                        | ReindexTargetMutation::System(_),
                    ),
                ..
            }
            | Mutation::Repack {
                concurrently: true, ..
            }
            | Mutation::CreateDatabase(_)
            | Mutation::DropDatabase(_)
            | Mutation::CreateTablespace(_)
            | Mutation::DropTablespace(_)
            | Mutation::AlterSystem(_)
            | Mutation::Vacuum { .. } => true,
            Mutation::AlterDatabase(ad) => matches!(
                ad.action,
                crate::_internal::analysis::facts::AlterDatabaseAction::TablespaceChange { .. }
            ),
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
                Mutation::Reindex {
                    target:
                        Some(
                            target_ref @ (ReindexTargetMutation::Database(_)
                            | ReindexTargetMutation::Schema(_)
                            | ReindexTargetMutation::System(_)),
                        ),
                    concurrently: false,
                } => {
                    let target_name = target_ref.object_name();
                    let (form, object_kind) = match target_ref {
                        ReindexTargetMutation::Database(_) => ("REINDEX DATABASE", ObjectKind::Database),
                        ReindexTargetMutation::Schema(_) => ("REINDEX SCHEMA", ObjectKind::Schema),
                        ReindexTargetMutation::System(_) => ("REINDEX SYSTEM", ObjectKind::Database),
                        _ => unreachable!(),
                    };
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind,
                        object_name: target_name.clone(),
                        tier: self.default_tier(),
                        reason: format!(
                            "{form} on {target_name} cannot run inside a transaction block (SQLSTATE 25001)"
                        ),
                        recipe: "Move REINDEX DATABASE, REINDEX SCHEMA, and REINDEX SYSTEM outside of explicit transaction blocks.",
                        dedup_key: Some(format!("{}_{}_{}", self.id(), form, target_name)),
                        sql: None,
                    });
                }
                Mutation::CreateDatabase(cd) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Database,
                        object_name: cd.name.clone(),
                        tier: self.default_tier(),
                        reason: format!(
                            "CREATE DATABASE {} cannot run inside a transaction block (SQLSTATE 25001)",
                            cd.name
                        ),
                        recipe: "Move CREATE DATABASE outside of explicit transaction blocks.",
                        dedup_key: Some(format!("{}_create_db_{}", self.id(), cd.name)),
                        sql: None,
                    });
                }
                Mutation::DropDatabase(dd) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Database,
                        object_name: dd.id.name.clone(),
                        tier: self.default_tier(),
                        reason: format!(
                            "DROP DATABASE {} cannot run inside a transaction block (SQLSTATE 25001)",
                            dd.id.name
                        ),
                        recipe: "Move DROP DATABASE outside of explicit transaction blocks.",
                        dedup_key: Some(format!("{}_drop_db_{}", self.id(), dd.id.name)),
                        sql: None,
                    });
                }
                Mutation::AlterDatabase(ad)
                    if matches!(
                        ad.action,
                        crate::_internal::analysis::facts::AlterDatabaseAction::TablespaceChange { .. }
                    ) =>
                {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Database,
                        object_name: ad.id.name.clone(),
                        tier: self.default_tier(),
                        reason: format!(
                            "ALTER DATABASE {} SET TABLESPACE cannot run inside a transaction block (SQLSTATE 25001)",
                            ad.id.name
                        ),
                        recipe: "Move ALTER DATABASE ... SET TABLESPACE outside of explicit transaction blocks.",
                        dedup_key: Some(format!("{}_alter_db_ts_{}", self.id(), ad.id.name)),
                        sql: None,
                    });
                }
                Mutation::CreateTablespace(ct) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Database,
                        object_name: ct.name.clone(),
                        tier: self.default_tier(),
                        reason: format!(
                            "CREATE TABLESPACE {} cannot run inside a transaction block (SQLSTATE 25001)",
                            ct.name
                        ),
                        recipe: "Move CREATE TABLESPACE outside of explicit transaction blocks.",
                        dedup_key: Some(format!("{}_create_ts_{}", self.id(), ct.name)),
                        sql: None,
                    });
                }
                Mutation::DropTablespace(dt) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Database,
                        object_name: dt.name.clone(),
                        tier: self.default_tier(),
                        reason: format!(
                            "DROP TABLESPACE {} cannot run inside a transaction block (SQLSTATE 25001)",
                            dt.name
                        ),
                        recipe: "Move DROP TABLESPACE outside of explicit transaction blocks.",
                        dedup_key: Some(format!("{}_drop_ts_{}", self.id(), dt.name)),
                        sql: None,
                    });
                }
                Mutation::AlterSystem(_) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Database,
                        object_name: "postgresql.auto.conf".to_string(),
                        tier: self.default_tier(),
                        reason: "ALTER SYSTEM cannot run inside a transaction block (SQLSTATE 25001)"
                            .to_string(),
                        recipe: "Move ALTER SYSTEM outside of explicit transaction blocks.",
                        dedup_key: Some(format!("{}_alter_system", self.id())),
                        sql: None,
                    });
                }
                Mutation::Vacuum { table_id, is_full, .. } => {
                    let obj = table_id
                        .as_ref()
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "<all tables>".to_string());
                    let label = if *is_full { "VACUUM FULL" } else { "VACUUM" };
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: obj.clone(),
                        tier: self.default_tier(),
                        reason: format!(
                            "{label} on {obj} cannot run inside a transaction block (SQLSTATE 25001)"
                        ),
                        recipe: "Move VACUUM outside of explicit transaction blocks.",
                        dedup_key: Some(format!("{}_vacuum_{}", self.id(), obj)),
                        sql: None,
                    });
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
        if context.result().is_noop() {
            return vec![];
        }
        if context.state().in_transaction()
            && let Mutation::AlterType(alter) = context.mutation()
            && let AlterTypeActionMutation::AddValue {
                new_value,
                neighbor,
                ..
            } = &alter.action
        {
            let order_note = if neighbor.is_none() {
                " (omitting BEFORE/AFTER appends to the end of the enum ordering)"
            } else {
                ""
            };
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),

                object_kind: ObjectKind::Type,
                object_name: alter.id.to_string(),
                tier: self.default_tier(),
                reason: format!(
                    "ALTER TYPE {} ADD VALUE '{}' is inside a transaction; PostgreSQL does not allow the new value to be used until commit (SQLSTATE 55P04){}",
                    alter.id, new_value, order_note
                ),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            }];
        }
        vec![]
    }
}

pub(crate) struct BanAddEnumValueRule;

impl Rule for BanAddEnumValueRule {
    fn id(&self) -> &'static str {
        "ban-add-enum-value"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Prefer lookup tables or TEXT with CHECK constraints over PostgreSQL enums; if an enum must be extended, deploy decoders that handle the new value first and specify BEFORE/AFTER explicitly."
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
        if context.result().is_noop() || context.result().is_conflict() {
            return vec![];
        }
        if let Mutation::AlterType(alter) = context.mutation()
            && let AlterTypeActionMutation::AddValue {
                new_value,
                neighbor,
                ..
            } = &alter.action
        {
            let order_note = if neighbor.is_none() {
                " without explicit BEFORE/AFTER positioning"
            } else {
                ""
            };
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Type,
                object_name: alter.id.to_string(),
                tier: self.default_tier(),
                reason: format!(
                    "ALTER TYPE {} ADD VALUE '{}'{} extends a PostgreSQL enum irreversibly and can break strict N-1 application decoders",
                    alter.id, new_value, order_note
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
            } => {
                let is_partitioned = table_id.as_ref().is_some_and(|id| {
                    context
                        .pre_state()
                        .relations
                        .get(id)
                        .is_some_and(|r| r.partition_type.is_some())
                });
                let recipe = if table_id.is_none() || is_partitioned {
                    "REPACK without CONCURRENTLY rewrites tables under an ACCESS EXCLUSIVE lock, and PostgreSQL 19+ forbids REPACK (CONCURRENTLY) on partitioned tables or without a table target. Run REPACK (CONCURRENTLY) individually on each concrete leaf table outside a transaction block."
                } else {
                    "REPACK without CONCURRENTLY rewrites the entire table while holding an ACCESS EXCLUSIVE lock. Use REPACK (CONCURRENTLY) outside a transaction block on PostgreSQL 19+ (note: final swap still takes a brief ACCESS EXCLUSIVE lock)."
                };
                Some((
                    table_id,
                    "REPACK rewrites the entire table under an ACCESS EXCLUSIVE lock",
                    recipe,
                ))
            }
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
                            let mut total_rows: u64 = 0;
                            let mut all_known = true;
                            let mut saw_leaf = false;
                            for child in &descendants {
                                let Some(child_rel) = context.pre_state().relations.get(child)
                                else {
                                    all_known = false;
                                    break;
                                };
                                if child_rel.partition_type.is_some() {
                                    continue;
                                }
                                saw_leaf = true;
                                match child_rel.estimated_rows {
                                    Some(r) => {
                                        total_rows = total_rows.saturating_add(r);
                                    }
                                    None => {
                                        all_known = false;
                                        break;
                                    }
                                }
                            }
                            if all_known && saw_leaf {
                                Some(total_rows)
                            } else {
                                None
                            }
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

pub(crate) struct MultiTableDdlInTransactionRule;

impl MultiTableDdlInTransactionRule {
    fn current_ddl_targets(
        mutation: &Mutation,
        pre_state: &crate::_internal::analysis::state::PreState,
    ) -> Option<(
        crate::_internal::ast::identifiers::ObjectId,
        std::collections::HashSet<crate::_internal::ast::identifiers::ObjectId>,
    )> {
        use crate::_internal::analysis::mutations::AlterTableActionMutation;
        match mutation {
            Mutation::AlterTable(alter) => {
                if !crate::_internal::analysis::state::AnalysisState::alter_table_action_takes_strong_lock(&alter.action) {
                    return None;
                }
                let mut own = std::collections::HashSet::from([alter.id.clone()]);
                match &alter.action {
                    AlterTableActionMutation::AddForeignKey { to_table, .. } => {
                        own.insert(to_table.clone());
                    }
                    AlterTableActionMutation::DropConstraint { name, .. } => {
                        if let Some(parent) = pre_state
                            .foreign_key_targets
                            .get(&(alter.id.clone(), name.clone()))
                        {
                            own.insert(parent.clone());
                        }
                    }
                    AlterTableActionMutation::AttachPartition { child, .. }
                    | AlterTableActionMutation::DetachPartition { child, .. } => {
                        own.insert(child.clone());
                    }
                    AlterTableActionMutation::MergePartitions { sources, target } => {
                        own.extend(sources.iter().cloned());
                        own.insert(target.clone());
                    }
                    AlterTableActionMutation::SplitPartition { source, targets } => {
                        own.insert(source.clone());
                        own.extend(targets.iter().map(|t| t.id.clone()));
                    }
                    _ => {}
                }
                Some((alter.id.clone(), own))
            }
            Mutation::DropTable(drop) => {
                let first = drop.ids.first()?.clone();
                let own = drop.ids.iter().cloned().collect();
                Some((first, own))
            }
            Mutation::Truncate(trunc) => {
                let first = trunc.targets.first()?.id.clone();
                let own = trunc.targets.iter().map(|t| t.id.clone()).collect();
                Some((first, own))
            }
            Mutation::CreateIndex(create) if !create.concurrently => {
                let own = std::collections::HashSet::from([create.table.clone()]);
                Some((create.table.clone(), own))
            }
            Mutation::Cluster(cluster) => {
                let table = cluster.table.as_ref()?.clone();
                let own = std::collections::HashSet::from([table.clone()]);
                Some((table, own))
            }
            Mutation::Rename(rename) => {
                let own =
                    std::collections::HashSet::from([rename.old_id.clone(), rename.new_id.clone()]);
                Some((rename.old_id.clone(), own))
            }
            Mutation::Vacuum {
                table_id: Some(id),
                is_full: true,
                ..
            }
            | Mutation::Repack {
                table_id: Some(id),
                concurrently: false,
                ..
            } => {
                let own = std::collections::HashSet::from([id.clone()]);
                Some((id.clone(), own))
            }
            _ => None,
        }
    }
}

impl Rule for MultiTableDdlInTransactionRule {
    fn id(&self) -> &'static str {
        "multi-table-ddl-in-transaction"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Split DDL statements targeting different existing tables into separate transactions to minimize lock-ordering deadlock risk (SQLSTATE 40P01) and lock queue amplification."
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
            Mutation::AlterTable(_)
                | Mutation::DropTable(_)
                | Mutation::Truncate(_)
                | Mutation::CreateIndex(_)
                | Mutation::Cluster(_)
                | Mutation::Rename(_)
                | Mutation::Vacuum { is_full: true, .. }
                | Mutation::Repack {
                    concurrently: false,
                    ..
                }
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let state = context.state();
        if !state.in_transaction() || context.result().is_conflict() || context.result().is_noop() {
            return Vec::new();
        }
        let pre_state = context.pre_state();
        let Some((primary_table, own_targets)) =
            Self::current_ddl_targets(context.mutation(), pre_state)
        else {
            return Vec::new();
        };
        let primary_is_temp_or_new = primary_table.schema == "pg_temp"
            || pre_state.relations.get(&primary_table).is_some_and(|r| {
                r.persistence == crate::_internal::model::relation::Persistence::Temporary
                    || r.generation > 0
            });
        if primary_is_temp_or_new {
            return Vec::new();
        }

        let mut other_locked_table: Option<crate::_internal::ast::identifiers::ObjectId> = None;
        let mut renamed_to_current: std::collections::HashMap<
            crate::_internal::ast::identifiers::ObjectId,
            crate::_internal::ast::identifiers::ObjectId,
        > = std::collections::HashMap::new();
        for frame in state.local.transactions.iter().rev() {
            for change in frame.undo_log.iter().rev() {
                match change {
                    crate::_internal::analysis::transaction::StateChange::RelationRename {
                        old_id,
                        new_id,
                        ..
                    } => {
                        let resolved = renamed_to_current
                            .get(new_id)
                            .cloned()
                            .unwrap_or_else(|| new_id.clone());
                        renamed_to_current.insert(old_id.clone(), resolved);
                    }
                    crate::_internal::analysis::transaction::StateChange::TransactionTableActivity {
                        id,
                        is_dml: false,
                        lock_mode: Some(_),
                        is_temp_or_new: false,
                    } => {
                        let current_id = renamed_to_current
                            .get(id)
                            .cloned()
                            .unwrap_or_else(|| id.clone());
                        if !own_targets.contains(&current_id) {
                            other_locked_table = Some(current_id);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if other_locked_table.is_some() {
                break;
            }
        }

        let Some(other_table) = other_locked_table else {
            return Vec::new();
        };

        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: primary_table.to_string(),
            tier: self.default_tier(),
            reason: format!(
                "Transaction acquires strong DDL locks on multiple existing tables ({} and {}), increasing lock-ordering deadlock risk",
                other_table, primary_table
            ),
            recipe: self.recipe(),
            dedup_key: Some(format!(
                "{}_{}_{}",
                self.id(),
                primary_table,
                state.local.transactions.len()
            )),
            sql: None,
        }]
    }
}
