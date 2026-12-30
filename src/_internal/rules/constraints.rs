//! Rule `blocking-constraint`: flags `ADD CONSTRAINT` (`FOREIGN KEY`, `CHECK`, `UNIQUE`, `PRIMARY KEY`, `EXCLUDE`)
//! and `SET NOT NULL` operations that scan existing rows while holding an `ACCESS EXCLUSIVE` or `SHARE ROW EXCLUSIVE` lock.

use crate::_internal::analysis::facts::{AlterDomainActionFact, DomainConstraintFact};
use crate::_internal::analysis::mutations::{
    AlterDomainMutation, AlterTableActionMutation, Mutation,
};

use crate::_internal::model::constraint::ConstraintKind;
use crate::_internal::model::relation::Persistence;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleCapability, RuleContext};

pub(crate) struct BlockingConstraintRule;

const CHECK_CONSTRAINT_RECIPE: &str = "Add the CHECK constraint as NOT VALID first, then VALIDATE it in a separate transaction to avoid scanning the table under a strong lock.";
const FOREIGN_KEY_CONSTRAINT_RECIPE: &str = "Add the FOREIGN KEY constraint as NOT VALID first, then VALIDATE it in a separate transaction to avoid scanning the referencing table under a strong lock.";
const VALIDATE_CONSTRAINT_RECIPE: &str = "VALIDATE CONSTRAINT scans every row. Run it during a low-traffic window with a bounded `lock_timeout`; an interrupted validation can be resumed.";

impl Rule for BlockingConstraintRule {
    fn id(&self) -> &'static str {
        "blocking-constraint"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Add constraints as NOT VALID first, then VALIDATE them in a separate transaction to avoid a long scan under a strong lock."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        const CAPABILITIES: &[RuleCapability] = &[
            RuleCapability::BaselineRelations,
            RuleCapability::RowStatistics,
            RuleCapability::TransactionState,
        ];
        CAPABILITIES
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        matches!(
            transition.mutation(),
            Mutation::AlterTable(alter)
                if !matches!(alter.action, AlterTableActionMutation::SetAccessMethod { .. })
        ) && self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::AlterDomain(_) => true,
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                AlterTableActionMutation::AddCheckConstraint {
                    not_valid: false,
                    not_enforced: false,
                    ..
                } | AlterTableActionMutation::AddForeignKey {
                    not_valid: false,
                    not_enforced: false,
                    ..
                } | AlterTableActionMutation::SetNotNull { .. }
                    | AlterTableActionMutation::AddNotNullConstraint {
                        not_valid: false,
                        ..
                    }
                    | AlterTableActionMutation::AddUniqueConstraint {
                        using_index: None,
                        ..
                    }
                    | AlterTableActionMutation::AddPrimaryKeyConstraint { .. }
                    | AlterTableActionMutation::AddExcludeConstraint { .. }
                    | AlterTableActionMutation::SetAccessMethod { .. }
                    | AlterTableActionMutation::SetTablespace { .. }
                    | AlterTableActionMutation::SetPersistence { .. }
                    | AlterTableActionMutation::SetGeneratedExpression { .. }
                    | AlterTableActionMutation::ValidateConstraint { .. }
                    | AlterTableActionMutation::AddColumn {
                        not_null: true,
                        generation:
                            crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual,
                        ..
                    }
                    | AlterTableActionMutation::AlterConstraint {
                        enforced: Some(true),
                        ..
                    }
            ),
            _ => false,
        }
    }

    /// Evaluates `ALTER TABLE` and `ALTER DOMAIN` constraint additions and `SET NOT NULL` transitions,
    /// recommending `NOT VALID` + `VALIDATE CONSTRAINT` or `USING INDEX` on pre-built unique indexes.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mut violations = Vec::new();

        if let Mutation::AlterDomain(alter) = context.mutation() {
            return self.evaluate_domain(context, alter);
        }

        if let Mutation::AlterTable(alter) = context.mutation() {
            let baseline_available = context.state().baseline_is_available();
            let (is_temp, mut is_stale, mut baseline_missing, _child_rows) =
                match context.pre_state().relations.get(&alter.id) {
                    Some(rel) => {
                        // Only cache-backed relations have meaningful statistics age.
                        let stale =
                            rel.is_stale() && context.state().baseline_relation_is_known(&alter.id);
                        (
                            rel.persistence == Persistence::Temporary,
                            stale,
                            false,
                            context
                                .state()
                                .effective_estimated_rows(&alter.id, rel)
                                .unwrap_or(context.config().default_rows),
                        )
                    }
                    None => (
                        false,
                        context.state().baseline_covers_object(&alter.id),
                        !baseline_available,
                        context.config().default_rows,
                    ),
                };

            // Temporary-table locks do not block other sessions.
            if is_temp {
                return violations;
            }

            let action_is_relevant = matches!(
                &alter.action,
                AlterTableActionMutation::AddCheckConstraint {
                    not_valid: false,
                    not_enforced: false,
                    ..
                } | AlterTableActionMutation::AddForeignKey {
                    not_valid: false,
                    not_enforced: false,
                    ..
                } | AlterTableActionMutation::SetNotNull { .. }
                    | AlterTableActionMutation::AddNotNullConstraint {
                        not_valid: false,
                        ..
                    }
                    | AlterTableActionMutation::AddUniqueConstraint {
                        using_index: None,
                        ..
                    }
                    | AlterTableActionMutation::AddPrimaryKeyConstraint { .. }
                    | AlterTableActionMutation::AddExcludeConstraint { .. }
                    | AlterTableActionMutation::SetAccessMethod { .. }
                    | AlterTableActionMutation::SetTablespace { .. }
                    | AlterTableActionMutation::SetPersistence { .. }
                    | AlterTableActionMutation::SetGeneratedExpression { .. }
                    | AlterTableActionMutation::ValidateConstraint { .. }
                    | AlterTableActionMutation::AddColumn {
                        not_null: true,
                        generation:
                            crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual,
                        ..
                    }
                    | AlterTableActionMutation::AlterConstraint {
                        enforced: Some(true),
                        ..
                    }
            );
            let known_rel_conflict = context.result().is_conflict()
                && (context.pre_state().relations.contains_key(&alter.id)
                    || context.state().relation_is_present(&alter.id));
            if !action_is_relevant || context.result().is_noop() || known_rel_conflict {
                return violations;
            }
            if let AlterTableActionMutation::SetGeneratedExpression { column, .. } = &alter.action
                && let Some(rel) = context.pre_state().relations.get(&alter.id)
                && rel.generated_columns.get(column).is_some_and(|g| {
                    g.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual
                })
                && rel.get_column(column).is_none_or(|c| c.is_nullable)
            {
                return violations;
            }
            if let AlterTableActionMutation::SetTablespace { tablespace } = &alter.action {
                let is_partitioned = context
                    .pre_state()
                    .relations
                    .get(&alter.id)
                    .is_some_and(|r| r.partition_type.is_some());
                let default_ts = context
                    .state()
                    .database_default_tablespace
                    .as_deref()
                    .unwrap_or("pg_default");
                let same_ts = context
                    .pre_state()
                    .relations
                    .get(&alter.id)
                    .is_some_and(|r| r.tablespace.as_deref().unwrap_or(default_ts) == tablespace);
                if is_partitioned || same_ts {
                    return violations;
                }
            }

            let fk_parent_table: Option<crate::_internal::ast::identifiers::ObjectId> = match &alter
                .action
            {
                AlterTableActionMutation::AddForeignKey { to_table, .. } => Some(to_table.clone()),
                AlterTableActionMutation::AlterConstraint {
                    name: Some(cname),
                    enforced: Some(true),
                    ..
                } => context.state().local.graph.edges().iter().find_map(|edge| {
                    if edge.dependent == alter.id
                        && let crate::_internal::analysis::graph::DependencyKind::ForeignKey {
                            constraint_name: Some(ecname),
                            ..
                        } = &edge.kind
                        && ecname == cname
                    {
                        Some(edge.referenced.clone())
                    } else {
                        None
                    }
                }),
                _ => None,
            };
            let max_locked_rows = if let Some(to_table) = fk_parent_table.as_ref() {
                // Foreign keys can lock both sides; classify by the larger table.
                let parent_rows = match context.pre_state().relations.get(to_table) {
                    Some(parent_rel) => {
                        if parent_rel.is_stale()
                            && context.state().baseline_relation_is_known(to_table)
                        {
                            is_stale = true;
                        }
                        context
                            .state()
                            .effective_estimated_rows(to_table, parent_rel)
                            .unwrap_or(context.config().default_rows)
                    }
                    None => {
                        if baseline_available {
                            is_stale = true;
                        } else {
                            baseline_missing = true;
                        }
                        context.config().default_rows
                    }
                };
                let child_eff = context
                    .pre_state()
                    .relations
                    .get(&alter.id)
                    .and_then(|r| context.state().effective_estimated_rows(&alter.id, r));
                let child_known_empty = child_eff == Some(0);
                let effective_child_rows = child_eff.unwrap_or(context.config().default_rows);
                if child_known_empty {
                    0
                } else {
                    std::cmp::max(effective_child_rows, parent_rows)
                }
            } else {
                context
                    .pre_state()
                    .relations
                    .get(&alter.id)
                    .and_then(|r| context.state().effective_estimated_rows(&alter.id, r))
                    .unwrap_or(context.config().default_rows)
            };

            let tier1_threshold = context.config().rule_tier1_threshold(self.id());
            let tier2_threshold = context.config().rule_tier2_threshold(self.id());

            // Check if either table is partitioned (partitioned tables have higher lock costs)
            let is_partitioned =
                if let AlterTableActionMutation::AddForeignKey { to_table, .. } = &alter.action {
                    let child_partitioned = context
                        .pre_state()
                        .relations
                        .get(&alter.id)
                        .is_some_and(|rel| rel.partition_type.is_some());
                    let parent_partitioned = context
                        .pre_state()
                        .relations
                        .get(to_table)
                        .is_some_and(|rel| rel.partition_type.is_some());
                    child_partitioned || parent_partitioned
                } else {
                    false
                };

            // Partitioned tables escalate lock severity: use 50% of threshold (floor at 1)
            let (adjusted_tier1, adjusted_tier2) = if is_partitioned {
                (
                    std::cmp::max(1, tier1_threshold / 2),
                    std::cmp::max(1, tier2_threshold / 2),
                )
            } else {
                (tier1_threshold, tier2_threshold)
            };

            let tier = if max_locked_rows >= adjusted_tier1 {
                ViolationTier::Tier1
            } else if max_locked_rows >= adjusted_tier2 {
                ViolationTier::Tier2
            } else {
                ViolationTier::Tier3
            };

            // Standalone VALIDATE CONSTRAINT acquires SHARE UPDATE EXCLUSIVE
            // (non-blocking for reads/writes) and is the recommended safe second step
            // after ADD CONSTRAINT ... NOT VALID. Only escalate above SAFE when a
            // compound ALTER TABLE or prior ACCESS EXCLUSIVE lock in the same
            // transaction forces the table scan to run under ACCESS EXCLUSIVE.
            let is_non_escalated_validate = if let AlterTableActionMutation::ValidateConstraint {
                constraint_name,
            } = &alter.action
            {
                let mut related_targets = vec![alter.id.clone()];
                // Validating a partitioned table also acquires SHARE UPDATE EXCLUSIVE on its partitions.
                for desc in context.state().local.graph.partition_descendants(&alter.id) {
                    related_targets.push(desc);
                }
                // For FK validation, prior strong lock on the referenced table also escalates.
                for edge in context.state().local.graph.edges() {
                    if edge.dependent == alter.id
                        && let crate::_internal::analysis::graph::DependencyKind::ForeignKey {
                            constraint_name: Some(name),
                            ..
                        } = &edge.kind
                        && name == constraint_name
                    {
                        related_targets.push(edge.referenced.clone());
                    }
                }
                let escalated = related_targets.iter().any(|t| {
                    context
                        .state()
                        .local
                        .compound_alter_access_exclusive_targets
                        .contains(t)
                        || (context.state().in_transaction()
                            && matches!(
                                crate::_internal::rules::dml::DmlAfterAccessExclusiveLockRule::strongest_prior_lock_on(
                                    context.state(),
                                    t,
                                ),
                                Some(
                                    crate::_internal::analysis::facts::LockModeFact::AccessExclusive
                                        | crate::_internal::analysis::facts::LockModeFact::Exclusive
                                        | crate::_internal::analysis::facts::LockModeFact::ShareRowExclusive
                                        | crate::_internal::analysis::facts::LockModeFact::Share
                                )
                            ))
                });
                !escalated
            } else {
                false
            };

            let is_fast_path_pk_using_index =
                if let AlterTableActionMutation::AddPrimaryKeyConstraint {
                    using_index: Some(idx_id),
                    ..
                } = &alter.action
                {
                    let index_cols = pk_using_index_columns(context, &alter.id, idx_id);
                    !index_cols.is_empty()
                        && index_cols
                            .iter()
                            .all(|column| column_has_not_null_fast_path(context, &alter.id, column))
                } else {
                    false
                };

            // Emit staleness warning if required (and if it's not going to be completely silent)
            if is_stale
                && tier != ViolationTier::Tier3
                && !is_non_escalated_validate
                && !is_fast_path_pk_using_index
            {
                let key = format!("{}_stale_{}", self.id(), alter.id);
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Table,
                    object_name: alter.id.to_string(),
                    tier: ViolationTier::Tier2,
                    reason:
                        "Table statistics are offline/stale. Lock evaluations may be inaccurate."
                            .to_string(),
                    recipe:
                        "Run ANALYZE to ensure accurate row estimates before structural changes.",
                    dedup_key: Some(key),
                    sql: None,
                });
            }

            // Short-circuit if the locked tables are small enough to be safe
            if tier == ViolationTier::Tier3 {
                return violations;
            }

            match &alter.action {
                AlterTableActionMutation::AddCheckConstraint {
                    constraint_name,
                    not_valid: false,
                    ..
                } => {
                    let name_str = constraint_name.as_deref().unwrap_or("unnamed");
                    let mut reason = format!(
                        "Synchronous CHECK constraint '{}' addition on {} scans the table",
                        name_str, alter.id
                    );
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }

                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe: CHECK_CONSTRAINT_RECIPE,
                        dedup_key: None,
                        sql: None,
                    });
                }
                AlterTableActionMutation::AddForeignKey {
                    constraint_name,
                    not_valid: false,
                    to_table,
                    ..
                } => {
                    let name_str = constraint_name.as_deref().unwrap_or("unnamed");

                    let mut reason = format!(
                        "Synchronous FOREIGN KEY constraint '{}' addition on {} scans the referencing table (the referenced table {} is verified via index)",
                        name_str, alter.id, to_table
                    );
                    if is_partitioned {
                        reason.push_str(" [partitioned tables escalate lock severity]");
                    }
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }

                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe: FOREIGN_KEY_CONSTRAINT_RECIPE,
                        dedup_key: None,
                        sql: None,
                    });
                }
                AlterTableActionMutation::SetNotNull { column }
                | AlterTableActionMutation::AddNotNullConstraint {
                    column,
                    not_valid: false,
                    ..
                } => {
                    let has_unvalidated_not_null = context.pre_state().constraints.iter().any(
                        |((table_id, cname), constraint)| {
                            table_id == &alter.id
                                && constraint.kind == ConstraintKind::NotNull
                                && !constraint.validated
                                && context.state().local.graph.edges().iter().any(|edge| {
                                    context.state().local.graph.resolve_rename(&edge.dependent)
                                        == &alter.id
                                        && matches!(
                                            &edge.kind,
                                            crate::_internal::analysis::graph::DependencyKind::ConstraintOnRelation {
                                                constraint_name,
                                                columns,
                                                ..
                                            } if constraint_name == cname
                                                && columns.iter().any(|c| c == column)
                                        )
                                })
                        },
                    );
                    let has_fast_path = (!has_unvalidated_not_null
                        && context
                            .pre_state()
                            .relations
                            .get(&alter.id)
                            .map(|r| {
                                r.get_column(column)
                                    .map(|c| !c.is_nullable)
                                    .unwrap_or(false)
                            })
                            .unwrap_or(false))
                        || context.pre_state().constraints.iter().any(
                            |((table_id, _), constraint)| {
                                table_id == &alter.id
                                    && constraint.kind == ConstraintKind::Check
                                    && constraint.validated
                                    && constraint.definition.as_deref().is_some_and(|definition| {
                                        check_definition_proves_not_null(definition, column)
                                    })
                            },
                        );

                    if !has_fast_path {
                        let mut reason =
                            format!("Synchronous SET NOT NULL on {}.{}", alter.id, column);
                        if baseline_missing {
                            reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                        }
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: alter.id.column_name(column),
                            tier,
                            reason,
                            recipe: "Add CHECK constraint NOT VALID, then VALIDATE separately.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
                AlterTableActionMutation::AddUniqueConstraint {
                    using_index: None, ..
                }
                | AlterTableActionMutation::AddPrimaryKeyConstraint {
                    using_index: None, ..
                } => {
                    let mut reason = format!(
                        "Building an index for a UNIQUE or PRIMARY KEY constraint on {}",
                        alter.id
                    );
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }

                    violations.push(Violation { source_range: None,
                        rule_id: "blocking-index-constraint",

                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe: "Build a UNIQUE index CONCURRENTLY first, then add the constraint USING INDEX.",
                        dedup_key: None,
                                    sql: None,

                    });
                }
                AlterTableActionMutation::AddPrimaryKeyConstraint {
                    using_index: Some(idx_id),
                    ..
                } => {
                    let index_cols = pk_using_index_columns(context, &alter.id, idx_id);
                    if index_cols.is_empty() {
                        let mut reason = format!(
                            "ADD PRIMARY KEY USING INDEX {} on {} may promote nullable index columns to NOT NULL under ACCESS EXCLUSIVE (index columns could not be verified)",
                            idx_id, alter.id
                        );
                        if is_stale {
                            reason.push_str(" [WARNING: Based on offline/stale statistics]");
                        } else if baseline_missing {
                            reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                        }
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: alter.id.to_string(),
                            tier: tier.clone(),
                            reason,
                            recipe: "Ensure every indexed column is already NOT NULL (or backed by a validated CHECK (col IS NOT NULL)) before ADD PRIMARY KEY USING INDEX.",
                            dedup_key: None,
                            sql: None,
                        });
                    }

                    for column in &index_cols {
                        if !column_has_not_null_fast_path(context, &alter.id, column) {
                            let mut reason = format!(
                                "ADD PRIMARY KEY USING INDEX {} promotes nullable column {}.{} to NOT NULL under ACCESS EXCLUSIVE, scanning the table",
                                idx_id, alter.id, column
                            );
                            if is_stale {
                                reason.push_str(" [WARNING: Based on offline/stale statistics]");
                            } else if baseline_missing {
                                reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                            }
                            violations.push(Violation {
                                source_range: None,
                                rule_id: self.id(),
                                object_kind: ObjectKind::Table,
                                object_name: alter.id.column_name(column),
                                tier: tier.clone(),
                                reason,
                                recipe: "Add CHECK (col IS NOT NULL) NOT VALID, VALIDATE it, then SET NOT NULL before ADD PRIMARY KEY USING INDEX.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                }
                AlterTableActionMutation::AddExcludeConstraint { .. } => {
                    let mut reason = format!(
                        "Building an index for an EXCLUDE constraint on {}",
                        alter.id
                    );
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }

                    violations.push(Violation { source_range: None,
                        rule_id: "blocking-index-constraint",

                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe: "EXCLUDE constraints cannot be added USING INDEX; add them directly and expect the table to be locked while the supporting index is built.",
                        dedup_key: None,
                                    sql: None,

                    });
                }
                AlterTableActionMutation::ValidateConstraint { constraint_name } => {
                    let validate_tier = if is_non_escalated_validate {
                        ViolationTier::Tier3
                    } else {
                        tier
                    };
                    let mut reason = format!(
                        "Validating constraint '{}' on {} scans the table",
                        constraint_name, alter.id
                    );
                    if is_stale && !is_non_escalated_validate {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing && !is_non_escalated_validate {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }

                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier: validate_tier,
                        reason,
                        recipe: VALIDATE_CONSTRAINT_RECIPE,
                        dedup_key: None,
                        sql: None,
                    });
                }
                AlterTableActionMutation::AddColumn {
                    name,
                    not_null: true,
                    generation:
                        crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual,
                    ..
                } => {
                    let mut reason = format!(
                        "Adding NOT NULL virtual generated column '{}.{}' scans the table under AccessExclusiveLock to verify computed values",
                        alter.id, name
                    );
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }

                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.column_name(name),
                        tier,
                        reason,
                        recipe: "Add the virtual generated column as nullable first, then add a NOT VALID CHECK/NOT NULL constraint and VALIDATE separately.",
                        dedup_key: None,
                        sql: None,
                    });
                }
                AlterTableActionMutation::AlterConstraint {
                    name,
                    enforced: Some(true),
                    ..
                } => {
                    let name_str = name.as_deref().unwrap_or("unnamed");
                    let mut reason = format!(
                        "Changing constraint '{}' on {} to ENFORCED scans the table to validate existing rows",
                        name_str, alter.id
                    );
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }

                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe: "Switching a NOT ENFORCED foreign key to ENFORCED scans and validates all rows under an ACCESS EXCLUSIVE lock; add a new NOT VALID foreign key, VALIDATE CONSTRAINT it separately, and drop the NOT ENFORCED constraint instead.",
                        dedup_key: None,
                        sql: None,
                    });
                }
                AlterTableActionMutation::SetAccessMethod { access_method } => {
                    let existing_rel = context.pre_state().relations.get(&alter.id);
                    let current_am = existing_rel
                        .and_then(|rel| rel.access_method.as_deref())
                        .unwrap_or("heap");
                    let target_am = access_method.as_deref().unwrap_or("heap");
                    let is_partitioned =
                        existing_rel.is_some_and(|rel| rel.partition_type.is_some());
                    if current_am.eq_ignore_ascii_case(target_am) || is_partitioned {
                        return violations;
                    }
                    let mut reason = format!(
                        "Changing access method for {} causes a table rewrite",
                        alter.id
                    );
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }

                    violations.push(Violation {
                        source_range: None,
                        rule_id: "table-rewrite-access-method",
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe: "Changing table access method rewrites the table. Execute during a planned maintenance window.",
                        dedup_key: None,
                        sql: None,
                    });
                }
                AlterTableActionMutation::SetTablespace { tablespace } => {
                    let mut reason = format!(
                        "Moving {} to tablespace {} copies the entire table under an ACCESS EXCLUSIVE lock",
                        alter.id, tablespace
                    );
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }
                    violations.push(Violation {
                        source_range: None,
                        rule_id: "table-rewrite-access-method",
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe: "SET TABLESPACE copies every block of a non-partitioned table while holding an ACCESS EXCLUSIVE lock. Schedule during a maintenance window.",
                        dedup_key: None,
                        sql: None,
                    });
                }
                AlterTableActionMutation::SetPersistence { persistence } => {
                    let mode_str = match persistence {
                        Persistence::Unlogged => "UNLOGGED",
                        _ => "LOGGED",
                    };
                    let mut reason = format!(
                        "ALTER TABLE {} SET {} rewrites the entire table under an ACCESS EXCLUSIVE lock",
                        alter.id, mode_str
                    );
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }
                    violations.push(Violation {
                        source_range: None,
                        rule_id: "table-rewrite-access-method",
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe: "Changing table persistence (SET LOGGED / SET UNLOGGED) rewrites the entire heap under an ACCESS EXCLUSIVE lock. Schedule during a maintenance window.",
                        dedup_key: None,
                        sql: None,
                    });
                }
                AlterTableActionMutation::SetGeneratedExpression { column, .. } => {
                    let is_virtual = context
                        .pre_state()
                        .relations
                        .get(&alter.id)
                        .and_then(|rel| rel.generated_columns.get(column))
                        .is_some_and(|g| {
                            g.kind
                                == crate::_internal::model::relation::GeneratedColumnKind::Virtual
                        });
                    let (rule_id, mut reason, recipe) = if is_virtual {
                        (
                            self.id(),
                            format!(
                                "Changing expression of NOT NULL virtual generated column {}.{} scans the table under an ACCESS EXCLUSIVE lock to verify no NULL values are produced",
                                alter.id, column
                            ),
                            "Drop NOT NULL or schedule during a low-traffic window before updating the expression of a NOT NULL virtual generated column.",
                        )
                    } else {
                        (
                            "table-rewrite-access-method",
                            format!(
                                "Changing stored generated expression on {}.{} rewrites the entire table under an ACCESS EXCLUSIVE lock",
                                alter.id, column
                            ),
                            "Updating the expression of a STORED generated column rewrites the entire table under an ACCESS EXCLUSIVE lock.",
                        )
                    };
                    if is_stale {
                        reason.push_str(" [WARNING: Based on offline/stale statistics]");
                    } else if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }
                    violations.push(Violation {
                        source_range: None,
                        rule_id,
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe,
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

impl BlockingConstraintRule {
    /// Check a domain constraint change against every live relation using the
    /// domain; lock cost is sized by the largest affected table.
    fn evaluate_domain(
        &self,
        context: &RuleContext<'_>,
        alter: &AlterDomainMutation,
    ) -> Vec<Violation> {
        let Some(action) = &alter.action else {
            return Vec::new();
        };
        let Some(not_null) =
            context
                .pre_state()
                .types
                .get(&alter.id)
                .and_then(|state| match &state.kind {
                    crate::_internal::model::types::TypeKind::Domain { not_null, .. } => {
                        Some(*not_null)
                    }
                    _ => None,
                })
        else {
            return Vec::new();
        };
        let action_is_relevant = match action {
            AlterDomainActionFact::AddConstraint(DomainConstraintFact::Check(check)) => {
                !check.not_valid
            }
            AlterDomainActionFact::AddConstraint(DomainConstraintFact::NotNull { .. })
            | AlterDomainActionFact::SetNotNull => !not_null,
            AlterDomainActionFact::ValidateConstraint { .. } => true,
            _ => false,
        };
        if !action_is_relevant || context.result().is_noop() {
            return Vec::new();
        }

        let relations = context.state().relations_using_domain(&alter.id);
        if relations.is_empty() {
            return Vec::new();
        }

        let mut violations = Vec::new();
        let baseline_available = context.state().baseline_is_available();
        let mut is_stale = false;
        let mut baseline_missing = false;
        let mut max_rows = 0;
        let mut has_live_relation = false;
        for relation in relations {
            let (is_temp, stale, missing, rows) =
                match context.pre_state().relations.get(&relation.id) {
                    Some(baseline) => (
                        baseline.persistence == Persistence::Temporary,
                        baseline.is_stale()
                            && context.state().baseline_relation_is_known(&relation.id),
                        false,
                        context
                            .state()
                            .effective_estimated_rows(&relation.id, baseline)
                            .unwrap_or(context.config().default_rows),
                    ),
                    None => (
                        relation.persistence == Persistence::Temporary,
                        baseline_available,
                        !baseline_available,
                        context.config().default_rows,
                    ),
                };
            if is_temp {
                continue;
            }
            has_live_relation = true;
            is_stale |= stale;
            baseline_missing |= missing;
            max_rows = std::cmp::max(max_rows, rows);
        }
        if !has_live_relation {
            return violations;
        }

        let tier1_threshold = context.config().rule_tier1_threshold(self.id());
        let tier2_threshold = context.config().rule_tier2_threshold(self.id());
        let tier = if max_rows >= tier1_threshold {
            ViolationTier::Tier1
        } else if max_rows >= tier2_threshold {
            ViolationTier::Tier2
        } else {
            ViolationTier::Tier3
        };
        if tier == ViolationTier::Tier3 {
            return violations;
        }

        if is_stale {
            violations.push(Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Domain,
                object_name: alter.id.to_string(),
                tier: ViolationTier::Tier2,
                reason:
                    "Relation statistics are offline/stale. Lock evaluations may be inaccurate."
                        .to_string(),
                recipe: "Run ANALYZE to ensure accurate row estimates before structural changes.",
                dedup_key: Some(format!("{}_stale_{}", self.id(), alter.id)),
                sql: None,
            });
        }

        let reason = match action {
            AlterDomainActionFact::AddConstraint(DomainConstraintFact::Check(check)) => {
                let name = check.name.as_deref().unwrap_or("unnamed");
                format!(
                    "Synchronous CHECK constraint '{}' addition on domain {}",
                    name, alter.id
                )
            }
            AlterDomainActionFact::AddConstraint(DomainConstraintFact::NotNull { name }) => {
                let name = name.as_deref().unwrap_or("unnamed");
                format!(
                    "Synchronous NOT NULL constraint '{}' addition on domain {}",
                    name, alter.id
                )
            }
            AlterDomainActionFact::SetNotNull => {
                format!("Synchronous SET NOT NULL on domain {}", alter.id)
            }
            AlterDomainActionFact::ValidateConstraint { name } => {
                format!(
                    "Validating CHECK constraint '{}' on domain {}",
                    name, alter.id
                )
            }
            _ => unreachable!("domain action relevance checked above"),
        };
        let mut reason = reason;
        if is_stale {
            reason.push_str(" [WARNING: Based on offline/stale statistics]");
        } else if baseline_missing {
            reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
        }
        violations.push(Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Domain,
            object_name: alter.id.to_string(),
            tier,
            reason,
            recipe: "Add the constraint as NOT VALID, then VALIDATE it separately during a maintenance window; validation scans every table column that uses the domain.",
            dedup_key: None,
            sql: None,
        });
        violations
    }
}

pub(crate) fn table_has_validated_not_null_check(
    pre_state: &crate::_internal::analysis::state::PreState,
    table_id: &crate::_internal::ast::identifiers::ObjectId,
    column: &str,
) -> bool {
    pre_state
        .constraints
        .iter()
        .any(|((rel_id, _), constraint)| {
            rel_id == table_id
                && constraint.kind == ConstraintKind::Check
                && constraint.validated
                && constraint
                    .definition
                    .as_deref()
                    .is_some_and(|def| check_definition_proves_not_null(def, column))
        })
}

fn check_definition_proves_not_null(definition: &str, column: &str) -> bool {
    let trimmed = strip_outer_parentheses(definition.trim());
    if let Some(lhs) = strip_keyword_suffix(trimmed, "IS NOT NULL") {
        let lhs = strip_outer_parentheses(lhs.trim());
        let quoted = squawk_syntax::quote::quote_ident_always(column);
        if lhs == column || lhs == quoted {
            return true;
        }
    }
    crate::_internal::analysis::expr_visitor::ExprVisitor::parse_expression(definition)
        .is_some_and(|ir| expr_ir_proves_not_null(&ir, column))
}

fn strip_expr_casts(
    mut e: &crate::_internal::analysis::expr_ir::ExprIr,
) -> &crate::_internal::analysis::expr_ir::ExprIr {
    while let crate::_internal::analysis::expr_ir::ExprIr::Cast { expr: inner, .. } = e {
        e = inner;
    }
    e
}

fn expr_ir_proves_not_null(
    expr: &crate::_internal::analysis::expr_ir::ExprIr,
    column: &str,
) -> bool {
    use crate::_internal::analysis::expr_ir::ExprIr;
    let is_target_col = |e: &ExprIr| -> bool {
        match strip_expr_casts(e) {
            ExprIr::ColumnRef(c) => {
                let bare = c.rsplit('.').next().unwrap_or(c.as_str()).trim_matches('"');
                bare == column
            }
            _ => false,
        }
    };
    // Under SQL three-valued logic, comparisons like `col > 0` evaluate to
    // UNKNOWN on NULL, which satisfies CHECK constraints; only `IS NOT NULL`
    // (or boolean combinations proving it) guarantees non-nullability.
    match strip_expr_casts(expr) {
        ExprIr::BinaryOp { left, op, right } => {
            if op.eq_ignore_ascii_case("AND") {
                expr_ir_proves_not_null(left, column) || expr_ir_proves_not_null(right, column)
            } else if op.eq_ignore_ascii_case("OR") {
                expr_ir_proves_not_null(left, column) && expr_ir_proves_not_null(right, column)
            } else if op.eq_ignore_ascii_case("IS NOT") {
                is_target_col(left)
                    && matches!(
                        strip_expr_casts(right),
                        ExprIr::Literal(lit) if lit.trim().eq_ignore_ascii_case("null")
                    )
            } else {
                false
            }
        }
        ExprIr::FunctionCall { name, args } if name == "<notnull>" && args.len() == 1 => {
            is_target_col(&args[0])
        }
        _ => false,
    }
}

fn strip_keyword_suffix<'a>(value: &'a str, suffix: &str) -> Option<&'a str> {
    let start = value.len().checked_sub(suffix.len())?;
    if !value.is_char_boundary(start) {
        return None;
    }
    value[start..]
        .eq_ignore_ascii_case(suffix)
        .then(|| &value[..start])
}

fn strip_outer_parentheses(mut value: &str) -> &str {
    loop {
        let trimmed = value.trim();
        if trimmed.len() < 2 || !trimmed.starts_with('(') || !trimmed.ends_with(')') {
            return trimmed;
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        if !parentheses_are_balanced(inner) {
            return trimmed;
        }
        value = inner;
    }
}

fn parentheses_are_balanced(value: &str) -> bool {
    let mut depth = 0usize;
    for ch in value.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                let Some(next) = depth.checked_sub(1) else {
                    return false;
                };
                depth = next;
            }
            _ => {}
        }
    }
    depth == 0
}

fn column_has_not_null_fast_path(
    context: &RuleContext<'_>,
    table_id: &crate::_internal::ast::identifiers::ObjectId,
    column: &str,
) -> bool {
    let has_unvalidated_not_null =
        context
            .pre_state()
            .constraints
            .iter()
            .any(|((tid, cname), constraint)| {
                tid == table_id
                    && constraint.kind == ConstraintKind::NotNull
                    && !constraint.validated
                    && context.state().local.graph.edges().iter().any(|edge| {
                        context.state().local.graph.resolve_rename(&edge.dependent) == table_id
                            && matches!(
                                &edge.kind,
                                crate::_internal::analysis::graph::DependencyKind::ConstraintOnRelation {
                                    constraint_name,
                                    columns,
                                    ..
                                } if constraint_name == cname
                                    && columns.iter().any(|c| c == column)
                            )
                    })
            });
    (!has_unvalidated_not_null
        && context
            .pre_state()
            .relations
            .get(table_id)
            .and_then(|r| r.get_column(column))
            .is_some_and(|c| !c.is_nullable))
        || context
            .pre_state()
            .constraints
            .iter()
            .any(|((tid, _), constraint)| {
                tid == table_id
                    && constraint.kind == ConstraintKind::Check
                    && constraint.validated
                    && constraint.definition.as_deref().is_some_and(|definition| {
                        check_definition_proves_not_null(definition, column)
                    })
            })
}

fn table_has_covering_fk_index(
    state: &crate::_internal::analysis::state::AnalysisState,
    table_id: &crate::_internal::ast::identifiers::ObjectId,
    from_columns: &[String],
) -> bool {
    if from_columns.is_empty() {
        return true;
    }
    let mut target: Vec<&str> = from_columns.iter().map(String::as_str).collect();
    target.sort_unstable();
    for edge in state.local.graph.edges() {
        if state.local.graph.resolve_rename(&edge.referenced) != table_id {
            continue;
        }
        let crate::_internal::analysis::graph::DependencyKind::IndexOnRelation {
            definition, ..
        } = &edge.kind
        else {
            continue;
        };
        let method_supports_fk_lookup = match definition.method.as_deref() {
            None => true,
            Some(m) if m.eq_ignore_ascii_case("btree") => true,
            Some(m) if m.eq_ignore_ascii_case("hash") => target.len() == 1,
            Some(_) => false,
        };
        if !definition.valid
            || !method_supports_fk_lookup
            || definition.predicate != crate::_internal::model::index::IndexPredicate::None
            || definition.keys.len() < target.len()
        {
            continue;
        }
        let mut leading: Vec<&str> = Vec::with_capacity(target.len());
        let mut all_cols = true;
        for key in definition.keys.iter().take(target.len()) {
            match &key.kind {
                crate::_internal::model::index::IndexKeyKind::Column(c) => leading.push(c.as_str()),
                _ => {
                    all_cols = false;
                    break;
                }
            }
        }
        if !all_cols {
            continue;
        }
        leading.sort_unstable();
        if leading == target {
            return true;
        }
    }
    false
}

fn pk_using_index_columns(
    context: &RuleContext<'_>,
    table_id: &crate::_internal::ast::identifiers::ObjectId,
    idx_id: &crate::_internal::ast::identifiers::ObjectId,
) -> Vec<String> {
    let extract = |edge: &crate::_internal::analysis::graph::DependencyEdge| {
        if edge.dependent != *idx_id || edge.referenced != *table_id {
            return None;
        }
        match &edge.kind {
            crate::_internal::analysis::graph::DependencyKind::IndexOnRelation {
                definition,
                ..
            } => Some(
                definition
                    .keys
                    .iter()
                    .filter_map(|k| match &k.kind {
                        crate::_internal::model::index::IndexKeyKind::Column(c) => Some(c.clone()),
                        _ => None,
                    })
                    .collect(),
            ),
            _ => None,
        }
    };
    context
        .pre_state()
        .indexes
        .iter()
        .find_map(extract)
        .or_else(|| context.state().local.graph.edges().iter().find_map(extract))
        .unwrap_or_default()
}

pub(crate) struct MissingFkIndexRule;

impl Rule for MissingFkIndexRule {
    fn id(&self) -> &'static str {
        "missing-fk-index"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Create an index on the referencing child table's foreign-key column(s) so parent DELETE/UPDATE operations do not trigger full sequential scans on the child table."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateTable(c) => c.foreign_keys.iter().any(|fk| !fk.not_enforced),
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                AlterTableActionMutation::AddForeignKey {
                    not_enforced: false,
                    ..
                }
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
            Mutation::CreateTable(create) => {
                if create.persistence
                    == crate::_internal::analysis::mutations::PersistenceMutation::Temporary
                {
                    return Vec::new();
                }
                for fk in &create.foreign_keys {
                    if fk.not_enforced || fk.from_columns.is_empty() {
                        continue;
                    }
                    if !table_has_covering_fk_index(context.state(), &create.id, &fk.from_columns) {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: create.id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Foreign key on {}({}) referencing {} has no supporting index on the referencing column(s)",
                                create.id,
                                fk.from_columns.join(", "),
                                fk.to_table
                            ),
                            recipe: self.recipe(),
                            dedup_key: Some(format!(
                                "{}:{}:{}",
                                self.id(),
                                create.id,
                                fk.from_columns.join(",")
                            )),
                            sql: None,
                        });
                    }
                }
            }
            Mutation::AlterTable(alter) => {
                if let Some(rel) = context.pre_state().relations.get(&alter.id)
                    && rel.persistence == Persistence::Temporary
                {
                    return Vec::new();
                }
                if let AlterTableActionMutation::AddForeignKey {
                    to_table,
                    from_columns,
                    not_enforced: false,
                    ..
                } = &alter.action
                    && !from_columns.is_empty()
                    && !table_has_covering_fk_index(context.state(), &alter.id, from_columns)
                {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Foreign key on {}({}) referencing {} has no supporting index on the referencing column(s)",
                            alter.id,
                            from_columns.join(", "),
                            to_table
                        ),
                        recipe: self.recipe(),
                        dedup_key: Some(format!(
                            "{}:{}:{}",
                            self.id(),
                            alter.id,
                            from_columns.join(",")
                        )),
                        sql: None,
                    });
                }
            }
            _ => {}
        }
        violations
    }
}

pub(crate) struct NullsNotDistinctNullableRule;

impl Rule for NullsNotDistinctNullableRule {
    fn id(&self) -> &'static str {
        "nulls-not-distinct-nullable"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Verify no duplicate NULL values exist (or backfill/deduplicate NULLs first) before adding a UNIQUE NULLS NOT DISTINCT index or constraint."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateIndex(c) => c.unique && c.nulls_not_distinct,
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                AlterTableActionMutation::AddUniqueConstraint {
                    nulls_not_distinct: true,
                    using_index: None,
                    ..
                }
            ),
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let (table_id, obj_kind, obj_name, cols, predicate): (
            &crate::_internal::ast::identifiers::ObjectId,
            ObjectKind,
            String,
            &[String],
            Option<&crate::_internal::model::index::IndexPredicate>,
        ) = match context.mutation() {
            Mutation::CreateIndex(c) if c.unique && c.nulls_not_distinct => (
                &c.table,
                ObjectKind::Index,
                c.id.to_string(),
                &c.key_columns,
                Some(&c.predicate),
            ),
            Mutation::AlterTable(alter) => match &alter.action {
                AlterTableActionMutation::AddUniqueConstraint {
                    columns,
                    nulls_not_distinct: true,
                    using_index: None,
                    ..
                } => (
                    &alter.id,
                    ObjectKind::Table,
                    alter.id.to_string(),
                    columns,
                    None,
                ),
                _ => return Vec::new(),
            },
            _ => return Vec::new(),
        };
        let Some(rel) = context.pre_state().relations.get(table_id) else {
            return Vec::new();
        };
        if rel.persistence == Persistence::Temporary
            || rel.generation > 0
            || context.state().effective_estimated_rows(table_id, rel) == Some(0)
        {
            return Vec::new();
        }
        let nullable_cols: Vec<&str> = cols
            .iter()
            .filter(|col| {
                let excluded_by_predicate = matches!(
                    predicate,
                    Some(crate::_internal::model::index::IndexPredicate::Parsed(expr))
                        if expr_guarantees_col_not_null(expr, col)
                );
                !excluded_by_predicate
                    && rel
                        .get_column(col)
                        .map(|c| c.is_nullable)
                        .unwrap_or(!rel.columns_complete)
            })
            .map(String::as_str)
            .collect();
        if nullable_cols.is_empty() {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: obj_kind,
            object_name: obj_name,
            tier: self.default_tier(),
            reason: format!(
                "UNIQUE NULLS NOT DISTINCT on {}({}) treats NULL values as equal and will fail with SQLSTATE 23505 if existing rows contain multiple NULLs",
                table_id,
                nullable_cols.join(", ")
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

fn expr_guarantees_col_not_null(
    expr: &crate::_internal::analysis::expr_ir::ExprIr,
    col: &str,
) -> bool {
    use crate::_internal::analysis::expr_ir::ExprIr;
    let matches_col = |arg: &ExprIr| match arg {
        ExprIr::ColumnRef(raw) => {
            let (_, (ident, _)) = ExprIr::split_qualified_ident(raw);
            ident == col
        }
        _ => false,
    };
    match expr {
        ExprIr::BinaryOp { left, op, right } if op.eq_ignore_ascii_case("AND") => {
            expr_guarantees_col_not_null(left, col) || expr_guarantees_col_not_null(right, col)
        }
        ExprIr::FunctionCall { name, args } if name == "<notnull>" && args.len() == 1 => {
            matches_col(&args[0])
        }
        ExprIr::UnaryOp { op, expr } if op.eq_ignore_ascii_case("NOT") => matches!(
            expr.as_ref(),
            ExprIr::FunctionCall { name, args } if name == "<isnull>" && args.len() == 1 && matches_col(&args[0])
        ),
        _ => false,
    }
}

pub(crate) struct FkRestrictSqlstateChangeRule;

impl Rule for FkRestrictSqlstateChangeRule {
    fn id(&self) -> &'static str {
        "fk-restrict-sqlstate-change"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier3
    }

    fn recipe(&self) -> &'static str {
        "Ensure application error handlers check SQLSTATE 23001 (restrict_violation) as well as 23503 (foreign_key_violation) when using ON DELETE/UPDATE RESTRICT on PostgreSQL 18+."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateTable(c) => c
                .foreign_keys
                .iter()
                .any(|fk| !fk.not_enforced && (fk.on_delete_restrict || fk.on_update_restrict)),
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                AlterTableActionMutation::AddForeignKey {
                    not_enforced: false,
                    on_delete_restrict: true,
                    ..
                } | AlterTableActionMutation::AddForeignKey {
                    not_enforced: false,
                    on_update_restrict: true,
                    ..
                }
            ),
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        if context
            .state()
            .pg_version()
            .num()
            .is_none_or(|v| v < 180_000)
        {
            return Vec::new();
        }
        match context.mutation() {
            Mutation::CreateTable(c) => c
                .foreign_keys
                .iter()
                .filter(|fk| !fk.not_enforced && (fk.on_delete_restrict || fk.on_update_restrict))
                .map(|fk| Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: c.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Foreign key on {} referencing {} uses RESTRICT; PostgreSQL 18+ reports SQLSTATE 23001 (restrict_violation) instead of 23503 (foreign_key_violation)",
                        c.id, fk.to_table
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                })
                .collect(),
            Mutation::AlterTable(alter) => {
                if let AlterTableActionMutation::AddForeignKey {
                    to_table,
                    not_enforced,
                    on_delete_restrict,
                    on_update_restrict,
                    ..
                } = &alter.action
                    && !*not_enforced
                    && (*on_delete_restrict || *on_update_restrict)
                {
                    vec![Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Foreign key on {} referencing {} uses RESTRICT; PostgreSQL 18+ reports SQLSTATE 23001 (restrict_violation) instead of 23503 (foreign_key_violation)",
                            alter.id, to_table
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    }]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }
}

pub(crate) struct RequireExplicitFkOnDeleteRule;

impl Rule for RequireExplicitFkOnDeleteRule {
    fn id(&self) -> &'static str {
        "require-explicit-fk-on-delete"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Specify an explicit ON DELETE action (RESTRICT, NO ACTION, CASCADE, SET NULL, or SET DEFAULT) on every foreign key."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateTable(c) => c.foreign_keys.iter().any(|fk| !fk.has_explicit_on_delete),
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                AlterTableActionMutation::AddForeignKey {
                    has_explicit_on_delete: false,
                    ..
                }
            ),
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        match context.mutation() {
            Mutation::CreateTable(c) => c
                .foreign_keys
                .iter()
                .filter(|fk| !fk.has_explicit_on_delete)
                .map(|fk| Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: c.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Foreign key on {} referencing {} omits an explicit ON DELETE clause (defaults silently to NO ACTION)",
                        c.id, fk.to_table
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                })
                .collect(),
            Mutation::AlterTable(alter) => {
                if let AlterTableActionMutation::AddForeignKey {
                    to_table,
                    has_explicit_on_delete: false,
                    ..
                } = &alter.action
                {
                    vec![Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Foreign key on {} referencing {} omits an explicit ON DELETE clause (defaults silently to NO ACTION)",
                            alter.id, to_table
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    }]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }
}

pub(crate) struct BanDeferrableFkRule;

impl Rule for BanDeferrableFkRule {
    fn id(&self) -> &'static str {
        "ban-deferrable-fk"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Prefer non-deferrable (NOT DEFERRABLE) foreign keys so referential integrity is enforced immediately and trigger queues do not grow across large transactions."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateTable(c) => c.foreign_keys.iter().any(|fk| fk.is_deferrable),
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                AlterTableActionMutation::AddForeignKey {
                    is_deferrable: true,
                    ..
                } | AlterTableActionMutation::AlterConstraint {
                    deferrable: Some(true),
                    ..
                }
            ),
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        match context.mutation() {
            Mutation::CreateTable(c) => c
                .foreign_keys
                .iter()
                .filter(|fk| fk.is_deferrable)
                .map(|fk| Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: c.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Foreign key on {} referencing {} is DEFERRABLE, deferring constraint checks to COMMIT",
                        c.id, fk.to_table
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                })
                .collect(),
            Mutation::AlterTable(alter) => match &alter.action {
                AlterTableActionMutation::AddForeignKey {
                    to_table,
                    is_deferrable: true,
                    ..
                } => vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: alter.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Foreign key on {} referencing {} is DEFERRABLE, deferring constraint checks to COMMIT",
                        alter.id, to_table
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }],
                AlterTableActionMutation::AlterConstraint {
                    name,
                    deferrable: Some(true),
                    ..
                } => vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: alter.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Altering constraint {} on {} to DEFERRABLE defers referential integrity checks to COMMIT",
                        name.as_deref().unwrap_or("<unnamed>"),
                        alter.id
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }],
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }
}

pub(crate) struct RequirePrimaryKeyRule;

impl Rule for RequirePrimaryKeyRule {
    fn id(&self) -> &'static str {
        "require-primary-key"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Add a PRIMARY KEY constraint to every permanent table so logical replication, row-level updates, and foreign-key references have a stable row identity."
    }

    fn evaluates_when_unresolved(
        &self,
        _transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        true
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreateTable(ct)
                if ct.persistence
                    != crate::_internal::analysis::mutations::PersistenceMutation::Temporary
                    && !ct.as_select
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() || context.result().is_noop() {
            return Vec::new();
        }
        let Mutation::CreateTable(ct) = context.mutation() else {
            return Vec::new();
        };
        if ct.persistence == crate::_internal::analysis::mutations::PersistenceMutation::Temporary
            || ct.as_select
        {
            return Vec::new();
        }
        let has_inline_pk = ct.columns.iter().any(|c| c.is_primary_key)
            || ct.table_constraints.iter().any(|c| {
                matches!(
                    c,
                    crate::_internal::analysis::facts::TableConstraintFact::PrimaryKey { .. }
                )
            });
        if has_inline_pk {
            return Vec::new();
        }
        let state = context.state();
        let has_model_pk = state.local.constraints.iter().any(|((tid, _), c)| {
            tid == &ct.id
                && c.kind == crate::_internal::model::constraint::ConstraintKind::PrimaryKey
        });
        if has_model_pk {
            return Vec::new();
        }
        if let Some(parent_id) = &ct.partition_of {
            let parent_known = match state.local.relations.get(parent_id) {
                Some(crate::_internal::model::relation::RelationOverlay::Present(_)) => true,
                Some(crate::_internal::model::relation::RelationOverlay::Dropped) => false,
                None => context.pre_state().relations.contains_key(parent_id),
            };
            let parent_has_pk =
                state.local.constraints.iter().any(|((tid, _), c)| {
                    tid == parent_id
                        && c.kind == crate::_internal::model::constraint::ConstraintKind::PrimaryKey
                }) || context.pre_state().constraints.iter().any(|((tid, _), c)| {
                    tid == parent_id
                        && c.kind == crate::_internal::model::constraint::ConstraintKind::PrimaryKey
                });
            if !parent_known || parent_has_pk {
                return Vec::new();
            }
        }
        // Only INCLUDING INDEXES (or INCLUDING ALL, which sets indexes = true) copies PRIMARY KEYs;
        // INCLUDING CONSTRAINTS copies CHECK constraints only.
        if ct.like_sources.iter().any(|ls| ls.properties.indexes) {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: ct.id.to_string(),
            tier: self.default_tier(),
            reason: format!("CREATE TABLE {} does not define a PRIMARY KEY", ct.id),
            recipe: self.recipe(),
            dedup_key: Some(format!("{}_{}", self.id(), ct.id)),
            sql: None,
        }]
    }
}
