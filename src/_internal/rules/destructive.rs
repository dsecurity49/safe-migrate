//! Destructive and table-rewrite migration rules (`cascading-drop`, `size-aware-add-column`,
//! `drop-database`, `drop-schema-cascade`, `create-table-as-select`, `irreversible-operation`,
//! `general-cascade`, and `type-change-rewrite`).

use crate::_internal::analysis::mutations::{
    AlterTableActionMutation, AlterTypeActionMutation, Mutation,
};
use crate::_internal::analysis::state::MutationResult;
use crate::_internal::model::builtin_type::BuiltinTypeCatalogue;
use crate::_internal::model::data_type::{ParsedDataType, TypeIdentity};
use crate::_internal::model::types::TypeKind;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{
    BASELINE_RELATION_CAPABILITIES, BASELINE_STATS_CAPABILITIES, Rule, RuleCapability, RuleContext,
};

pub(crate) const IRREVERSIBLE_MIGRATION_RULE_ID: &str = "irreversible-migration";

pub(crate) struct CascadingDropRule;

impl Rule for CascadingDropRule {
    fn id(&self) -> &'static str {
        "destructive-cascade"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Avoid CASCADE on DROP in production. Handle dependencies explicitly."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::DropTable(d) if d.cascade
        ) || matches!(
            mutation,
            Mutation::DropType(d) if d.cascade
        )
    }

    /// Flags CASCADE on type drops and on table drops that remove baseline
    /// objects or pull FK-dependent tables outside the dropped set.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mutation = context.mutation();
        let result = context.result();
        let pre_state = context.pre_state();
        let state = context.state();
        let cascade_closure = context.cascade_closure();
        let mut violations = Vec::new();

        if let Mutation::DropType(drop) = mutation
            && drop.cascade
        {
            for id in &drop.ids {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Type,
                    object_name: id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "DROP TYPE {} CASCADE destroys all columns using this type",
                        id
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                });
            }
        }

        if !matches!(result, MutationResult::Conflict(_))
            && let Mutation::DropTable(drop) = mutation
            && drop.cascade
            && let Some(closure) = cascade_closure
        {
            let mut affects_baseline = false;
            let mut has_fk_pulled = false;

            let roots = drop.ids.iter().collect::<std::collections::HashSet<_>>();
            for rel_id in &closure.dropped_relations {
                if !roots.contains(rel_id) && state.baseline_relation_is_known(rel_id) {
                    affects_baseline = true;
                    if state.baseline_fk_dependency_is_known(rel_id) {
                        has_fk_pulled = true;
                    }
                }
            }

            if !affects_baseline {
                for (from_table, cname) in &closure.dropped_constraints {
                    if pre_state
                        .baseline_foreign_keys
                        .contains(&(from_table.clone(), cname.clone()))
                    {
                        affects_baseline = true;
                        break;
                    }
                }
            }

            for (from_table, _cname) in &closure.dropped_constraints {
                if state.baseline_fk_dependency_is_known(from_table) {
                    has_fk_pulled = true;
                }
            }

            if affects_baseline {
                let mut reason = format!(
                    "DROP TABLE {} CASCADE silently destroys pre-existing database dependencies",
                    drop.ids
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                if has_fk_pulled {
                    reason.push_str(
                        " (includes FK-pulled tables from other schemas — cross-team impact)",
                    );
                }
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Table,
                    object_name: drop
                        .ids
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                    tier: self.default_tier(),
                    reason,
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                });
            }
        }
        violations
    }
}

pub(crate) struct SizeAwareAddColumnRule;

impl Rule for SizeAwareAddColumnRule {
    fn id(&self) -> &'static str {
        "size-aware-add-column"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Adding a column with a default requires a table rewrite. For PG11+, constant defaults are safe. For volatiles or <PG11, use a multi-step backfill."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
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
                if matches!(alter.action, AlterTableActionMutation::AddColumn { .. })
        )
    }

    /// Flags `ALTER TABLE ... ADD COLUMN` statements that force a full table rewrite (such as
    /// volatile defaults, `GENERATED ... STORED` columns, or `NOT NULL` without a default on non-empty tables).
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // The statement was skipped, so no column was added and nothing is rewritten.
        if context.result().is_noop() || context.result().is_conflict() {
            return vec![];
        }
        let mutation = context.mutation();
        let pre_state = context.pre_state();
        let state = context.state();
        let config = context.config();

        let mut violations = Vec::new();
        let pg_version = state.pg_version().conservative_num();

        if let Mutation::AlterTable(alter) = mutation
            && let AlterTableActionMutation::AddColumn {
                name,
                ty,
                not_null,
                default,
                generation,
                ..
            } = &alter.action
        {
            let is_volatile = default
                .as_ref()
                .is_some_and(|def| state.expr_calls_volatile_function(def));
            let is_stored_generated = matches!(
                generation,
                crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
            );
            let is_identity = matches!(
                generation,
                crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                    | crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault
            );
            let is_serial = matches!(
                generation,
                crate::_internal::analysis::facts::ColumnGeneration::Serial
            );
            let default_is_missing_or_null = match default {
                None => !state.domain_type_has_non_null_default(ty.as_deref()),
                Some(expr) => {
                    fn is_provably_null(e: &crate::_internal::analysis::expr_ir::ExprIr) -> bool {
                        match e {
                            crate::_internal::analysis::expr_ir::ExprIr::Literal(lit) => {
                                lit.trim().eq_ignore_ascii_case("null")
                            }
                            crate::_internal::analysis::expr_ir::ExprIr::Cast { expr, .. } => {
                                is_provably_null(expr)
                            }
                            _ => false,
                        }
                    }
                    is_provably_null(expr)
                }
            };
            let is_domain_with_check = state.domain_type_has_check_constraints(ty.as_deref())
                || state.domain_type_is_not_null(ty.as_deref());
            let effective_not_null = *not_null || state.domain_type_is_not_null(ty.as_deref());
            let is_not_null_without_default = effective_not_null
                && default_is_missing_or_null
                && matches!(
                    generation,
                    crate::_internal::analysis::facts::ColumnGeneration::Ordinary
                );

            let requires_rewrite = is_volatile
                || is_stored_generated
                || is_identity
                || is_serial
                || is_domain_with_check
                || (default.is_some() && pg_version < 110000);

            if is_not_null_without_default {
                let (newly_created_empty, baseline_missing, rows) =
                    match pre_state.relations.get(&alter.id) {
                        Some(rel) => (
                            rel.generation > 0 && rel.estimated_rows == Some(0),
                            false,
                            rel.estimated_rows.unwrap_or(config.default_rows),
                        ),
                        None => (false, !state.baseline_is_available(), config.default_rows),
                    };
                if !newly_created_empty {
                    let tier = if rows > 0 {
                        ViolationTier::Tier1
                    } else {
                        ViolationTier::Tier2
                    };
                    let mut reason = if rows > 0 {
                        format!(
                            "Adding NOT NULL column '{}' without a DEFAULT to non-empty table {} fails at runtime and scans the table",
                            name, alter.id
                        )
                    } else {
                        format!(
                            "Adding NOT NULL column '{}' without a DEFAULT to {} breaks concurrent INSERT statements from older application instances during rolling deployments",
                            name, alter.id
                        )
                    };
                    if baseline_missing {
                        reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                    }
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier,
                        reason,
                        recipe: "Add the column as nullable (or with a compatible non-NULL DEFAULT on PostgreSQL 11+), backfill existing rows, roll out all application writers to supply the column before adding a NOT VALID CHECK constraint, and then validate and set NOT NULL.",
                        dedup_key: None,
                        sql: None,
                    });
                }
            }

            if requires_rewrite {
                let baseline_available = state.baseline_is_available();
                let (has_wide_columns, is_stale, baseline_missing, rows) =
                    match pre_state.relations.get(&alter.id) {
                        Some(rel) => {
                            let mut wide = rel.columns.iter().any(|c| {
                                c.avg_width.unwrap_or(0) >= config.toast_width_threshold_bytes
                            });
                            // Only cache-backed relations have meaningful statistics age.
                            let mut stale =
                                rel.is_stale() && state.baseline_relation_is_known(&alter.id);
                            let effective_rows = if rel.partition_type.is_some() {
                                let descendants =
                                    state.local.graph.partition_descendants(&alter.id);
                                if descendants.is_empty() {
                                    rel.estimated_rows.unwrap_or(config.default_rows)
                                } else {
                                    let mut leaf_sum = 0u64;
                                    let mut any_known = false;
                                    let mut any_unknown = false;
                                    for child_id in descendants {
                                        if let Some(child) = pre_state.relations.get(&child_id)
                                            && child.partition_type.is_none()
                                        {
                                            if let Some(r) = child.estimated_rows {
                                                leaf_sum = leaf_sum.saturating_add(r);
                                                any_known = true;
                                            } else {
                                                any_unknown = true;
                                            }
                                            if child.is_stale()
                                                && state.baseline_relation_is_known(&child_id)
                                            {
                                                stale = true;
                                            }
                                            if child.columns.iter().any(|c| {
                                                c.avg_width.unwrap_or(0)
                                                    >= config.toast_width_threshold_bytes
                                            }) {
                                                wide = true;
                                            }
                                        }
                                    }
                                    if any_unknown {
                                        leaf_sum.max(config.default_rows)
                                    } else if any_known {
                                        leaf_sum
                                    } else {
                                        rel.estimated_rows.unwrap_or(config.default_rows)
                                    }
                                }
                            } else {
                                rel.estimated_rows.unwrap_or(config.default_rows)
                            };
                            (wide, stale, false, effective_rows)
                        }
                        None => {
                            // Missing relation metadata uses the conservative fallback.
                            (
                                false,
                                state.baseline_covers_object(&alter.id),
                                !baseline_available,
                                config.default_rows,
                            )
                        }
                    };

                if is_stale {
                    let key = format!("{}_stale_{}", self.id(), alter.id);
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: alter.id.to_string(),
                        tier: ViolationTier::Tier2,
                        reason: format!(
                            "Table {} statistics are stale. Lock evaluations may be inaccurate.",
                            alter.id
                        ),
                        recipe: "Run ANALYZE to ensure accurate TOAST width and row estimates before structural changes.",
                        dedup_key: Some(key),
                                    sql: None,

                    });
                }

                let tier1_threshold = config.rule_tier1_threshold(self.id());
                let tier2_threshold = config.rule_tier2_threshold(self.id());
                let mut tier = if rows >= tier1_threshold {
                    ViolationTier::Tier1
                } else if rows >= tier2_threshold {
                    ViolationTier::Tier2
                } else {
                    ViolationTier::Tier3
                };

                if has_wide_columns && tier != ViolationTier::Tier1 {
                    tier = ViolationTier::Tier1;
                }
                if (is_volatile
                    && !is_domain_with_check
                    && !is_stale
                    && !baseline_missing
                    && rows == 0)
                    || (is_serial && !is_volatile && tier == ViolationTier::Tier3)
                {
                    return violations;
                }

                let mut reason = if is_volatile {
                    format!(
                        "Adding column with volatile DEFAULT to {} triggers a table rewrite",
                        alter.id
                    )
                } else if is_stored_generated {
                    format!(
                        "Adding a STORED generated column to {} triggers a table rewrite",
                        alter.id
                    )
                } else if is_identity {
                    format!(
                        "Adding an identity column to {} triggers a table rewrite",
                        alter.id
                    )
                } else if is_serial {
                    format!(
                        "Adding a serial column to {} triggers a table rewrite",
                        alter.id
                    )
                } else if is_domain_with_check {
                    format!(
                        "Adding column '{}' with CHECK-constrained domain type to {} triggers a full table rewrite and index rebuild",
                        name, alter.id
                    )
                } else {
                    format!(
                        "Adding column with DEFAULT to {} triggers a table rewrite on Postgres < 11",
                        alter.id
                    )
                };

                if has_wide_columns && tier == ViolationTier::Tier1 {
                    reason.push_str(" (Escalated due to wide TOAST columns)");
                }
                if is_stale {
                    reason.push_str(" [WARNING: Based on unknown offline statistics]");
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
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                });
            }
        }
        violations
    }
}

pub(crate) struct DropDatabaseRule;

impl Rule for DropDatabaseRule {
    fn id(&self) -> &'static str {
        "drop-database"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "DROP DATABASE is an irreversible, high-blast-radius operation that destroys the entire database context."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::DropDatabase(_))
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mutation = context.mutation();
        if let Mutation::DropDatabase(d) = mutation {
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),

                object_kind: ObjectKind::Database,
                object_name: d.id.to_string(),
                tier: self.default_tier(),
                reason: "DROP DATABASE detected".to_string(),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            }];
        }
        vec![]
    }
}

pub(crate) struct DropSchemaCascadeRule;

impl Rule for DropSchemaCascadeRule {
    fn id(&self) -> &'static str {
        "drop-schema-cascade"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "DROP SCHEMA ... CASCADE recursively destroys every object in the schema. Handle dependencies explicitly."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::DropSchema(d) if d.cascade)
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mutation = context.mutation();
        let mut violations = Vec::new();

        if let Mutation::DropSchema(drop) = mutation
            && drop.cascade
        {
            violations.push(Violation {
                source_range: None,
                rule_id: self.id(),

                object_kind: ObjectKind::Schema,
                object_name: drop.names.join(", "),
                tier: self.default_tier(),
                reason: format!("DROP SCHEMA {} CASCADE detected", drop.names.join(", ")),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            });
        }

        violations
    }
}

pub(crate) struct CreateTableAsSelectRule;

impl Rule for CreateTableAsSelectRule {
    fn id(&self) -> &'static str {
        "create-table-as-select"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }
    fn recipe(&self) -> &'static str {
        "CREATE TABLE AS SELECT can be extremely slow and resource-intensive on large datasets. Consider creating the table first and using INSERT INTO ... SELECT in batches."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CreateTable(c) if c.as_select && !c.with_no_data)
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mutation = context.mutation();
        let result = context.result();
        if result.is_noop() {
            return vec![];
        }
        if let Mutation::CreateTable(c) = mutation
            && c.as_select
            && !c.with_no_data
        {
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),

                object_kind: ObjectKind::Table,
                object_name: c.id.to_string(),
                tier: self.default_tier(),
                reason: format!("CREATE TABLE AS SELECT detected for {}", c.id),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            }];
        }
        vec![]
    }
}

pub(crate) enum Reversibility {
    Reversible,
    ConditionallyReversible,
    Irreversible,
}

pub(crate) fn classify(mutation: &Mutation) -> Reversibility {
    match mutation {
        Mutation::Rename(_) => Reversibility::Reversible,
        Mutation::CreateIndex(_) | Mutation::CreateTable(_) => Reversibility::Reversible,
        Mutation::AlterTable(a) => match &a.action {
            AlterTableActionMutation::AddColumn { .. } => Reversibility::Reversible,
            AlterTableActionMutation::DropColumn { .. } => Reversibility::Irreversible,
            AlterTableActionMutation::SetType { .. } => Reversibility::ConditionallyReversible,
            _ => Reversibility::Reversible,
        },
        Mutation::DropTable(_) | Mutation::DropDatabase(_) | Mutation::Truncate(_) => {
            Reversibility::Irreversible
        }
        _ => Reversibility::ConditionallyReversible,
    }
}

pub(crate) struct ReversibilityRule;

impl Rule for ReversibilityRule {
    fn id(&self) -> &'static str {
        IRREVERSIBLE_MIGRATION_RULE_ID
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "This operation is irreversible. Ensure backups are available."
    }
    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        match transition.mutation() {
            Mutation::DropTable(_)
            | Mutation::Truncate(_)
            | Mutation::DropView(_)
            | Mutation::DropMaterializedView(_)
            | Mutation::DropDatabase(_)
            | Mutation::DropOwned(_)
            | Mutation::Rename(_)
            | Mutation::RenameType(_)
            | Mutation::RenameDomain(_)
            | Mutation::SetReloptions { .. } => true,
            Mutation::AlterViewFamily(avf) => avf.actions.iter().any(|action| {
                matches!(
                    action,
                    Mutation::Rename(_) | Mutation::SetReloptions { .. }
                )
            }),
            Mutation::AlterSequence(a) => matches!(
                a.action,
                Some(crate::_internal::analysis::mutations::AlterSequenceActionMutation::SetSchema(_))
            ),
            Mutation::AlterExtension(a) => matches!(
                a.action,
                crate::_internal::analysis::mutations::AlterExtensionActionMutation::SetSchema { .. }
            ),
            Mutation::AlterSchema(
                crate::_internal::analysis::mutations::AlterSchemaMutation::Rename { .. },
            ) => true,
            Mutation::AlterFunction(a) => matches!(
                a.action,
                crate::_internal::analysis::facts::AlterFunctionAction::Rename { .. }
                    | crate::_internal::analysis::facts::AlterFunctionAction::SchemaChange { .. }
            ),
            Mutation::AlterRole(a) => a.rename_to.is_some(),
            Mutation::AlterType(a) => matches!(
                a.action,
                crate::_internal::analysis::mutations::AlterTypeActionMutation::RenameValue { .. }
                    | crate::_internal::analysis::mutations::AlterTypeActionMutation::RenameAttribute { .. }
            ),
            Mutation::AlterTable(a) => matches!(
                a.action,
                AlterTableActionMutation::DropColumn { .. }
                    | AlterTableActionMutation::RenameColumn { .. }
                    | AlterTableActionMutation::SetTableOptions { .. }
                    | AlterTableActionMutation::SetStatistics { .. }
                    | AlterTableActionMutation::SetDefault { default: None, .. }
            ),
            _ => false,
        }
    }

    fn not_evaluated_cause(
        &self,
        context: &RuleContext<'_>,
    ) -> Option<crate::_internal::analysis::evidence::EvidenceCode> {
        let cause = context.result().unresolved_cause()?;
        if !context.state().baseline_is_available() {
            return None;
        }
        let pre_state = context.pre_state();
        let missing_scoped_target = match context.mutation() {
            Mutation::Rename(r) => !pre_state.relations.contains_key(&r.old_id),
            Mutation::AlterTable(a)
                if matches!(a.action, AlterTableActionMutation::RenameColumn { .. }) =>
            {
                !pre_state.relations.contains_key(&a.id)
            }
            Mutation::AlterType(a)
                if matches!(
                    a.action,
                    crate::_internal::analysis::mutations::AlterTypeActionMutation::RenameValue { .. }
                        | crate::_internal::analysis::mutations::AlterTypeActionMutation::RenameAttribute { .. }
                ) =>
            {
                !pre_state.types.contains_key(&a.id)
            }
            Mutation::DropView(d) => d.ids.iter().any(|id| !pre_state.relations.contains_key(id)),
            Mutation::DropMaterializedView(d) => {
                d.ids.iter().any(|id| !pre_state.relations.contains_key(id))
            }
            _ => false,
        };
        missing_scoped_target.then_some(cause)
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::DropTable(_)
                | Mutation::DropView(_)
                | Mutation::DropMaterializedView(_)
                | Mutation::DropDatabase(_)
                | Mutation::DropOwned(_)
                | Mutation::DropFunction(_)
                | Mutation::DropProcedure(_)
                | Mutation::DropRoutine(_)
                | Mutation::DropAggregate(_)
                | Mutation::Truncate(_)
                | Mutation::Rename(_)
                | Mutation::RenameType(_)
                | Mutation::RenameDomain(_)
                | Mutation::AlterSchema(_)
                | Mutation::AlterFunction(_)
                | Mutation::AlterRole(_)
                | Mutation::AlterType(_)
                | Mutation::AlterTable(_)
                | Mutation::AlterViewFamily(_)
                | Mutation::AlterSequence(_)
                | Mutation::AlterExtension(_)
                | Mutation::SetReloptions { .. }
        )
    }

    /// Flags irreversible data-destroying operations (`DROP TABLE`, `DROP COLUMN`, `TRUNCATE`,
    /// `DROP SCHEMA`, `DROP SEQUENCE`, `DROP TYPE`, `DROP VIEW`, `DROP MATERIALIZED VIEW`, `DROP DATABASE`, `DROP OWNED`).
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mutation = context.mutation();
        let result = context.result();
        let pre_state = context.pre_state();
        let state = context.state();
        let config = context.config();
        if *result != MutationResult::Applied && !result.is_unresolved() {
            return vec![];
        }

        let mut violations = Vec::new();

        if let Mutation::AlterTable(a) = mutation
            && let AlterTableActionMutation::SetType { column, ty, .. } = &a.action
            && let Some(rel) = pre_state.relations.get(&a.id)
            && let Some(old_ty) = rel.get_column(column).and_then(|c| c.data_type.as_ref())
        {
            // Only flag as "conditionally reversible" if there's actual data loss risk
            // (e.g., narrowing, not widening). Table rewrites are handled by TypeChangeRewriteRule.
            if is_type_change_lossy(old_ty, ty, state.builtin_types()) {
                let rows = rel.estimated_rows.unwrap_or(config.default_rows);
                let tier = if rows >= config.rule_tier1_threshold(self.id()) {
                    ViolationTier::Tier1
                } else {
                    ViolationTier::Tier2
                };
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Table,
                    object_name: a.id.to_string(),
                    tier,
                    reason: "Conditionally reversible type change detected".to_string(),
                    recipe: "This type change may be lossy. Verify data compatibility.",
                    dedup_key: None,
                    sql: None,
                });
            }
        }

        // Dropping an attribute from a composite type in use by tables causes data loss.
        if let Mutation::AlterType(a) = mutation
            && let crate::_internal::analysis::mutations::AlterTypeActionMutation::DropAttribute {
                name: attr_name,
                ..
            } = &a.action
        {
            let dependent_relations = pre_state.relations_using_composite(&a.id);
            if !dependent_relations.is_empty() {
                let max_rows = dependent_relations
                    .iter()
                    .map(|r| r.estimated_rows.unwrap_or(config.default_rows))
                    .max()
                    .unwrap_or(config.default_rows);
                let tier = if max_rows == 0 {
                    ViolationTier::Tier3
                } else {
                    ViolationTier::Tier1
                };
                let table_names = dependent_relations
                    .iter()
                    .map(|r| r.id.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Type,
                    object_name: a.id.to_string(),
                    tier,
                    reason: format!(
                        "Dropping attribute '{}' from a composite type in use by tables ({}) causes irreversible data loss",
                        attr_name, table_names
                    ),
                    recipe: "Avoid dropping attributes from composite types in production when tables contain data of this type.",
                    dedup_key: None,
                    sql: None,
                });
            }
        }

        if let Reversibility::Irreversible = classify(mutation) {
            // DropDatabaseRule owns this finding.
            if matches!(mutation, Mutation::DropDatabase(_)) {
                return violations;
            }
            let created_in_current_tx = |id: &crate::_internal::ast::identifiers::ObjectId| {
                state.in_transaction()
                    && pre_state
                        .relations
                        .get(id)
                        .is_some_and(|rel| rel.created_at_tx_depth > 0)
            };
            let all_targets_created_in_current_tx = match mutation {
                Mutation::AlterTable(a) => created_in_current_tx(&a.id),
                Mutation::DropTable(d) => {
                    !d.ids.is_empty() && d.ids.iter().all(created_in_current_tx)
                }
                Mutation::Truncate(truncate) => {
                    let affected = state.truncate_affected_relations(truncate);
                    !affected.is_empty() && affected.iter().all(created_in_current_tx)
                }
                _ => false,
            };
            if all_targets_created_in_current_tx {
                return violations;
            }
            let mut rows = if let Mutation::AlterTable(a) = mutation {
                pre_state
                    .relations
                    .get(&a.id)
                    .and_then(|r| r.estimated_rows)
                    .unwrap_or(config.default_rows)
            } else if let Mutation::DropTable(d) = mutation {
                d.ids
                    .iter()
                    .filter_map(|id| pre_state.relations.get(id).and_then(|r| r.estimated_rows))
                    .max()
                    .unwrap_or(config.default_rows)
            } else if let Mutation::Truncate(truncate) = mutation {
                state
                    .truncate_affected_relations(truncate)
                    .iter()
                    .filter_map(|id| {
                        pre_state
                            .relations
                            .get(id)
                            .and_then(|relation| relation.estimated_rows)
                    })
                    .max()
                    .unwrap_or(config.default_rows)
            } else {
                config.default_rows
            };

            if let Mutation::AlterTable(a) = mutation
                && let AlterTableActionMutation::DropColumn { name, .. } = &a.action
                && state.column_was_added_in_transaction(&a.id, name)
            {
                rows = 0;
            }

            let tier = if rows == 0 {
                ViolationTier::Tier3
            } else {
                ViolationTier::Tier1
            };

            // Determine object_kind and object_name from the mutation
            let (object_kind, object_name) = match mutation {
                Mutation::AlterTable(a) => match &a.action {
                    AlterTableActionMutation::DropColumn { .. } => {
                        (ObjectKind::Table, a.id.to_string())
                    }
                    _ => (ObjectKind::Table, a.id.to_string()),
                },
                Mutation::DropTable(d) => (
                    ObjectKind::Table,
                    d.ids
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                Mutation::DropDatabase(d) => (ObjectKind::Database, d.id.to_string()),
                Mutation::Truncate(truncate) => (
                    ObjectKind::Table,
                    truncate
                        .targets
                        .iter()
                        .map(|target| target.id.to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                _ => (ObjectKind::Table, "unknown".to_string()),
            };

            let target_known = match mutation {
                Mutation::AlterTable(a) => pre_state.relations.contains_key(&a.id),
                Mutation::DropTable(d) => {
                    d.ids.iter().any(|id| pre_state.relations.contains_key(id))
                }
                Mutation::Truncate(truncate) => truncate
                    .targets
                    .iter()
                    .any(|t| pre_state.relations.contains_key(&t.id)),
                _ => false,
            };
            let mut reason = "Irreversible data-destructive operation detected".to_string();
            if !target_known && !state.baseline_is_available() {
                reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
            }

            violations.push(Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind,
                object_name,
                tier,
                reason,
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            });
        }

        if *result == MutationResult::Applied || result.is_unresolved() {
            match mutation {
                Mutation::Rename(r) if r.old_id != r.new_id => {
                    let known_rel = pre_state.relations.get(&r.old_id);
                    let is_preexisting = known_rel
                        .map(|rel| rel.generation == 0)
                        .unwrap_or(!state.baseline_is_available());
                    if is_preexisting {
                        let object_kind = match known_rel.map(|rel| &rel.kind) {
                            Some(crate::_internal::model::relation::RelationKind::View) => {
                                ObjectKind::View
                            }
                            Some(
                                crate::_internal::model::relation::RelationKind::MaterializedView,
                            ) => ObjectKind::MaterializedView,
                            _ => ObjectKind::Table,
                        };
                        let is_schema_move =
                            r.old_id.schema != r.new_id.schema && r.old_id.name == r.new_id.name;
                        let reason = if is_schema_move {
                            format!(
                                "Moving baseline relation {} to schema {} (SET SCHEMA) breaks schema-qualified and search_path-dependent application queries",
                                r.old_id, r.new_id.schema
                            )
                        } else {
                            format!(
                                "Renaming baseline relation {} to {} breaks running application queries during rolling deployments",
                                r.old_id, r.new_id
                            )
                        };
                        violations.push(Violation {
                            source_range: None,
                            rule_id: "backwards-incompatible-rename",
                            object_kind,
                            object_name: r.old_id.to_string(),
                            tier: ViolationTier::Tier2,
                            reason,
                            recipe: "Use an expand-contract migration: create the new object or view alias first, migrate application readers and writers, and drop the old name in a subsequent deployment.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
                Mutation::AlterTable(a) => match &a.action {
                    AlterTableActionMutation::RenameColumn { from, to } => {
                        let is_preexisting = match pre_state.relations.get(&a.id) {
                            Some(rel) => {
                                rel.generation == 0 && !rel.migration_added_columns.contains(from)
                            }
                            None => !state.baseline_is_available(),
                        };
                        if is_preexisting {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "backwards-incompatible-rename",
                                object_kind: ObjectKind::Table,
                                object_name: a.id.column_name(from),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Renaming baseline column {}.{} to {} breaks running application queries during rolling deployments",
                                    a.id, from, to
                                ),
                                recipe: "Add the new column, dual-write or backfill via a trigger, switch application queries to the new column, and drop the old column in a later deployment.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                    AlterTableActionMutation::DropConstraint { name, .. } => {
                        if let Some(rel) = pre_state.relations.get(&a.id)
                            && rel.generation == 0
                            && let Some(constraint) =
                                pre_state.constraints.get(&(a.id.clone(), name.clone()))
                            && pre_state
                                .baseline_constraints
                                .contains(&(a.id.clone(), name.clone()))
                        {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "destructive-object-drop",
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", a.id, name),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Dropping baseline {:?} constraint '{}' on {} removes a data integrity or key guarantee",
                                    constraint.kind, name, a.id
                                ),
                                recipe: "Verify no application queries, foreign keys, or logical replication consumers rely on this constraint before dropping it.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                    AlterTableActionMutation::SetReplicaIdentity {
                        option:
                            crate::_internal::analysis::mutations::ReplicaIdentityMutation::Nothing,
                    } => {
                        let is_published = state.local.publications.values().any(|overlay| {
                            let crate::_internal::model::replication::PublicationOverlay::Present(
                                pub_state,
                            ) = overlay
                            else {
                                return false;
                            };
                            match &pub_state.scope {
                                crate::_internal::analysis::facts::PublicationScope::AllTables {
                                    except,
                                } => !except.iter().any(|entry| {
                                    crate::_internal::rules::replication::except_entry_matches_table(
                                        entry,
                                        &a.id,
                                        state.creation_schema().unwrap_or("public"),
                                    )
                                }),
                                crate::_internal::analysis::facts::PublicationScope::Explicit(
                                    objs,
                                ) => objs.iter().any(|obj| match obj {
                                    crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                        name,
                                        ..
                                    } => {
                                        name.name.resolve() == a.id.name
                                            && name
                                                .schema
                                                .as_ref()
                                                .is_none_or(|s| s.resolve() == a.id.schema)
                                    }
                                    crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables {
                                        schema,
                                        ..
                                    } => schema == &a.id.schema,
                                    _ => false,
                                }),
                            }
                        });
                        if is_published {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "destructive-object-drop",
                                object_kind: ObjectKind::Table,
                                object_name: a.id.to_string(),
                                tier: ViolationTier::Tier1,
                                reason: format!(
                                    "Setting REPLICA IDENTITY NOTHING on published table {} breaks UPDATE and DELETE logical replication",
                                    a.id
                                ),
                                recipe: "Keep REPLICA IDENTITY DEFAULT (with a PRIMARY KEY), USING INDEX, or FULL on tables included in logical replication publications.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                    AlterTableActionMutation::SetTableOptions { attributes } => {
                        let disables_autovacuum = attributes.iter().any(|opt| {
                            opt.name.eq_ignore_ascii_case("autovacuum_enabled")
                                && opt.value.as_deref().is_some_and(|v| {
                                    crate::_internal::analysis::settings::parse_guc_boolean(
                                        v.trim(),
                                    ) == Some(false)
                                })
                        });
                        if disables_autovacuum {
                            let known_rel = pre_state.relations.get(&a.id);
                            let is_temp = known_rel.is_some_and(|r| {
                                r.persistence
                                    == crate::_internal::model::relation::Persistence::Temporary
                            });
                            if !is_temp {
                                let rows = known_rel
                                    .and_then(|r| state.effective_estimated_rows(&a.id, r))
                                    .unwrap_or(config.default_rows);
                                let tier = if known_rel.is_some()
                                    && rows >= config.rule_tier1_threshold(self.id())
                                {
                                    ViolationTier::Tier1
                                } else {
                                    ViolationTier::Tier2
                                };
                                violations.push(Violation {
                                    source_range: None,
                                    rule_id: "destructive-object-drop",
                                    object_kind: ObjectKind::Table,
                                    object_name: a.id.to_string(),
                                    tier,
                                    reason: format!(
                                        "Disabling autovacuum (autovacuum_enabled = false) on {} risks severe table bloat and transaction ID wraparound outage",
                                        a.id
                                    ),
                                    recipe: "Keep autovacuum enabled and tune per-table scale_factor/cost_limit instead of disabling autovacuum.",
                                    dedup_key: None,
                                    sql: None,
                                });
                            }
                        }
                    }
                    AlterTableActionMutation::SetStatistics { column, target }
                        if *target == Some(0) =>
                    {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: "destructive-object-drop",
                            object_kind: ObjectKind::Table,
                            object_name: a.id.column_name(column),
                            tier: ViolationTier::Tier2,
                            reason: format!(
                                "Setting STATISTICS 0 on {}.{} disables ANALYZE statistics collection and can cause severe query-plan regressions",
                                a.id, column
                            ),
                            recipe: "Use a positive statistics target (default is -1 / 100) unless disabling statistics on this column is explicitly required.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                    AlterTableActionMutation::DropNotNull { column } => {
                        if let Some(rel) = pre_state.relations.get(&a.id)
                            && rel.generation == 0
                            && !rel.migration_added_columns.contains(column)
                            && rel.get_column(column).is_some_and(|c| !c.is_nullable)
                        {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "destructive-object-drop",
                                object_kind: ObjectKind::Table,
                                object_name: a.id.column_name(column),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Dropping NOT NULL from baseline column {}.{} allows NULL values that existing application consumers may not handle",
                                    a.id, column
                                ),
                                recipe: "Ensure all downstream application readers and deserializers handle NULL values for this column before dropping NOT NULL.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                    AlterTableActionMutation::SetDefault {
                        column,
                        default: None,
                    } => {
                        if let Some(rel) = pre_state.relations.get(&a.id)
                            && rel.persistence
                                != crate::_internal::model::relation::Persistence::Temporary
                            && rel.generation == 0
                            && !rel.migration_added_columns.contains(column)
                            && rel.get_column(column).is_some_and(|c| {
                                !c.is_nullable
                                    && c.generated != Some(true)
                                    && (c.default.is_some() || c.default_expr_text.is_some())
                            })
                        {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "destructive-object-drop",
                                object_kind: ObjectKind::Table,
                                object_name: a.id.column_name(column),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Dropping DEFAULT from baseline NOT NULL column {}.{} causes N-1 INSERT statements omitting this column to fail with SQLSTATE 23502",
                                    a.id, column
                                ),
                                recipe: "Update all application writers to supply explicit values for this column before dropping its DEFAULT.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                    _ => {}
                },
                Mutation::AlterSchema(
                    crate::_internal::analysis::mutations::AlterSchemaMutation::Rename {
                        old_name,
                        new_name,
                    },
                ) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: "backwards-incompatible-rename",
                        object_kind: ObjectKind::Schema,
                        object_name: old_name.clone(),
                        tier: ViolationTier::Tier2,
                        reason: format!(
                            "Renaming schema {} to {} breaks running application queries referencing the old schema",
                            old_name, new_name
                        ),
                        recipe: "Coordinate schema renames with search_path and application config updates during a planned cutover.",
                        dedup_key: None,
                        sql: None,
                    });
                }
                Mutation::AlterFunction(a) => match &a.action {
                    crate::_internal::analysis::facts::AlterFunctionAction::Rename {
                        to, ..
                    } => {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: "backwards-incompatible-rename",
                            object_kind: ObjectKind::Function,
                            object_name: a.id.to_string(),
                            tier: ViolationTier::Tier2,
                            reason: format!(
                                "Renaming function {} to {} breaks running callers referencing the old function name",
                                a.id, to
                            ),
                            recipe: "Create a wrapper function under the new name, migrate callers, and drop the old function in a subsequent deployment.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                    crate::_internal::analysis::facts::AlterFunctionAction::SchemaChange {
                        new_schema,
                    } if a.id.schema != *new_schema => {
                        let moved_id = crate::_internal::ast::identifiers::ObjectId::new(
                            new_schema, &a.id.name,
                        );
                        let is_preexisting = state.baseline_functions.contains(&a.id)
                            || state.baseline_functions.contains(&moved_id)
                            || (!state.baseline_is_available()
                                && !pre_state.functions.contains_key(&a.id));
                        if is_preexisting {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "backwards-incompatible-rename",
                                object_kind: ObjectKind::Function,
                                object_name: a.id.to_string(),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Moving baseline routine {} to schema {} (SET SCHEMA) breaks schema-qualified and search_path-dependent callers",
                                    a.id, new_schema
                                ),
                                recipe: "Create a compatibility wrapper in the original schema, migrate callers, and drop the old routine later.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                    _ => {}
                },
                Mutation::RenameType(r) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: "backwards-incompatible-rename",
                        object_kind: ObjectKind::Type,
                        object_name: r.old_id.to_string(),
                        tier: ViolationTier::Tier2,
                        reason: format!(
                            "Renaming type {} to {} breaks queries and casts referencing the old type name",
                            r.old_id, r.new_id
                        ),
                        recipe: "Coordinate type renames with application deployments or use a compatibility alias.",
                        dedup_key: None,
                        sql: None,
                    });
                }
                Mutation::RenameDomain(r) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: "backwards-incompatible-rename",
                        object_kind: ObjectKind::Domain,
                        object_name: r.old_id.to_string(),
                        tier: ViolationTier::Tier2,
                        reason: format!(
                            "Renaming domain {} to {} breaks queries and casts referencing the old domain name",
                            r.old_id, r.new_id
                        ),
                        recipe: "Coordinate domain renames with application deployments.",
                        dedup_key: None,
                        sql: None,
                    });
                }
                Mutation::AlterRole(a) => {
                    if let Some(new_name) = &a.rename_to {
                        let old_name = match &a.name {
                            crate::_internal::analysis::facts::RoleFact::Named { name, .. } => {
                                name.as_str()
                            }
                            _ => "role",
                        };
                        violations.push(Violation {
                            source_range: None,
                            rule_id: "backwards-incompatible-rename",
                            object_kind: ObjectKind::Role,
                            object_name: old_name.to_string(),
                            tier: ViolationTier::Tier2,
                            reason: format!(
                                "Renaming role {} to {} breaks connection strings and SET ROLE statements using the old name",
                                old_name, new_name
                            ),
                            recipe: "Create the new role, grant equivalent privileges, migrate application credentials, and drop the old role later.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
                Mutation::AlterType(a) => match &a.action {
                    AlterTypeActionMutation::RenameValue {
                        old_value: from,
                        new_value: to,
                    }
                    | AlterTypeActionMutation::RenameAttribute {
                        old_name: from,
                        new_name: to,
                        ..
                    } => {
                        let is_preexisting = pre_state
                            .types
                            .get(&a.id)
                            .map(|ty| ty.generation == 0)
                            .unwrap_or(!state.baseline_is_available());
                        if is_preexisting {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "backwards-incompatible-rename",
                                object_kind: ObjectKind::Type,
                                object_name: a.id.to_string(),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Renaming baseline type member '{}' to '{}' on {} breaks running application instances expecting the old name",
                                    from, to, a.id
                                ),
                                recipe: "Add the new enum value or attribute first, update application code to use the new name, and retire the old name after rollout completes.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                    _ => {}
                },
                Mutation::DropView(d) => {
                    for id in &d.ids {
                        let is_preexisting = pre_state
                            .relations
                            .get(id)
                            .map(|rel| rel.generation == 0)
                            .unwrap_or(!state.baseline_is_available());
                        if is_preexisting {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "destructive-object-drop",
                                object_kind: ObjectKind::View,
                                object_name: id.to_string(),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Dropping baseline view {} removes a queryable relation that application code may depend on",
                                    id
                                ),
                                recipe: "Verify all application queries have stopped reading from this view before dropping it.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                }
                Mutation::DropMaterializedView(d) => {
                    for id in &d.ids {
                        let known_rel = pre_state.relations.get(id);
                        let is_preexisting = known_rel
                            .map(|rel| rel.generation == 0)
                            .unwrap_or(!state.baseline_is_available());
                        if is_preexisting {
                            let object_kind = match known_rel.map(|rel| &rel.kind) {
                                Some(crate::_internal::model::relation::RelationKind::View) => {
                                    ObjectKind::View
                                }
                                _ => ObjectKind::MaterializedView,
                            };
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "destructive-object-drop",
                                object_kind,
                                object_name: id.to_string(),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Dropping baseline view {} removes a queryable relation that application code may depend on",
                                    id
                                ),
                                recipe: "Verify all application queries have stopped reading from this view before dropping it.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                }
                Mutation::DropFunction(_)
                | Mutation::DropProcedure(_)
                | Mutation::DropAggregate(_)
                | Mutation::DropRoutine(_) => {
                    let mut dropped_baseline: Vec<crate::_internal::ast::identifiers::ObjectId> = pre_state
                        .functions
                        .keys()
                        .filter(|id| {
                            state.baseline_functions.contains(*id)
                                && !matches!(
                                    state.local.functions.get(*id),
                                    Some(crate::_internal::model::function::FunctionOverlay::Present(_))
                                )
                        })
                        .cloned()
                        .collect();
                    dropped_baseline.sort();
                    let drop_tier = if state.baseline_is_available()
                        && !state.baseline_routine_dependencies_complete
                    {
                        ViolationTier::Tier2
                    } else {
                        ViolationTier::Tier3
                    };
                    for id in dropped_baseline {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: "destructive-object-drop",
                            object_kind: ObjectKind::Function,
                            object_name: id.to_string(),
                            tier: drop_tier.clone(),
                            reason: format!(
                                "Dropping baseline routine {} may break application callers or external triggers",
                                id
                            ),
                            recipe: "Verify all application callers and external jobs have stopped invoking this routine before dropping it.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
                Mutation::SetReloptions { id, attributes, .. } => {
                    let disables_autovacuum = attributes.iter().any(|opt| {
                        opt.name.eq_ignore_ascii_case("autovacuum_enabled")
                            && opt.value.as_deref().is_some_and(|v| {
                                crate::_internal::analysis::settings::parse_guc_boolean(v.trim())
                                    == Some(false)
                            })
                    });
                    if disables_autovacuum {
                        let known_rel = pre_state.relations.get(id);
                        let is_temp = known_rel.is_some_and(|r| {
                            r.persistence
                                == crate::_internal::model::relation::Persistence::Temporary
                        });
                        if !is_temp {
                            let rows = known_rel
                                .and_then(|r| state.effective_estimated_rows(id, r))
                                .unwrap_or(config.default_rows);
                            let tier = if known_rel.is_some()
                                && rows >= config.rule_tier1_threshold(self.id())
                            {
                                ViolationTier::Tier1
                            } else {
                                ViolationTier::Tier2
                            };
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "destructive-object-drop",
                                object_kind: ObjectKind::MaterializedView,
                                object_name: id.to_string(),
                                tier,
                                reason: format!(
                                    "Disabling autovacuum (autovacuum_enabled = false) on {} risks severe table bloat and transaction ID wraparound outage",
                                    id
                                ),
                                recipe: "Keep autovacuum enabled and tune per-table scale_factor/cost_limit instead of disabling autovacuum.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                }
                Mutation::AlterViewFamily(avf) => {
                    for action in &avf.actions {
                        match action {
                            Mutation::Rename(r) if r.old_id != r.new_id => {
                                let known_rel = pre_state.relations.get(&r.old_id);
                                let is_preexisting = known_rel
                                    .map(|rel| rel.generation == 0)
                                    .unwrap_or(!state.baseline_is_available());
                                if is_preexisting {
                                    let object_kind = match avf.kind {
                                        crate::_internal::model::relation::RelationKind::MaterializedView => {
                                            ObjectKind::MaterializedView
                                        }
                                        _ => ObjectKind::View,
                                    };
                                    let is_schema_move = r.old_id.schema != r.new_id.schema
                                        && r.old_id.name == r.new_id.name;
                                    let reason = if is_schema_move {
                                        format!(
                                            "Moving baseline view {} to schema {} (SET SCHEMA) breaks schema-qualified and search_path-dependent application queries",
                                            r.old_id, r.new_id.schema
                                        )
                                    } else {
                                        format!(
                                            "Renaming baseline view {} to {} breaks running application queries during rolling deployments",
                                            r.old_id, r.new_id
                                        )
                                    };
                                    violations.push(Violation {
                                        source_range: None,
                                        rule_id: "backwards-incompatible-rename",
                                        object_kind,
                                        object_name: r.old_id.to_string(),
                                        tier: ViolationTier::Tier2,
                                        reason,
                                        recipe: "Create a compatibility view in the original schema/name, migrate callers, and drop the old view in a subsequent deployment.",
                                        dedup_key: None,
                                        sql: None,
                                    });
                                }
                            }
                            Mutation::SetReloptions { id, attributes, .. } => {
                                let disables_autovacuum = attributes.iter().any(|opt| {
                                    opt.name.eq_ignore_ascii_case("autovacuum_enabled")
                                        && opt.value.as_deref().is_some_and(|v| {
                                            crate::_internal::analysis::settings::parse_guc_boolean(
                                                v.trim(),
                                            ) == Some(false)
                                        })
                                });
                                if disables_autovacuum {
                                    let known_rel = pre_state.relations.get(id);
                                    let is_temp = known_rel.is_some_and(|r| {
                                        r.persistence
                                            == crate::_internal::model::relation::Persistence::Temporary
                                    });
                                    if !is_temp {
                                        let rows = known_rel
                                            .and_then(|r| state.effective_estimated_rows(id, r))
                                            .unwrap_or(config.default_rows);
                                        let tier = if known_rel.is_some()
                                            && rows >= config.rule_tier1_threshold(self.id())
                                        {
                                            ViolationTier::Tier1
                                        } else {
                                            ViolationTier::Tier2
                                        };
                                        violations.push(Violation {
                                            source_range: None,
                                            rule_id: "destructive-object-drop",
                                            object_kind: ObjectKind::MaterializedView,
                                            object_name: id.to_string(),
                                            tier,
                                            reason: format!(
                                                "Disabling autovacuum (autovacuum_enabled = false) on {} risks severe table bloat and transaction ID wraparound outage",
                                                id
                                            ),
                                            recipe: "Keep autovacuum enabled and tune per-table scale_factor/cost_limit instead of disabling autovacuum.",
                                            dedup_key: None,
                                            sql: None,
                                        });
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Mutation::AlterSequence(a) => {
                    if let Some(
                        crate::_internal::analysis::mutations::AlterSequenceActionMutation::SetSchema(
                            new_id,
                        ),
                    ) = &a.action
                        && a.id.schema != new_id.schema
                    {
                        let is_preexisting = pre_state
                            .sequences
                            .get(&a.id)
                            .map(|seq| seq.generation == 0)
                            .unwrap_or(!state.baseline_is_available());
                        if is_preexisting {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "backwards-incompatible-rename",
                                object_kind: ObjectKind::Sequence,
                                object_name: a.id.to_string(),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Moving baseline sequence {} to schema {} (SET SCHEMA) breaks schema-qualified nextval/currval references",
                                    a.id, new_id.schema
                                ),
                                recipe: "Coordinate sequence schema moves with application queries and column default expressions.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                }
                Mutation::AlterExtension(a) => {
                    if let crate::_internal::analysis::mutations::AlterExtensionActionMutation::SetSchema {
                        new_schema,
                    } = &a.action
                    {
                        let is_preexisting = pre_state
                            .extensions
                            .get(&a.name)
                            .map(|ext| {
                                ext.generation == 0
                                    && ext.schema.as_deref() != Some(new_schema.as_str())
                            })
                            .unwrap_or(!state.baseline_is_available());
                        if is_preexisting {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: "backwards-incompatible-rename",
                                object_kind: ObjectKind::Extension,
                                object_name: a.name.clone(),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Moving extension {} to schema {} (SET SCHEMA) breaks callers referencing extension types, operators, or functions by schema",
                                    a.name, new_schema
                                ),
                                recipe: "Update search_path and schema-qualified extension references before relocating an installed extension.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                }
                Mutation::DropOwned(drop_owned) => {
                    let role_names: Vec<String> = drop_owned
                        .roles
                        .iter()
                        .map(|r| match r {
                            crate::_internal::analysis::facts::RoleFact::Named { name, .. } => {
                                name.clone()
                            }
                            crate::_internal::analysis::facts::RoleFact::CurrentUser => {
                                state.local.current_role.clone()
                            }
                            crate::_internal::analysis::facts::RoleFact::SessionUser => {
                                state.local.session_role.clone()
                            }
                            crate::_internal::analysis::facts::RoleFact::CurrentRole => {
                                state.local.current_role.clone()
                            }
                            crate::_internal::analysis::facts::RoleFact::Unknown => {
                                "unknown".to_string()
                            }
                        })
                        .collect();
                    let owns_known_objects = pre_state
                        .relations
                        .values()
                        .any(|rel| role_names.iter().any(|r| r == &rel.owner.name));
                    let tier = if drop_owned.cascade || owns_known_objects {
                        ViolationTier::Tier1
                    } else {
                        ViolationTier::Tier2
                    };
                    let roles_label = role_names.join(", ");
                    let reason = if drop_owned.cascade {
                        format!(
                            "DROP OWNED BY {} CASCADE irreversibly drops every object owned by those roles and all dependent objects",
                            roles_label
                        )
                    } else if owns_known_objects {
                        format!(
                            "DROP OWNED BY {} irreversibly drops tables/objects owned by those roles in the current database",
                            roles_label
                        )
                    } else {
                        format!(
                            "DROP OWNED BY {} drops all objects and privileges owned by those roles in the current database",
                            roles_label
                        )
                    };
                    violations.push(Violation {
                        source_range: None,
                        rule_id: "destructive-object-drop",
                        object_kind: ObjectKind::Role,
                        object_name: roles_label,
                        tier,
                        reason,
                        recipe: "Run REASSIGN OWNED BY <role> TO <new_owner> before DROP OWNED BY so tables and other objects are not silently destroyed.",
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

/// Checks if a type change represents actual data loss (narrowing), not just a rewrite.
/// This is used by ReversibilityRule to distinguish between "safe widening" (e.g., INT->BIGINT)
/// and genuinely lossy changes (e.g., BIGINT->INT, VARCHAR(255)->VARCHAR(50), TEXT->VARCHAR(n)).
fn is_type_change_lossy(old_type: &str, new_type: &str, catalogue: &BuiltinTypeCatalogue) -> bool {
    let old_parsed = ParsedDataType::parse(old_type, catalogue);
    let new_parsed = ParsedDataType::parse(new_type, catalogue);
    old_parsed.is_lossy_narrowing_to(&new_parsed)
}

pub(crate) struct GeneralCascadeRule;

impl Rule for GeneralCascadeRule {
    fn id(&self) -> &'static str {
        "destructive-general-cascade"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Using CASCADE on DROP operations can silently delete dependent objects. Explicitly drop dependencies to avoid accidental data loss."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::DropView(d) => d.cascade,
            Mutation::DropMaterializedView(d) => d.cascade,
            Mutation::DropSequence(d) => d.cascade,
            Mutation::DropDomain(d) => d.cascade,
            Mutation::DropFunction(d) => d.cascade,
            Mutation::DropProcedure(d) => d.cascade,
            Mutation::DropRoutine(d) => d.cascade,
            Mutation::DropAggregate(d) => d.cascade,
            Mutation::DropCast(d) => d.cascade,
            Mutation::DropExtension(d) => d.cascade,
            Mutation::DropPublication(d) => d.cascade,
            Mutation::AlterType(a) => matches!(
                a.action,
                AlterTypeActionMutation::DropAttribute { cascade: true, .. }
                    | AlterTypeActionMutation::AlterAttributeType { cascade: true, .. }
            ),
            _ => false,
        }
    }

    /// Flags CASCADE on drops of objects that can silently remove dependents.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mutation = context.mutation();
        let cascade_info: Option<(ObjectKind, String)> = match mutation {
            Mutation::DropView(d) if d.cascade => Some((
                ObjectKind::View,
                d.ids
                    .iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
            Mutation::DropMaterializedView(d) if d.cascade => Some((
                ObjectKind::MaterializedView,
                d.ids
                    .iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
            Mutation::DropSequence(d) if d.cascade => Some((
                ObjectKind::Sequence,
                d.ids
                    .iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
            Mutation::DropDomain(d) if d.cascade => Some((
                ObjectKind::Domain,
                d.ids
                    .iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
            Mutation::DropFunction(d) if d.cascade => {
                Some((ObjectKind::Function, "function".to_string()))
            }
            Mutation::DropProcedure(d) if d.cascade => {
                Some((ObjectKind::Procedure, "procedure".to_string()))
            }
            Mutation::DropAggregate(d) if d.cascade => {
                Some((ObjectKind::Function, "aggregate".to_string()))
            }
            Mutation::DropRoutine(d) if d.cascade => {
                Some((ObjectKind::Function, "routine".to_string()))
            }
            Mutation::DropCast(d)
                if d.cascade && *context.result() != MutationResult::NoOp =>
            {
                Some((
                    ObjectKind::Type,
                    format!("({} AS {})", d.source_type, d.target_type),
                ))
            }
            Mutation::DropPublication(d) if d.cascade => {
                Some((ObjectKind::Publication, d.names.join(", ")))
            }
            Mutation::DropExtension(d) if d.cascade => {
                Some((ObjectKind::Extension, d.names.join(", ")))
            }
            Mutation::AlterType(a) => match &a.action {
                crate::_internal::analysis::mutations::AlterTypeActionMutation::DropAttribute {
                    cascade,
                    ..
                }
                | crate::_internal::analysis::mutations::AlterTypeActionMutation::AlterAttributeType {
                    cascade,
                    ..
                } if *cascade => Some((ObjectKind::Type, a.id.to_string())),
                _ => None,
            },
            _ => None,
        };

        if let Some((object_kind, object_name)) = cascade_info {
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind,
                object_name,
                tier: self.default_tier(),
                reason: "Destructive CASCADE operation detected".to_string(),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            }];
        }
        vec![]
    }
}

pub(crate) struct TypeChangeRewriteRule;

impl TypeChangeRewriteRule {
    /// True when PostgreSQL can change the type without rewriting the table:
    /// same identity or compatible text/numeric widening.
    pub(crate) fn is_type_change_safe(
        old_type: &str,
        new_type: &str,
        pg_version: u32,
        catalogue: &BuiltinTypeCatalogue,
        timezone_is_utc: bool,
    ) -> bool {
        let old_dt = ParsedDataType::parse(old_type, catalogue);
        let new_dt = ParsedDataType::parse(new_type, catalogue);

        // Two spellings of one catalog type carrying one modifier are one type. An
        // array renders with a single `[]` whatever the declaration carried.
        if TypeIdentity::from_syntax(&old_dt).render()
            == TypeIdentity::from_syntax(&new_dt).render()
            && old_dt.raw_typmods() == new_dt.raw_typmods()
        {
            return true;
        }

        // Only a variable-length target can lengthen without a rewrite. `char`
        // is blank-padded and its length coercion has no support function, so
        // every `character(n)` change re-encodes each value.
        let fixed_char = |parsed: &ParsedDataType| parsed.is_named("bpchar");
        if old_dt.array_dimensions == 0
            && new_dt.array_dimensions == 0
            && old_dt.is_text_like()
            && new_dt.is_text_like()
            && !fixed_char(&old_dt)
            && !fixed_char(&new_dt)
        {
            if new_dt.is_named("text") || !new_dt.has_typmod() {
                return true;
            }
            if let (Some(old_limit), Some(new_limit)) =
                (old_dt.character_limit(), new_dt.character_limit())
                && old_limit <= new_limit
            {
                return true;
            }
        }

        // A numeric keeps its digits when precision rises and the scale is
        // unchanged, or when the constraint is dropped entirely. Changing the
        // scale re-encodes every value.
        if pg_version >= 120_000
            && old_dt.array_dimensions == 0
            && new_dt.array_dimensions == 0
            && old_dt.is_exact_numeric()
            && new_dt.is_exact_numeric()
        {
            match (old_dt.numeric_params(), new_dt.numeric_params()) {
                (_, None) => return true,
                (Some((old_p, old_s)), Some((new_p, new_s)))
                    if new_p >= old_p && new_s == old_s =>
                {
                    return true;
                }
                _ => {}
            }
        }

        // Temporal types (timestamp, timestamptz, time, timetz, interval) and
        // varbit widen precision without a table rewrite when the new precision
        // is unbounded or >= the old precision.
        let parse_single_typmod =
            |dt: &ParsedDataType| -> Option<i32> { dt.raw_typmods()?.trim().parse::<i32>().ok() };
        if old_dt.array_dimensions == 0 && new_dt.array_dimensions == 0 {
            let canon_temporal = |dt: &ParsedDataType| -> &'static str {
                let raw = TypeIdentity::from_syntax(dt).render();
                let s = raw.strip_prefix("pg_catalog.").unwrap_or(&raw);
                let s = s.split('(').next().unwrap_or(s).trim();
                match s {
                    "timestamp" | "timestamp without time zone" => "timestamp",
                    "timestamptz" | "timestamp with time zone" => "timestamptz",
                    "time" | "time without time zone" => "time",
                    "timetz" | "time with time zone" => "timetz",
                    "interval" => "interval",
                    "varbit" | "bit varying" => "varbit",
                    "cidr" => "cidr",
                    "inet" => "inet",
                    _ => "",
                }
            };
            let old_kind = canon_temporal(&old_dt);
            let new_kind = canon_temporal(&new_dt);
            let temporal_precision_widens = || -> bool {
                if new_dt.raw_typmods().is_none() {
                    return true;
                }
                match (parse_single_typmod(&old_dt), parse_single_typmod(&new_dt)) {
                    (Some(old_p), Some(new_p)) => old_p <= new_p,
                    (None, Some(new_p)) => new_p >= 6,
                    _ => false,
                }
            };
            if !old_kind.is_empty()
                && old_kind == new_kind
                && matches!(
                    old_kind,
                    "timestamp" | "timestamptz" | "time" | "timetz" | "interval"
                )
                && temporal_precision_widens()
            {
                return true;
            }
            // cidr -> inet is binary-coercible in PostgreSQL (zero table rewrite).
            if old_kind == "cidr" && new_kind == "inet" {
                return true;
            }
            // text/varchar <-> citext is binary-coercible (WITHOUT FUNCTION cast in citext extension).
            let strip_schema = |raw: &str| -> String {
                let s = raw.trim().to_ascii_lowercase();
                let s = s.rsplit('.').next().unwrap_or(&s).trim().trim_matches('"');
                s.split('(').next().unwrap_or(s).trim().to_string()
            };
            let old_bare = strip_schema(old_type);
            let new_bare = strip_schema(new_type);
            if (old_bare == "citext"
                && matches!(new_bare.as_str(), "text" | "varchar" | "character varying")
                && new_dt.raw_typmods().is_none())
                || (new_bare == "citext"
                    && matches!(old_bare.as_str(), "text" | "varchar" | "character varying"))
            {
                return true;
            }
            let old_is_bit = matches!(old_dt.canonical_name(), "bit" | "character")
                && old_dt.canonical_name() == "bit";
            // PostgreSQL only skips heap rewrite for unbounded `bit(n) -> varbit`,
            // never for bounded `bit(n) -> varbit(m)`.
            if old_is_bit && new_kind == "varbit" && new_dt.raw_typmods().is_none() {
                return true;
            }
            if old_kind == "varbit" && new_kind == "varbit" {
                if new_dt.raw_typmods().is_none() {
                    return true;
                }
                if let (Some(old_n), Some(new_n)) =
                    (parse_single_typmod(&old_dt), parse_single_typmod(&new_dt))
                    && old_n <= new_n
                {
                    return true;
                }
            }
            // PG 12+ skips the table rewrite when converting between timestamp
            // and timestamptz if the session TimeZone is UTC and precision does
            // not narrow.
            if pg_version >= 120_000
                && timezone_is_utc
                && matches!(
                    (old_kind, new_kind),
                    ("timestamp", "timestamptz") | ("timestamptz", "timestamp")
                )
                && temporal_precision_widens()
            {
                return true;
            }
        }

        false
    }
}

impl Rule for TypeChangeRewriteRule {
    fn id(&self) -> &'static str {
        "type-change-rewrite"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Changing this column type requires a table rewrite. Add a new column, backfill, and swap."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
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
            Mutation::AlterTable(alter)
                if matches!(alter.action, AlterTableActionMutation::SetType { .. })
        ) || matches!(mutation, Mutation::AlterType(_))
    }

    /// Flags `ALTER TABLE ... ALTER COLUMN ... TYPE` changes that are not binary-coercible in PostgreSQL
    /// and therefore require a full table and index rewrite under `ACCESS EXCLUSIVE` lock.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mutation = context.mutation();
        let result = context.result();
        let pre_state = context.pre_state();
        let state = context.state();
        let config = context.config();
        if result.is_conflict()
            && !result
                .conflict_reason()
                .is_some_and(|r| r.starts_with("foreign key constraint cannot be implemented"))
        {
            return vec![];
        }
        // A skipped type change against a present relation can mean that the
        // baseline did not expose enough column/type evidence to mutate state.
        // Keep the rewrite warning conservative in that case; silently
        // dropping it would turn an uncertain ACCESS EXCLUSIVE operation into
        // a false clean result. Other skipped mutations remain non-events.
        if result.is_unresolved()
            && !matches!(
                mutation,
                Mutation::AlterTable(crate::_internal::analysis::mutations::AlterTable {
                    action: AlterTableActionMutation::SetType { .. },
                    ..
                }) | Mutation::AlterType(
                    crate::_internal::analysis::mutations::AlterTypeMutation {
                        action: AlterTypeActionMutation::AlterAttributeType { .. },
                        ..
                    }
                )
            )
        {
            return vec![];
        }

        let mut violations = Vec::new();

        if let Mutation::AlterTable(alter) = mutation
            && let AlterTableActionMutation::SetType {
                column,
                ty,
                has_using,
                using_is_identity_cast,
                has_collation,
            } = &alter.action
        {
            let pg_version = state.pg_version().conservative_num();

            let (is_safe, collation_index_rebuild_only, rows, old_type_str) = match pre_state
                .relations
                .get(&alter.id)
            {
                Some(rel) => {
                    if rel.kind == crate::_internal::model::relation::RelationKind::ForeignTable {
                        return vec![];
                    }
                    // PG 18 virtual generated columns are computed on read and do not rewrite the heap.
                    if rel.generated_columns.get(column).is_some_and(|g| {
                        g.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual
                    }) {
                        return vec![];
                    }
                    let col_info = rel.columns.iter().find(|c| c.name == *column);
                    let old_ty = col_info.and_then(|col| col.data_type.as_ref());
                    let is_citext_transition = old_ty.is_some_and(|o| {
                        let strip = |raw: &str| {
                            let low = raw.trim().to_ascii_lowercase();
                            let tail = low
                                .rsplit('.')
                                .next()
                                .unwrap_or(&low)
                                .trim()
                                .trim_matches('"');
                            tail.split('(').next().unwrap_or(tail).trim().to_string()
                        };
                        let ob = strip(o);
                        let nb = strip(ty);
                        (ob == "citext"
                            && matches!(nb.as_str(), "text" | "varchar" | "character varying"))
                            || (nb == "citext"
                                && matches!(ob.as_str(), "text" | "varchar" | "character varying"))
                    });
                    let collation_rebuilds_index = (*has_collation || is_citext_transition)
                            && state.local.graph.edges().iter().any(|edge| {
                                state.dependency_edge_is_current(edge)
                                    && state.local.graph.resolve_rename(&edge.referenced)
                                        == &alter.id
                                    && matches!(
                                        &edge.kind,
                                        crate::_internal::rules::DependencyKind::IndexOnRelation {
                                            definition,
                                            dependency_columns,
                                            dependency_columns_known,
                                            ..
                                        } if definition.key_column_names().iter().any(|k| k == column)
                                            || dependency_columns.iter().any(|k| k == column)
                                            || definition.included.iter().any(|k| matches!(&k.kind, crate::_internal::model::index::IndexKeyKind::Column(c) if c == column))
                                            || (!dependency_columns_known && (
                                                definition.keys.iter().any(|k| {
                                                    matches!(
                                                        &k.kind,
                                                        crate::_internal::model::index::IndexKeyKind::Expression(Some(ir))
                                                            if ir.referenced_columns().is_some_and(|cols| cols.contains(column))
                                                    )
                                                })
                                                || matches!(
                                                    &definition.predicate,
                                                    crate::_internal::model::index::IndexPredicate::Parsed(ir)
                                                        | crate::_internal::model::index::IndexPredicate::Catalog(ir)
                                                        if ir.referenced_columns().is_some_and(|cols| cols.contains(column))
                                                )
                                            ))
                                    )
                            });

                    // A non-identity USING expression forces a full table rewrite; an identity cast
                    // (`USING col::target_type`) follows PostgreSQL's binary-coercible rewrite check.
                    // Changing a column's collation rebuilds any dependent index under AccessExclusiveLock.
                    let type_safe = (!has_using || *using_is_identity_cast)
                        && old_ty
                            .map(|o| {
                                // Identical type or identical domain (even with CHECK) is a metadata no-op.
                                // Compare resolved identities first so quoted mixed-case domains (e.g.
                                // `public."Positive"` vs `public."positive"`) are never folded together.
                                let resolved_old = col_info
                                    .and_then(|c| c.type_id.clone())
                                    .or_else(|| state.resolve_type_reference(o));
                                let resolved_new = state.resolve_type_reference(ty);
                                let same_resolved_type = match (&resolved_old, &resolved_new) {
                                    (Some(ro), Some(rn)) => ro == rn,
                                    (None, None) => o.trim() == ty.trim(),
                                    _ => false,
                                };
                                if same_resolved_type {
                                    return true;
                                }
                                let unwrapped_old = state.unwrap_domain_base_type(o, false);
                                let unwrapped_new = state.unwrap_domain_base_type(ty, true);
                                Self::is_type_change_safe(
                                    &unwrapped_old,
                                    &unwrapped_new,
                                    pg_version,
                                    state.builtin_types(),
                                    state.effective_timezone_is_utc(),
                                )
                            })
                            .unwrap_or(false);
                    (
                        type_safe && !collation_rebuilds_index,
                        type_safe && collation_rebuilds_index,
                        rel.estimated_rows.unwrap_or(config.default_rows),
                        old_ty.cloned().unwrap_or_else(|| "unknown".to_string()),
                    )
                }
                None => (false, false, config.default_rows, "unknown".to_string()),
            };

            if !is_safe {
                let tier1_threshold = config.rule_tier1_threshold(self.id());
                let tier2_threshold = config.rule_tier2_threshold(self.id());

                let tier = if rows >= tier1_threshold {
                    ViolationTier::Tier1
                } else if rows >= tier2_threshold {
                    ViolationTier::Tier2
                } else {
                    ViolationTier::Tier3
                };
                let unknown_row_count =
                    !state.baseline_is_available() && !pre_state.relations.contains_key(&alter.id);
                let suffix = if unknown_row_count {
                    crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX
                } else {
                    ""
                };

                if collation_index_rebuild_only {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: "indexed-collation-rebuild",
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.column_name(column),
                        tier,
                        reason: format!(
                            "Changing column {}.{} collation rebuilds dependent indexes under ACCESS EXCLUSIVE lock (no table heap rewrite){}",
                            alter.id, column, suffix
                        ),
                        recipe: "Rebuilding indexes due to a collation change acquires ACCESS EXCLUSIVE lock on the table. Consider adding a new column with the target collation, backfilling, building a CONCURRENTLY index, and swapping columns.",
                        dedup_key: None,
                        sql: None,
                    });
                } else if is_type_change_lossy(&old_type_str, ty, state.builtin_types()) {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.column_name(column),
                        tier,
                        reason: format!(
                            "Changing column {}.{} type from {} to {} truncates data (lossy narrowing){}",
                            alter.id, column, old_type_str, ty, suffix
                        ),
                        recipe: "Narrowing a data type may cause data truncation. Consider adding a new column, backfilling, and then dropping the old one.",
                        dedup_key: None,
                        sql: None,
                    });
                } else {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: alter.id.column_name(column),
                        tier,
                        reason: format!(
                            "Changing column {}.{} type from {} to {} causes a table rewrite{}",
                            alter.id, column, old_type_str, ty, suffix
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
        }

        if let Mutation::AlterType(alter) = mutation
            && let AlterTypeActionMutation::AlterAttributeType {
                name, data_type, ..
            } = &alter.action
        {
            let field_type = pre_state
                .types
                .get(&alter.id)
                .and_then(|ty| match &ty.kind {
                    TypeKind::Composite { fields } => fields
                        .iter()
                        .find(|field| field.name == *name)
                        .map(|field| field.data_type.as_str()),
                    _ => None,
                });
            let mut rows: Option<u64> = None;
            let mut rewrites_typed_table = false;
            if let Some(old_type) = field_type {
                for relation in pre_state.relations.values() {
                    if relation.of_type.as_ref() == Some(&alter.id) && relation.has_column(name) {
                        rewrites_typed_table = true;
                        let table_rows = relation.estimated_rows.unwrap_or(config.default_rows);
                        rows = Some(rows.map_or(table_rows, |current| current.max(table_rows)));
                    }
                }
                if rewrites_typed_table
                    && !Self::is_type_change_safe(
                        old_type,
                        data_type,
                        state.pg_version().conservative_num(),
                        state.builtin_types(),
                        state.effective_timezone_is_utc(),
                    )
                {
                    let rows = rows.unwrap_or(config.default_rows);
                    let tier = if rows >= config.rule_tier1_threshold(self.id()) {
                        ViolationTier::Tier1
                    } else if rows >= config.rule_tier2_threshold(self.id()) {
                        ViolationTier::Tier2
                    } else {
                        ViolationTier::Tier3
                    };
                    let lossy = is_type_change_lossy(old_type, data_type, state.builtin_types());
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Type,
                        object_name: format!("{}.{}", alter.id, name),
                        tier,
                        reason: if lossy {
                            format!(
                                "Changing composite field {}.{} type from {} to {} truncates data (lossy narrowing) and rewrites every typed table",
                                alter.id, name, old_type, data_type
                            )
                        } else {
                            format!(
                                "Changing composite field {}.{} type from {} to {} rewrites every typed table",
                                alter.id, name, old_type, data_type
                            )
                        },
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

pub(crate) struct DropGeneratedExpressionRule;

impl Rule for DropGeneratedExpressionRule {
    fn id(&self) -> &'static str {
        "drop-generated-expression"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Ensure application writers populate this column explicitly after DROP EXPRESSION; restoring a generated column later requires dropping and recreating it."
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
                    AlterTableActionMutation::DropGeneratedExpression { .. }
                )
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::AlterTable(alter) = context.mutation() else {
            return Vec::new();
        };
        let AlterTableActionMutation::DropGeneratedExpression { column, .. } = &alter.action else {
            return Vec::new();
        };
        if let Some(rel) = context.pre_state().relations.get(&alter.id)
            && rel.persistence == crate::_internal::model::relation::Persistence::Temporary
        {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: alter.id.column_name(column),
            tier: self.default_tier(),
            reason: format!(
                "Dropping the generated expression on {}.{} permanently converts it to a regular column; future writes will no longer compute its value automatically",
                alter.id, column
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct BanDropExtensionRule;

impl Rule for BanDropExtensionRule {
    fn id(&self) -> &'static str {
        "ban-drop-extension"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Coordinate DROP EXTENSION outside routine migrations; removing an extension drops all extension-owned types, operators, and functions and can break dependent objects."
    }

    fn evaluates_when_unresolved(
        &self,
        _transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        true
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::DropExtension(_))
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() || context.result().is_noop() {
            return Vec::new();
        }
        let Mutation::DropExtension(d) = context.mutation() else {
            return Vec::new();
        };
        d.names
            .iter()
            .map(|name| Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Extension,
                object_name: name.clone(),
                tier: self.default_tier(),
                reason: format!(
                    "DROP EXTENSION {} removes all extension-owned objects and can break dependent queries or applications",
                    name
                ),
                recipe: self.recipe(),
                dedup_key: Some(format!("{}_{}", self.id(), name)),
                sql: None,
            })
            .collect()
    }
}

pub(crate) struct BanAlterExtensionRule;

impl Rule for BanAlterExtensionRule {
    fn id(&self) -> &'static str {
        "ban-alter-extension"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Coordinate ALTER EXTENSION (UPDATE, SET SCHEMA, ADD/DROP member) with DBA/ops review so shared database-wide extension upgrades do not surprise running applications."
    }

    fn evaluates_when_unresolved(
        &self,
        _transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        true
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::AlterExtension(_))
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::AlterExtension(a) = context.mutation() else {
            return Vec::new();
        };
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Extension,
            object_name: a.name.clone(),
            tier: self.default_tier(),
            reason: format!(
                "ALTER EXTENSION {} modifies a shared database extension and should be coordinated across deployments",
                a.name
            ),
            recipe: self.recipe(),
            dedup_key: Some(format!("{}_{}", self.id(), a.name)),
            sql: None,
        }]
    }
}
