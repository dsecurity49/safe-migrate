//! State transitions for row-level security policies, rewrite rules, table triggers, event triggers, and `CLUSTER`.
//!
//! Validates target relation kinds (for example, rejecting policies on views or materialized views),
//! referenced columns in `USING`/`WITH CHECK`/`WHEN`/`UPDATE OF` clauses, and trigger handler functions.

use super::{AnalysisState, MutationResult, ObjectLookup, RelationOverlay};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::facts::{AlterPolicyActionFact, PolicyCommand, RuleEventFact};
use crate::_internal::analysis::graph::{DependencyEdge, DependencyKind};
use crate::_internal::analysis::mutations::{
    AlterPolicyMutation, AlterRuleMutation, CreatePolicyMutation, CreateRuleMutation,
    CreateTriggerMutation, DropPolicyMutation, DropRuleMutation, DropTriggerMutation,
    RenameTriggerMutation,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::relation::{RelationKind, RuleEnableMode};
use crate::_internal::model::trigger::{TriggerEnableMode, TriggerOverlay, TriggerState};

type TriggerLookup = ObjectLookup;

impl AnalysisState {
    fn trigger_lookup(&self, id: &ObjectId) -> TriggerLookup {
        match self.local.triggers.get(id) {
            Some(TriggerOverlay::Present(_)) => TriggerLookup::Present,
            Some(TriggerOverlay::Dropped) => TriggerLookup::Tombstone,
            None if self.baseline_covers_family_object(
                id,
                crate::_internal::db::cache::CatalogFamily::Triggers,
            ) =>
            {
                TriggerLookup::AuthoritativelyAbsent
            }
            None => TriggerLookup::Unknown,
        }
    }

    fn validate_policy_target_columns(
        &self,
        table: &ObjectId,
        using_columns: Option<&[String]>,
        check_columns: Option<&[String]>,
    ) -> Result<(), MutationResult> {
        let Some(RelationOverlay::Present(rel)) = self.local.relations.get(table) else {
            return Ok(());
        };
        let columns_known = rel.columns_complete
            && (!self.baseline_relation_is_known(table)
                || !rel.columns.is_empty()
                || rel.estimated_rows.is_some());
        if !columns_known {
            return Ok(());
        }
        for col in using_columns
            .into_iter()
            .flatten()
            .chain(check_columns.into_iter().flatten())
        {
            if col.starts_with("\0?~") {
                continue;
            }
            if !rel.has_column(col) {
                return Err(MutationResult::conflict(format!(
                    "column \"{}\" of relation \"{}\" does not exist",
                    col, table
                )));
            }
        }
        Ok(())
    }

    /// Validates and applies `CREATE POLICY`, checking that the target is a table or partitioned table,
    /// verifying referenced roles and columns, and recording the policy on the relation.
    pub(super) fn apply_create_policy(
        &mut self,
        create_policy: &CreatePolicyMutation,
    ) -> MutationResult {
        if let Err(result) = self.ensure_relation_target(
            &create_policy.table,
            |kind| *kind == RelationKind::Table,
            format!("policy relation '{}' does not exist", create_policy.table),
            format!("policy relation '{}' is not a table", create_policy.table),
        ) {
            return result;
        }
        match create_policy.command {
            PolicyCommand::Select | PolicyCommand::Delete
                if create_policy.check_columns.is_some() =>
            {
                return MutationResult::conflict(
                    "WITH CHECK cannot be applied to SELECT or DELETE".to_string(),
                );
            }
            PolicyCommand::Insert if create_policy.using_columns.is_some() => {
                return MutationResult::conflict(
                    "only WITH CHECK expression allowed for INSERT".to_string(),
                );
            }
            _ => {}
        }
        if !create_policy.roles.is_empty()
            && let Err(result) = self.validate_role_facts(&create_policy.roles)
        {
            return result;
        }
        if let Err(result) = self.validate_policy_target_columns(
            &create_policy.table,
            create_policy.using_columns.as_deref(),
            create_policy.check_columns.as_deref(),
        ) {
            return result;
        }

        self.snapshot_relation(&create_policy.table);
        if let Some(RelationOverlay::Present(rel)) =
            self.local.relations.get_mut(&create_policy.table)
        {
            if rel.policies.contains(&create_policy.name) {
                return MutationResult::conflict(format!(
                    "policy '{}' already exists on relation '{}'",
                    create_policy.name, create_policy.table
                ));
            }
            rel.policies.insert(create_policy.name.clone());
            rel.policy_commands
                .insert(create_policy.name.clone(), create_policy.command);
            rel.policy_permissive
                .insert(create_policy.name.clone(), create_policy.permissive);
            let using_set: std::collections::HashSet<String> = create_policy
                .using_columns
                .iter()
                .flatten()
                .cloned()
                .collect();
            let check_set: std::collections::HashSet<String> = create_policy
                .check_columns
                .iter()
                .flatten()
                .cloned()
                .collect();
            let mut cols = using_set.clone();
            cols.extend(check_set.iter().cloned());
            rel.policy_clause_columns
                .insert(create_policy.name.clone(), (using_set, check_set));
            if !cols.is_empty() {
                rel.policy_columns.insert(create_policy.name.clone(), cols);
            }
        } else {
            return MutationResult::conflict(format!(
                "relation '{}' does not exist",
                create_policy.table
            ));
        }
        if !create_policy.semantics_complete {
            // Keep the policy identity for rule evaluation and DROP POLICY
            // lookup, but do not claim authorization state is complete.
            self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
        }
        MutationResult::Applied
    }

    /// Validates and applies `ALTER POLICY` (renaming a policy or updating its roles and `USING`/`WITH CHECK` expressions).
    pub(super) fn apply_alter_policy(
        &mut self,
        alter_policy: &AlterPolicyMutation,
    ) -> MutationResult {
        if let Err(result) = self.ensure_relation_target(
            &alter_policy.table,
            |kind| *kind == RelationKind::Table,
            format!("policy relation '{}' does not exist", alter_policy.table),
            format!("policy relation '{}' is not a table", alter_policy.table),
        ) {
            return result;
        }
        match &alter_policy.action {
            AlterPolicyActionFact::RenameTo(new_name) => {
                self.snapshot_relation(&alter_policy.table);
                let Some(RelationOverlay::Present(rel)) =
                    self.local.relations.get_mut(&alter_policy.table)
                else {
                    return MutationResult::conflict(format!(
                        "relation '{}' does not exist",
                        alter_policy.table
                    ));
                };
                if !rel.policies.contains(&alter_policy.name) {
                    return MutationResult::conflict(format!(
                        "policy '{}' does not exist on relation '{}'",
                        alter_policy.name, alter_policy.table
                    ));
                }
                if alter_policy.name != *new_name && rel.policies.contains(new_name) {
                    return MutationResult::conflict(format!(
                        "policy '{}' already exists on relation '{}'",
                        new_name, alter_policy.table
                    ));
                }
                rel.policies.remove(&alter_policy.name);
                rel.policies.insert(new_name.clone());
                if let Some(cmd) = rel.policy_commands.remove(&alter_policy.name) {
                    rel.policy_commands.insert(new_name.clone(), cmd);
                }
                if let Some(perm) = rel.policy_permissive.remove(&alter_policy.name) {
                    rel.policy_permissive.insert(new_name.clone(), perm);
                }
                if let Some(cols) = rel.policy_columns.remove(&alter_policy.name) {
                    rel.policy_columns.insert(new_name.clone(), cols);
                }
                if let Some(clauses) = rel.policy_clause_columns.remove(&alter_policy.name) {
                    rel.policy_clause_columns.insert(new_name.clone(), clauses);
                }
                MutationResult::Applied
            }
            AlterPolicyActionFact::AlterOptions {
                roles,
                using_columns,
                check_columns,
                ..
            } => {
                let (exists, existing_cmd) = match self.local.relations.get(&alter_policy.table) {
                    Some(RelationOverlay::Present(rel))
                        if rel.policies.contains(&alter_policy.name) =>
                    {
                        (true, rel.policy_commands.get(&alter_policy.name).copied())
                    }
                    _ => (false, None),
                };
                if !exists {
                    return MutationResult::conflict(format!(
                        "policy '{}' does not exist on relation '{}'",
                        alter_policy.name, alter_policy.table
                    ));
                }
                match existing_cmd {
                    Some(PolicyCommand::Select | PolicyCommand::Delete)
                        if check_columns.is_some() =>
                    {
                        return MutationResult::conflict(
                            "WITH CHECK cannot be applied to SELECT or DELETE".to_string(),
                        );
                    }
                    Some(PolicyCommand::Insert) if using_columns.is_some() => {
                        return MutationResult::conflict(
                            "only WITH CHECK expression allowed for INSERT".to_string(),
                        );
                    }
                    None if using_columns.is_some() || check_columns.is_some() => {
                        self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
                    }
                    _ => {}
                }
                if let Some(roles) = roles
                    && !roles.is_empty()
                    && let Err(result) = self.validate_role_facts(roles)
                {
                    return result;
                }
                if let Err(result) = self.validate_policy_target_columns(
                    &alter_policy.table,
                    using_columns.as_deref(),
                    check_columns.as_deref(),
                ) {
                    return result;
                }
                if using_columns.is_some() || check_columns.is_some() {
                    self.snapshot_relation(&alter_policy.table);
                    if let Some(RelationOverlay::Present(rel)) =
                        self.local.relations.get_mut(&alter_policy.table)
                    {
                        let replaces_all = (using_columns.is_some() && check_columns.is_some())
                            || (using_columns.is_some()
                                && matches!(
                                    existing_cmd,
                                    Some(PolicyCommand::Select | PolicyCommand::Delete)
                                ))
                            || (check_columns.is_some()
                                && matches!(existing_cmd, Some(PolicyCommand::Insert)));
                        if let Some((using_set, check_set)) =
                            rel.policy_clause_columns.get_mut(&alter_policy.name)
                        {
                            if let Some(u) = using_columns {
                                *using_set = u.iter().cloned().collect();
                            }
                            if let Some(c) = check_columns {
                                *check_set = c.iter().cloned().collect();
                            }
                            let mut combined = using_set.clone();
                            combined.extend(check_set.iter().cloned());
                            if combined.is_empty() {
                                rel.policy_columns.remove(&alter_policy.name);
                            } else {
                                rel.policy_columns
                                    .insert(alter_policy.name.clone(), combined);
                            }
                        } else if replaces_all {
                            let using_set: std::collections::HashSet<String> = using_columns
                                .iter()
                                .flat_map(|v| v.iter().cloned())
                                .collect();
                            let check_set: std::collections::HashSet<String> = check_columns
                                .iter()
                                .flat_map(|v| v.iter().cloned())
                                .collect();
                            let mut combined = using_set.clone();
                            combined.extend(check_set.iter().cloned());
                            rel.policy_clause_columns
                                .insert(alter_policy.name.clone(), (using_set, check_set));
                            if combined.is_empty() {
                                rel.policy_columns.remove(&alter_policy.name);
                            } else {
                                rel.policy_columns
                                    .insert(alter_policy.name.clone(), combined);
                            }
                        } else {
                            // Baseline policy whose USING vs WITH CHECK deps were not separated:
                            // preserve existing deps conservatively and union the altered clause.
                            let entry = rel
                                .policy_columns
                                .entry(alter_policy.name.clone())
                                .or_default();
                            if let Some(u) = using_columns {
                                entry.extend(u.iter().cloned());
                            }
                            if let Some(c) = check_columns {
                                entry.extend(c.iter().cloned());
                            }
                        }
                    }
                }
                self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                MutationResult::Applied
            }
        }
    }

    /// Validates and applies `DROP POLICY`, removing the policy from its target table.
    pub(super) fn apply_drop_policy(&mut self, drop_policy: &DropPolicyMutation) -> MutationResult {
        if drop_policy.if_exists
            && matches!(
                self.relation_lookup(&drop_policy.table, |_| true),
                ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone
            )
        {
            return MutationResult::NoOp;
        }
        if let Err(result) = self.ensure_relation_target(
            &drop_policy.table,
            |kind| *kind == RelationKind::Table,
            format!("policy relation '{}' does not exist", drop_policy.table),
            format!("policy relation '{}' is not a table", drop_policy.table),
        ) {
            return result;
        }
        self.snapshot_relation(&drop_policy.table);
        if let Some(RelationOverlay::Present(rel)) =
            self.local.relations.get_mut(&drop_policy.table)
        {
            if !rel.policies.contains(&drop_policy.name) {
                return if drop_policy.if_exists {
                    MutationResult::NoOp
                } else {
                    MutationResult::conflict(format!(
                        "policy '{}' does not exist on relation '{}'",
                        drop_policy.name, drop_policy.table
                    ))
                };
            }
            rel.policies.remove(&drop_policy.name);
            rel.policy_commands.remove(&drop_policy.name);
            rel.policy_permissive.remove(&drop_policy.name);
            rel.policy_columns.remove(&drop_policy.name);
            rel.policy_clause_columns.remove(&drop_policy.name);
        } else {
            return MutationResult::conflict(format!(
                "relation '{}' does not exist",
                drop_policy.table
            ));
        }
        MutationResult::Applied
    }

    /// Validates and applies `CREATE [OR REPLACE] RULE` on a table or view.
    pub(super) fn apply_create_rule(&mut self, rule: &CreateRuleMutation) -> MutationResult {
        if let Err(result) = self.ensure_relation_target(
            &rule.table,
            |kind| matches!(kind, RelationKind::Table | RelationKind::View),
            format!("rule target relation '{}' does not exist", rule.table),
            format!("rule target '{}' is not a table or view", rule.table),
        ) {
            return result;
        }
        if rule.event == RuleEventFact::Select && (!rule.is_instead || rule.has_where) {
            return MutationResult::conflict(
                "ON SELECT rule must be unconditional DO INSTEAD".to_string(),
            );
        }
        self.snapshot_relation(&rule.table);
        let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(&rule.table) else {
            return MutationResult::conflict(format!("relation '{}' does not exist", rule.table));
        };
        if !rule.or_replace && rel.rules.contains_key(&rule.name) {
            return MutationResult::conflict(format!(
                "rule \"{}\" for relation \"{}\" already exists",
                rule.name, rule.table
            ));
        }
        let existing_mode = rel
            .rules
            .get(&rule.name)
            .copied()
            .unwrap_or(RuleEnableMode::Origin);
        rel.rules.insert(rule.name.clone(), existing_mode);
        if rule.has_where || !rule.is_do_nothing {
            self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        }
        MutationResult::Applied
    }

    /// Validates and applies `ALTER RULE ... ON table RENAME TO new_name`.
    pub(super) fn apply_alter_rule(&mut self, rule: &AlterRuleMutation) -> MutationResult {
        if let Err(result) = self.ensure_relation_target(
            &rule.table,
            |kind| matches!(kind, RelationKind::Table | RelationKind::View),
            format!("rule target relation '{}' does not exist", rule.table),
            format!("rule target '{}' is not a table or view", rule.table),
        ) {
            return result;
        }
        self.snapshot_relation(&rule.table);
        let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(&rule.table) else {
            return MutationResult::conflict(format!("relation '{}' does not exist", rule.table));
        };
        let Some(&mode) = rel.rules.get(&rule.name) else {
            return MutationResult::conflict(format!(
                "rule \"{}\" for relation \"{}\" does not exist",
                rule.name, rule.table
            ));
        };
        if rule.name != rule.new_name && rel.rules.contains_key(&rule.new_name) {
            return MutationResult::conflict(format!(
                "rule \"{}\" for relation \"{}\" already exists",
                rule.new_name, rule.table
            ));
        }
        rel.rules.remove(&rule.name);
        rel.rules.insert(rule.new_name.clone(), mode);
        MutationResult::Applied
    }

    /// Validates and applies `DROP RULE`.
    pub(super) fn apply_drop_rule(&mut self, rule: &DropRuleMutation) -> MutationResult {
        if let Err(result) = self.ensure_relation_target(
            &rule.table,
            |kind| matches!(kind, RelationKind::Table | RelationKind::View),
            format!("rule target relation '{}' does not exist", rule.table),
            format!("rule target '{}' is not a table or view", rule.table),
        ) {
            return result;
        }
        self.snapshot_relation(&rule.table);
        let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(&rule.table) else {
            return MutationResult::conflict(format!("relation '{}' does not exist", rule.table));
        };
        if !rel.rules.contains_key(&rule.name) {
            return if rule.if_exists {
                MutationResult::NoOp
            } else {
                MutationResult::conflict(format!(
                    "rule \"{}\" for relation \"{}\" does not exist",
                    rule.name, rule.table
                ))
            };
        }
        rel.rules.remove(&rule.name);
        MutationResult::Applied
    }

    /// Create a trigger after checking the target and function return type.
    pub(super) fn apply_create_trigger(
        &mut self,
        create_trigger: &CreateTriggerMutation,
    ) -> MutationResult {
        if create_trigger.or_replace && self.pg_version().satisfies(|v| v < 140_000) {
            return MutationResult::conflict(
                "CREATE OR REPLACE TRIGGER requires PostgreSQL 14 or later".to_string(),
            );
        }
        if create_trigger.or_replace && create_trigger.is_constraint {
            return MutationResult::conflict("cannot replace constraint trigger".to_string());
        }
        let trigger_id = Self::trigger_key(&create_trigger.table, &create_trigger.name);
        if create_trigger.or_replace
            && matches!(
                self.local.triggers.get(&trigger_id),
                Some(TriggerOverlay::Present(existing)) if existing.is_constraint
            )
        {
            return MutationResult::conflict(format!(
                "cannot replace constraint trigger '{}' on relation '{}'",
                create_trigger.name, create_trigger.table
            ));
        }
        if !create_trigger.or_replace && self.trigger_lookup(&trigger_id) == TriggerLookup::Present
        {
            return MutationResult::conflict(format!(
                "trigger '{}' already exists on relation '{}'",
                create_trigger.name, create_trigger.table
            ));
        }
        if let Err(result) = self.ensure_relation_target(
            &create_trigger.table,
            |kind| {
                matches!(
                    kind,
                    RelationKind::Table | RelationKind::View | RelationKind::ForeignTable
                )
            },
            format!(
                "trigger target relation '{}' does not exist",
                create_trigger.table
            ),
            format!(
                "trigger target '{}' is not a table, view, or foreign table",
                create_trigger.table
            ),
        ) {
            return result;
        }
        if (create_trigger.timing_event_mask & TriggerState::MASK_KNOWN) != 0
            && let Some(RelationOverlay::Present(target_rel)) =
                self.local.relations.get(&create_trigger.table)
        {
            let is_instead_of =
                (create_trigger.timing_event_mask & TriggerState::MASK_INSTEAD_OF) != 0;
            let is_before = (create_trigger.timing_event_mask & TriggerState::MASK_BEFORE) != 0;
            let is_after = !is_instead_of && !is_before;
            let has_insert = (create_trigger.timing_event_mask & TriggerState::MASK_INSERT) != 0;
            let has_update = (create_trigger.timing_event_mask & TriggerState::MASK_UPDATE) != 0;
            let has_delete = (create_trigger.timing_event_mask & TriggerState::MASK_DELETE) != 0;
            let has_truncate =
                (create_trigger.timing_event_mask & TriggerState::MASK_TRUNCATE) != 0;
            let has_transition_tables =
                (create_trigger.timing_event_mask & TriggerState::MASK_TRANSITION_TABLES) != 0;
            if has_transition_tables {
                if !is_after {
                    return MutationResult::conflict(
                        "transition table name can only be specified for AFTER triggers"
                            .to_string(),
                    );
                }
                let event_count = (has_insert as u8)
                    + (has_update as u8)
                    + (has_delete as u8)
                    + (has_truncate as u8);
                if event_count > 1 {
                    return MutationResult::conflict(
                        "transition tables cannot be specified for triggers with more than one event"
                            .to_string(),
                    );
                }
                if !create_trigger.update_of_columns.is_empty() {
                    return MutationResult::conflict(
                        "transition tables cannot be specified for triggers with column lists"
                            .to_string(),
                    );
                }
                if create_trigger.has_old_table && !(has_update || has_delete) {
                    return MutationResult::conflict(
                        "OLD TABLE can only be specified for a DELETE or UPDATE trigger"
                            .to_string(),
                    );
                }
                if create_trigger.has_new_table && !(has_insert || has_update) {
                    return MutationResult::conflict(
                        "NEW TABLE can only be specified for an INSERT or UPDATE trigger"
                            .to_string(),
                    );
                }
            }
            if has_truncate && create_trigger.row_level {
                return MutationResult::conflict(format!(
                    "cannot create FOR EACH ROW triggers on TRUNCATE on \"{}\"",
                    create_trigger.table
                ));
            }
            if has_truncate
                && (is_instead_of
                    || matches!(
                        target_rel.kind,
                        RelationKind::View | RelationKind::ForeignTable
                    ))
            {
                let target_kind = if target_rel.kind == RelationKind::ForeignTable {
                    "foreign table"
                } else {
                    "view"
                };
                return MutationResult::conflict(format!(
                    "cannot create TRUNCATE trigger on {target_kind} \"{}\"",
                    create_trigger.table
                ));
            }
            if is_instead_of {
                if target_rel.kind != RelationKind::View {
                    return MutationResult::conflict(format!(
                        "\"{}\" is not a view (cannot create INSTEAD OF trigger)",
                        create_trigger.table
                    ));
                }
                if !create_trigger.row_level {
                    return MutationResult::conflict(
                        "INSTEAD OF triggers must be FOR EACH ROW".to_string(),
                    );
                }
                if !create_trigger.update_of_columns.is_empty() {
                    return MutationResult::conflict(
                        "INSTEAD OF triggers cannot have column lists".to_string(),
                    );
                }
                if !create_trigger.when_columns.is_empty() {
                    return MutationResult::conflict(
                        "INSTEAD OF triggers cannot have WHEN conditions".to_string(),
                    );
                }
            }
            if create_trigger.is_constraint {
                if target_rel.kind == RelationKind::ForeignTable {
                    return MutationResult::conflict(format!(
                        "cannot create CONSTRAINT trigger on foreign table \"{}\"",
                        create_trigger.table
                    ));
                }
                if !is_after {
                    return MutationResult::conflict(
                        "CONSTRAINT triggers must be AFTER".to_string(),
                    );
                }
                if !create_trigger.row_level {
                    return MutationResult::conflict(
                        "CONSTRAINT triggers must be FOR EACH ROW".to_string(),
                    );
                }
                if has_truncate {
                    return MutationResult::conflict(
                        "CONSTRAINT triggers cannot be TRUNCATE".to_string(),
                    );
                }
            }
            if create_trigger.when_uses_new || create_trigger.when_uses_old {
                if !create_trigger.row_level {
                    return MutationResult::conflict(
                        "statement trigger's WHEN condition cannot reference column values"
                            .to_string(),
                    );
                }
                if create_trigger.when_uses_new && !(has_insert || has_update) {
                    return MutationResult::conflict(
                        "DELETE trigger's WHEN condition cannot reference NEW values".to_string(),
                    );
                }
                if create_trigger.when_uses_old && !(has_delete || has_update) {
                    return MutationResult::conflict(
                        "INSERT trigger's WHEN condition cannot reference OLD values".to_string(),
                    );
                }
            }
            if target_rel.kind == RelationKind::View
                && create_trigger.row_level
                && (is_before || is_after)
            {
                return MutationResult::conflict(format!(
                    "\"{}\" is a view (views cannot have row-level BEFORE or AFTER triggers)",
                    create_trigger.table
                ));
            }
        }
        if let Err(result) = self.ensure_routine_target(
            &create_trigger.function_id,
            crate::_internal::model::function::RoutineKind::Function,
            format!(
                "trigger function '{}' does not exist",
                create_trigger.function_id
            ),
            format!(
                "trigger target '{}' is not a function",
                create_trigger.function_id
            ),
        ) {
            return result;
        }
        let Some(crate::_internal::model::function::FunctionOverlay::Present(function)) =
            self.local.functions.get(&create_trigger.function_id)
        else {
            return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
        };
        let return_type = function.return_type.trim();
        if return_type.is_empty() || return_type.eq_ignore_ascii_case("unknown") {
            return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
        }
        let return_type = return_type
            .split_once('.')
            .filter(|(schema, _)| schema.eq_ignore_ascii_case("pg_catalog"))
            .map(|(_, type_name)| type_name)
            .unwrap_or(return_type);
        if !return_type.eq_ignore_ascii_case("trigger") {
            return MutationResult::conflict(format!(
                "trigger function '{}' must return type trigger",
                create_trigger.function_id
            ));
        }
        if let Err(result) = self.validate_policy_target_columns(
            &create_trigger.table,
            Some(&create_trigger.update_of_columns),
            Some(&create_trigger.when_columns),
        ) {
            return result;
        }
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        let generation = self.local.generation_counter;
        self.snapshot_trigger(&trigger_id);
        self.local.triggers.insert(
            trigger_id.clone(),
            TriggerOverlay::Present(TriggerState {
                name: create_trigger.name.clone(),
                id: trigger_id.clone(),
                table_id: create_trigger.table.clone(),
                function_id: create_trigger.function_id.clone(),
                row_level: create_trigger.row_level,
                timing_event_mask: create_trigger.timing_event_mask,
                parent_trigger_id: None,
                enabled_mode: TriggerEnableMode::Origin,
                generation,
                update_of_columns: create_trigger.update_of_columns.clone(),
                when_columns: create_trigger.when_columns.clone(),
                is_constraint: create_trigger.is_constraint,
            }),
        );
        self.snapshot_relation(&create_trigger.table);
        if let Some(RelationOverlay::Present(rel)) =
            self.local.relations.get_mut(&create_trigger.table)
        {
            rel.triggers.insert(create_trigger.name.clone());
        }
        self.snapshot_graph_full();
        self.local.graph.retain_edges(|edge| {
            !(matches!(edge.kind, DependencyKind::TriggerOnTable { .. })
                && edge.dependent == trigger_id)
        });
        self.local.graph.add_edge(DependencyEdge::new(
            trigger_id.clone(),
            create_trigger.table.clone(),
            DependencyKind::TriggerOnTable {
                trigger_id: trigger_id.clone(),
                function_id: create_trigger.function_id.clone(),
                trigger_generation: generation,
            },
        ));
        MutationResult::Applied
    }

    /// Validates and applies `DROP TRIGGER`, removing the trigger from the target table (and any child partitions).
    pub(super) fn apply_drop_trigger(
        &mut self,
        drop_trigger: &DropTriggerMutation,
    ) -> MutationResult {
        if drop_trigger.if_exists
            && matches!(
                self.relation_lookup(&drop_trigger.table, |_| true),
                ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone
            )
        {
            return MutationResult::NoOp;
        }
        if let Err(result) = self.ensure_relation_target(
            &drop_trigger.table,
            |kind| matches!(kind, RelationKind::Table | RelationKind::View),
            format!(
                "trigger target relation '{}' does not exist",
                drop_trigger.table
            ),
            format!(
                "trigger target '{}' is not a table or view",
                drop_trigger.table
            ),
        ) {
            return result;
        }
        let trigger_id = Self::trigger_key(&drop_trigger.table, &drop_trigger.name);
        let resolved_table = self.local.graph.resolve_rename(&drop_trigger.table).clone();
        let member_id = ObjectId::new(
            resolved_table.schema.clone(),
            format!("{}.{}", resolved_table.name, drop_trigger.name),
        );
        if let Some(result) = self.extension_member_drop_conflict(
            crate::_internal::model::extension::ExtensionMemberKind::Trigger,
            &member_id,
            "trigger",
        ) {
            return result;
        }
        if self.trigger_lookup(&trigger_id) != TriggerLookup::Present {
            return if drop_trigger.if_exists {
                MutationResult::NoOp
            } else {
                MutationResult::conflict(format!(
                    "trigger '{}' does not exist on relation '{}'",
                    drop_trigger.name, drop_trigger.table
                ))
            };
        }
        self.snapshot_trigger(&trigger_id);
        self.local
            .triggers
            .insert(trigger_id.clone(), TriggerOverlay::Dropped);
        self.snapshot_relation(&drop_trigger.table);
        if let Some(RelationOverlay::Present(rel)) =
            self.local.relations.get_mut(&drop_trigger.table)
        {
            rel.triggers.remove(&drop_trigger.name);
        }
        self.snapshot_graph_full();
        self.local.graph.retain_edges(|edge| {
            !(matches!(edge.kind, DependencyKind::TriggerOnTable { .. })
                && edge.dependent == trigger_id)
        });
        MutationResult::Applied
    }

    /// Rename a trigger's overlay and graph identity, update the owning
    /// relation's trigger list, and record a rename edge.
    pub(super) fn apply_rename_trigger(
        &mut self,
        rename_trigger: &RenameTriggerMutation,
    ) -> MutationResult {
        if let Err(result) = self.ensure_relation_target(
            &rename_trigger.table,
            |kind| matches!(kind, RelationKind::Table | RelationKind::View),
            format!(
                "trigger target relation '{}' does not exist",
                rename_trigger.table
            ),
            format!(
                "trigger target '{}' is not a table or view",
                rename_trigger.table
            ),
        ) {
            return result;
        }
        let old_id = Self::trigger_key(&rename_trigger.table, &rename_trigger.name);
        let new_id = Self::trigger_key(&rename_trigger.table, &rename_trigger.new_name);
        let trigger = match self.trigger_lookup(&old_id) {
            TriggerLookup::Present => match self.local.triggers.get(&old_id).cloned() {
                Some(TriggerOverlay::Present(trigger)) => trigger,
                _ => unreachable!("trigger lookup established presence"),
            },
            TriggerLookup::Tombstone | TriggerLookup::AuthoritativelyAbsent => {
                return MutationResult::conflict(format!(
                    "trigger '{}' does not exist on relation '{}'",
                    rename_trigger.name, rename_trigger.table
                ));
            }
            TriggerLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            TriggerLookup::WrongKind => unreachable!("triggers have a dedicated namespace"),
        };
        let mut trigger = trigger;
        if old_id != new_id && self.trigger_lookup(&new_id) == TriggerLookup::Present {
            return MutationResult::conflict(format!(
                "trigger '{}' already exists on relation '{}'",
                rename_trigger.new_name, rename_trigger.table
            ));
        }
        self.snapshot_trigger(&old_id);
        self.snapshot_trigger(&new_id);
        self.snapshot_relation(&rename_trigger.table);
        self.snapshot_graph_full();
        self.local.triggers.remove(&old_id);
        trigger.id = new_id.clone();
        trigger.name = rename_trigger.new_name.clone();
        self.local
            .triggers
            .insert(new_id.clone(), TriggerOverlay::Present(trigger));
        if let Some(RelationOverlay::Present(relation)) =
            self.local.relations.get_mut(&rename_trigger.table)
        {
            relation.triggers.remove(&rename_trigger.name);
            relation.triggers.insert(rename_trigger.new_name.clone());
        }
        self.local.graph.propagate_trigger_rename(&old_id, &new_id);
        self.local.graph.add_edge(DependencyEdge::new(
            old_id,
            new_id,
            DependencyKind::RenameTo,
        ));
        MutationResult::Applied
    }

    /// Validates and applies `ALTER TRIGGER ... [NO] DEPENDS ON EXTENSION`.
    pub(super) fn apply_alter_trigger_extension_dependency(
        &mut self,
        dep: &crate::_internal::analysis::mutations::AlterTriggerExtensionDependencyMutation,
    ) -> MutationResult {
        if let Err(result) = self.ensure_relation_target(
            &dep.table,
            |kind| matches!(kind, RelationKind::Table | RelationKind::View),
            format!("trigger target relation '{}' does not exist", dep.table),
            format!("trigger target '{}' is not a table or view", dep.table),
        ) {
            return result;
        }
        let trigger_id = Self::trigger_key(&dep.table, &dep.name);
        match self.trigger_lookup(&trigger_id) {
            TriggerLookup::Present => {}
            TriggerLookup::Tombstone | TriggerLookup::AuthoritativelyAbsent => {
                return MutationResult::conflict(format!(
                    "trigger '{}' does not exist on relation '{}'",
                    dep.name, dep.table
                ));
            }
            TriggerLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            TriggerLookup::WrongKind => unreachable!("triggers have a dedicated namespace"),
        }
        match self.local.extensions.get(&dep.extension) {
            Some(crate::_internal::model::extension::ExtensionOverlay::Present(_)) => {
                self.snapshot_extension(&dep.extension);
                if let Some(crate::_internal::model::extension::ExtensionOverlay::Present(ext)) =
                    self.local.extensions.get_mut(&dep.extension)
                {
                    let member = crate::_internal::model::extension::ExtensionMember {
                        kind: crate::_internal::model::extension::ExtensionMemberKind::Trigger,
                        id: ObjectId::new(
                            dep.table.schema.clone(),
                            format!("{}.{}", dep.table.name, dep.name),
                        ),
                    };
                    if dep.is_no {
                        ext.members.remove(&member);
                    } else {
                        ext.members.insert(member);
                    }
                }
            }
            Some(crate::_internal::model::extension::ExtensionOverlay::Dropped) => {
                return MutationResult::conflict(format!(
                    "extension \"{}\" does not exist",
                    dep.extension
                ));
            }
            None if self.baseline_is_available()
                && self.baseline_has_coverage(
                    crate::_internal::db::cache::CatalogFamily::Extensions,
                ) =>
            {
                return MutationResult::conflict(format!(
                    "extension \"{}\" does not exist",
                    dep.extension
                ));
            }
            None => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
        }
        MutationResult::Applied
    }

    /// Validates an access method name (`USING <am>` / `SET ACCESS METHOD <am>`) against
    /// synced/local `pg_am` state, checking both kind (`TABLE` vs `INDEX`) and existence.
    pub(super) fn validate_access_method(
        &self,
        am: &str,
        expected: crate::_internal::db::cache::AccessMethodKind,
    ) -> Result<(), MutationResult> {
        if let Some(entry) = self.local.access_methods.get(am) {
            if entry.kind != expected {
                let kind_label = match expected {
                    crate::_internal::db::cache::AccessMethodKind::Table => "TABLE",
                    crate::_internal::db::cache::AccessMethodKind::Index => "INDEX",
                };
                return Err(MutationResult::conflict(format!(
                    "access method \"{am}\" is not of type {kind_label}"
                )));
            }
            return Ok(());
        }
        if self.local.access_methods_authoritative {
            return Err(MutationResult::conflict(format!(
                "access method \"{am}\" does not exist"
            )));
        }
        Ok(())
    }

    /// Validates a tablespace name (`TABLESPACE <ts>` / `SET TABLESPACE <ts>`) against
    /// synced/local `pg_tablespace` state. When `require_authoritative` is true, skips the
    /// absence check unless V14 `pg_tablespace` was synchronized.
    pub(super) fn validate_tablespace(
        &self,
        ts: &str,
        require_authoritative: bool,
    ) -> Result<(), MutationResult> {
        if ts.eq_ignore_ascii_case("pg_default")
            || ts.eq_ignore_ascii_case("pg_global")
            || self.database_default_tablespace.as_deref() == Some(ts)
            || self.local.tablespaces.contains_key(ts)
            || self.local.created_tablespaces.contains(ts)
        {
            return Ok(());
        }
        if self.local.tablespaces_authoritative
            || (!require_authoritative && self.baseline_is_available())
        {
            return Err(MutationResult::conflict(format!(
                "tablespace '{ts}' does not exist"
            )));
        }
        Ok(())
    }

    /// Validates and applies `CREATE EVENT TRIGGER`, verifying the event name (`ddl_command_start`, `ddl_command_end`,
    /// `sql_drop`, `table_rewrite`, `login`) and that the handler function takes zero arguments and returns `event_trigger`.
    pub(super) fn apply_create_event_trigger(
        &mut self,
        cet: &crate::_internal::analysis::mutations::CreateEventTriggerMutation,
    ) -> MutationResult {
        if self.local.event_triggers.contains_key(&cet.name) {
            return MutationResult::conflict(format!(
                "event trigger \"{}\" already exists",
                cet.name
            ));
        }
        let ev = cet.event.to_ascii_lowercase();
        if !matches!(
            ev.as_str(),
            "ddl_command_start" | "ddl_command_end" | "sql_drop" | "table_rewrite" | "login"
        ) {
            return MutationResult::conflict(format!("unrecognized event name \"{}\"", cet.event));
        }
        if ev == "login" && self.pg_version().num().is_some_and(|v| v < 170_000) {
            return MutationResult::conflict(
                "event trigger event \"login\" requires PostgreSQL 17 or later".to_string(),
            );
        }
        if let Err(result) = self.ensure_routine_target(
            &cet.function_id,
            crate::_internal::model::function::RoutineKind::Function,
            format!(
                "event trigger function '{}' does not exist",
                cet.function_id
            ),
            format!(
                "event trigger target '{}' is not a function",
                cet.function_id
            ),
        ) {
            return result;
        }
        let Some(crate::_internal::model::function::FunctionOverlay::Present(function)) =
            self.local.functions.get(&cet.function_id)
        else {
            return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
        };
        let input_arg_count = function
            .parameters
            .iter()
            .filter(|p| p.mode.is_input())
            .count()
            .max(function.arg_types.len());
        if input_arg_count > 0 {
            return MutationResult::conflict(format!(
                "event trigger function \"{}\" must take no arguments",
                cet.function_id
            ));
        }
        let return_type = function.return_type.trim();
        let return_type = return_type
            .split_once('.')
            .filter(|(schema, _)| schema.eq_ignore_ascii_case("pg_catalog"))
            .map(|(_, type_name)| type_name)
            .unwrap_or(return_type);
        if !return_type.is_empty()
            && !return_type.eq_ignore_ascii_case("unknown")
            && !return_type.eq_ignore_ascii_case("event_trigger")
        {
            return MutationResult::conflict(format!(
                "function \"{}\" must return type event_trigger",
                cet.function_id
            ));
        }
        self.snapshot_event_triggers();
        self.local.event_triggers.insert(
            cet.name.clone(),
            crate::_internal::db::cache::EventTriggerCache {
                name: cet.name.clone(),
                event: ev,
                function_id: cet.function_id.clone(),
                owner: self
                    .local
                    .current_role_known
                    .then(|| self.local.current_role.clone()),
                enabled: 'O',
            },
        );
        MutationResult::Applied
    }

    pub(super) fn apply_alter_event_trigger(
        &mut self,
        aet: &crate::_internal::analysis::mutations::AlterEventTriggerMutation,
    ) -> MutationResult {
        use crate::_internal::analysis::facts::AlterEventTriggerActionFact;
        if let AlterEventTriggerActionFact::OwnerTo(role) = &aet.action
            && let Err(result) = self.validate_role_facts(std::slice::from_ref(role))
        {
            return result;
        }
        if !self.local.event_triggers.contains_key(&aet.name) {
            if self.local.event_triggers_authoritative {
                return MutationResult::conflict(format!(
                    "event trigger \"{}\" does not exist",
                    aet.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        if let AlterEventTriggerActionFact::RenameTo(new_name) = &aet.action
            && new_name != &aet.name
            && self.local.event_triggers.contains_key(new_name)
        {
            return MutationResult::conflict(format!(
                "event trigger \"{new_name}\" already exists"
            ));
        }
        self.snapshot_event_triggers();
        match &aet.action {
            AlterEventTriggerActionFact::Disable => {
                if let Some(et) = self.local.event_triggers.get_mut(&aet.name) {
                    et.enabled = 'D';
                }
            }
            AlterEventTriggerActionFact::Enable => {
                if let Some(et) = self.local.event_triggers.get_mut(&aet.name) {
                    et.enabled = 'O';
                }
            }
            AlterEventTriggerActionFact::EnableReplica => {
                if let Some(et) = self.local.event_triggers.get_mut(&aet.name) {
                    et.enabled = 'R';
                }
            }
            AlterEventTriggerActionFact::EnableAlways => {
                if let Some(et) = self.local.event_triggers.get_mut(&aet.name) {
                    et.enabled = 'A';
                }
            }
            AlterEventTriggerActionFact::OwnerTo(role) => {
                let owner_name = self.role_fact_identity(role).map(|(name, _)| name);
                if let Some(et) = self.local.event_triggers.get_mut(&aet.name) {
                    et.owner = owner_name;
                }
            }
            AlterEventTriggerActionFact::RenameTo(new_name) => {
                if let Some(mut et) = self.local.event_triggers.remove(&aet.name) {
                    et.name = new_name.clone();
                    self.local.event_triggers.insert(new_name.clone(), et);
                }
            }
        }
        MutationResult::Applied
    }

    pub(super) fn apply_drop_event_trigger(
        &mut self,
        det: &crate::_internal::analysis::mutations::DropEventTriggerMutation,
    ) -> MutationResult {
        if !self.local.event_triggers.contains_key(&det.name) {
            if det.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.event_triggers_authoritative {
                return MutationResult::conflict(format!(
                    "event trigger \"{}\" does not exist",
                    det.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        self.snapshot_event_triggers();
        self.local.event_triggers.remove(&det.name);
        MutationResult::Applied
    }

    /// Validates and applies `CREATE ACCESS METHOD`, verifying that the handler function accepts `(internal)` and returns
    /// `table_am_handler` (for `TYPE TABLE`) or `index_am_handler` (for `TYPE INDEX`).
    pub(super) fn apply_create_access_method(
        &mut self,
        cam: &crate::_internal::analysis::mutations::CreateAccessMethodMutation,
    ) -> MutationResult {
        if self.local.access_methods.contains_key(&cam.name) {
            return MutationResult::conflict(format!(
                "access method \"{}\" already exists",
                cam.name
            ));
        }
        if let Err(result) = self.ensure_routine_target(
            &cam.handler_id,
            crate::_internal::model::function::RoutineKind::Function,
            format!("access method handler '{}' does not exist", cam.handler_id),
            format!(
                "access method handler '{}' is not a function",
                cam.handler_id
            ),
        ) {
            return result;
        }
        let Some(crate::_internal::model::function::FunctionOverlay::Present(function)) =
            self.local.functions.get(&cam.handler_id)
        else {
            return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
        };
        let return_type = function.return_type.trim();
        let return_type = return_type
            .split_once('.')
            .filter(|(schema, _)| schema.eq_ignore_ascii_case("pg_catalog"))
            .map(|(_, type_name)| type_name)
            .unwrap_or(return_type);
        let (expected_ret, kind) = match cam.method_type {
            crate::_internal::analysis::facts::AccessMethodTypeFact::Table => (
                "table_am_handler",
                crate::_internal::db::cache::AccessMethodKind::Table,
            ),
            crate::_internal::analysis::facts::AccessMethodTypeFact::Index => (
                "index_am_handler",
                crate::_internal::db::cache::AccessMethodKind::Index,
            ),
        };
        if !return_type.is_empty()
            && !return_type.eq_ignore_ascii_case("unknown")
            && !return_type.eq_ignore_ascii_case(expected_ret)
        {
            return MutationResult::conflict(format!(
                "function \"{}\" must return type {}",
                cam.handler_id, expected_ret
            ));
        }
        self.snapshot_access_methods();
        self.local.access_methods.insert(
            cam.name.clone(),
            crate::_internal::db::cache::AccessMethodCache {
                name: cam.name.clone(),
                kind,
                handler: Some(cam.handler_id.clone()),
            },
        );
        MutationResult::Applied
    }

    pub(super) fn cascade_drop_access_method(&mut self, am_name: &str) {
        self.snapshot_access_methods();
        self.local.access_methods.remove(am_name);
        let mut dependent_rels: Vec<ObjectId> = self
            .local
            .relations
            .iter()
            .filter_map(|(id, overlay)| match overlay {
                RelationOverlay::Present(rel) if rel.access_method.as_deref() == Some(am_name) => {
                    Some(id.clone())
                }
                _ => None,
            })
            .collect();
        dependent_rels.sort();
        for rel_id in dependent_rels {
            self.cascade_drop_relation_and_dependents(&rel_id);
        }
        let mut dependent_indexes: Vec<ObjectId> = self
            .local
            .graph
            .edges()
            .iter()
            .filter_map(|edge| {
                let DependencyKind::IndexOnRelation { definition, .. } = &edge.kind else {
                    return None;
                };
                (definition.method.as_deref() == Some(am_name)
                    && !matches!(
                        self.local.relations.get(&edge.dependent),
                        Some(RelationOverlay::Dropped)
                    ))
                .then(|| edge.dependent.clone())
            })
            .collect();
        dependent_indexes.sort();
        dependent_indexes.dedup();
        if !dependent_indexes.is_empty() {
            self.snapshot_graph_full();
            for idx_id in dependent_indexes {
                self.snapshot_relation(&idx_id);
                self.local
                    .relations
                    .insert(idx_id.clone(), RelationOverlay::Dropped);
                self.local
                    .graph
                    .retain_edges(|edge| edge.dependent != idx_id && edge.referenced != idx_id);
            }
        }
    }

    pub(super) fn apply_drop_access_method(
        &mut self,
        dam: &crate::_internal::analysis::mutations::DropAccessMethodMutation,
    ) -> MutationResult {
        if matches!(
            dam.name.as_str(),
            "heap" | "btree" | "hash" | "gist" | "spgist" | "gin" | "brin"
        ) {
            return MutationResult::conflict(format!(
                "cannot drop access method \"{}\" because it is required by the database system",
                dam.name
            ));
        }
        if !self.local.access_methods.contains_key(&dam.name) {
            if dam.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.access_methods_authoritative {
                return MutationResult::conflict(format!(
                    "access method \"{}\" does not exist",
                    dam.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        if !dam.cascade {
            let dependent_rel = self.local.relations.iter().find_map(|(id, overlay)| {
                let RelationOverlay::Present(rel) = overlay else {
                    return None;
                };
                rel.access_method
                    .as_deref()
                    .filter(|am| *am == dam.name)
                    .map(|_| id.clone())
            });
            if let Some(rel_id) = dependent_rel {
                return MutationResult::conflict(format!(
                    "cannot drop access method \"{}\" because relation '{}' depends on it; use CASCADE",
                    dam.name, rel_id
                ));
            }
            let dependent_idx = self.local.graph.edges().iter().find_map(|edge| {
                let DependencyKind::IndexOnRelation { definition, .. } = &edge.kind else {
                    return None;
                };
                (definition.method.as_deref() == Some(dam.name.as_str())
                    && !matches!(
                        self.local.relations.get(&edge.dependent),
                        Some(RelationOverlay::Dropped)
                    ))
                .then(|| edge.dependent.clone())
            });
            if let Some(idx_id) = dependent_idx {
                return MutationResult::conflict(format!(
                    "cannot drop access method \"{}\" because index '{}' depends on it; use CASCADE",
                    dam.name, idx_id
                ));
            }
            self.snapshot_access_methods();
            self.local.access_methods.remove(&dam.name);
        } else {
            self.cascade_drop_access_method(&dam.name);
        }
        MutationResult::Applied
    }

    pub(super) fn apply_create_tablespace(
        &mut self,
        cts: &crate::_internal::analysis::mutations::CreateTablespaceMutation,
    ) -> MutationResult {
        if self.in_transaction() {
            return MutationResult::conflict(
                "CREATE TABLESPACE cannot run inside a transaction block".to_string(),
            );
        }
        if matches!(cts.name.as_str(), "pg_default" | "pg_global") || cts.name.starts_with("pg_") {
            return MutationResult::conflict(format!(
                "unacceptable tablespace name \"{}\"",
                cts.name
            ));
        }
        if self.local.tablespaces.contains_key(&cts.name)
            || self.local.created_tablespaces.contains(&cts.name)
        {
            return MutationResult::conflict(format!("tablespace \"{}\" already exists", cts.name));
        }
        if let Some(owner) = &cts.owner
            && let Err(result) = self.validate_role_facts(std::slice::from_ref(owner))
        {
            return result;
        }
        self.snapshot_created_tablespaces();
        self.snapshot_tablespaces();
        self.local.created_tablespaces.insert(cts.name.clone());
        self.local.tablespaces.insert(
            cts.name.clone(),
            crate::_internal::db::cache::TablespaceCache {
                name: cts.name.clone(),
                owner: cts
                    .owner
                    .as_ref()
                    .and_then(|r| self.role_fact_identity(r).map(|(name, _)| name))
                    .or_else(|| {
                        self.local
                            .current_role_known
                            .then(|| self.local.current_role.clone())
                    }),
            },
        );
        MutationResult::Applied
    }

    pub(super) fn apply_alter_tablespace(
        &mut self,
        ats: &crate::_internal::analysis::mutations::AlterTablespaceMutation,
    ) -> MutationResult {
        let present = self.local.tablespaces.contains_key(&ats.name)
            || self.local.created_tablespaces.contains(&ats.name);
        if !present {
            if self.local.tablespaces_authoritative {
                return MutationResult::conflict(format!(
                    "tablespace \"{}\" does not exist",
                    ats.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        match &ats.action {
            crate::_internal::analysis::facts::AlterTablespaceActionFact::OwnerTo(owner) => {
                if let Err(result) = self.validate_role_facts(std::slice::from_ref(owner)) {
                    return result;
                }
                let owner_name = self.role_fact_identity(owner).map(|(name, _)| name);
                self.snapshot_tablespaces();
                if let Some(ts) = self.local.tablespaces.get_mut(&ats.name) {
                    ts.owner = owner_name;
                }
            }
            crate::_internal::analysis::facts::AlterTablespaceActionFact::RenameTo(new_name) => {
                if new_name != &ats.name
                    && (self.local.tablespaces.contains_key(new_name)
                        || self.local.created_tablespaces.contains(new_name))
                {
                    return MutationResult::conflict(format!(
                        "tablespace \"{new_name}\" already exists"
                    ));
                }
                self.snapshot_created_tablespaces();
                self.snapshot_tablespaces();
                if self.local.created_tablespaces.remove(&ats.name) {
                    self.local.created_tablespaces.insert(new_name.clone());
                }
                if let Some(mut ts) = self.local.tablespaces.remove(&ats.name) {
                    ts.name = new_name.clone();
                    self.local.tablespaces.insert(new_name.clone(), ts);
                }
                if new_name != &ats.name {
                    if self.database_default_tablespace.as_deref() == Some(ats.name.as_str()) {
                        self.database_default_tablespace = Some(new_name.clone());
                    }
                    let matching_rels: Vec<ObjectId> = self
                        .local
                        .relations
                        .iter()
                        .filter_map(|(id, overlay)| match overlay {
                            RelationOverlay::Present(rel)
                                if rel.tablespace.as_deref() == Some(ats.name.as_str()) =>
                            {
                                Some(id.clone())
                            }
                            _ => None,
                        })
                        .collect();
                    for rel_id in matching_rels {
                        self.snapshot_relation(&rel_id);
                        if let Some(RelationOverlay::Present(rel)) =
                            self.local.relations.get_mut(&rel_id)
                        {
                            rel.tablespace = Some(new_name.clone());
                        }
                    }
                }
            }
            _ => {}
        }
        MutationResult::Applied
    }

    pub(super) fn apply_drop_tablespace(
        &mut self,
        dts: &crate::_internal::analysis::mutations::DropTablespaceMutation,
    ) -> MutationResult {
        if self.in_transaction() {
            return MutationResult::conflict(
                "DROP TABLESPACE cannot run inside a transaction block".to_string(),
            );
        }
        if matches!(dts.name.as_str(), "pg_default" | "pg_global") {
            return MutationResult::conflict(format!("cannot drop tablespace \"{}\"", dts.name));
        }
        let present = self.local.tablespaces.contains_key(&dts.name)
            || self.local.created_tablespaces.contains(&dts.name);
        if !present {
            if dts.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.tablespaces_authoritative {
                return MutationResult::conflict(format!(
                    "tablespace \"{}\" does not exist",
                    dts.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        let non_empty = self.local.relations.values().any(|overlay| {
            matches!(
                overlay,
                RelationOverlay::Present(rel)
                    if rel.tablespace.as_deref() == Some(dts.name.as_str())
            )
        });
        if non_empty {
            return MutationResult::conflict(format!("tablespace \"{}\" is not empty", dts.name));
        }
        self.snapshot_created_tablespaces();
        self.snapshot_tablespaces();
        self.local.created_tablespaces.remove(&dts.name);
        self.local.tablespaces.remove(&dts.name);
        MutationResult::Applied
    }

    /// Validates and applies `CLUSTER`, checking that the target table and clustering index exist
    /// and that the index is eligible for clustering.
    pub(super) fn apply_cluster(
        &mut self,
        cluster: &crate::_internal::analysis::mutations::ClusterMutation,
    ) -> MutationResult {
        let Some(table_id) = &cluster.table else {
            if self.in_transaction() {
                return MutationResult::conflict(
                    "CLUSTER cannot run inside a transaction block".to_string(),
                );
            }
            self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Statement);
            return MutationResult::Applied;
        };
        if let Err(result) = self.ensure_relation_target(
            table_id,
            |kind| matches!(kind, RelationKind::Table | RelationKind::MaterializedView),
            format!("clustered relation '{}' does not exist", table_id),
            format!("\"{}\" is not a table or materialized view", table_id),
        ) {
            return result;
        }
        if self.relation_is_partitioned(table_id) && self.in_transaction() {
            return MutationResult::conflict(
                "CLUSTER cannot run inside a transaction block".to_string(),
            );
        }
        if let Some(index_name) = &cluster.index_name {
            let index_id = ObjectId::new(&table_id.schema, index_name);
            let matched_def = self.local.graph.edges().iter().find_map(|edge| {
                if edge.dependent == index_id
                    && edge.referenced == *table_id
                    && let DependencyKind::IndexOnRelation { definition, .. } = &edge.kind
                {
                    Some(definition)
                } else {
                    None
                }
            });
            let Some(definition) = matched_def else {
                if self.baseline_covers_family_object(
                    &index_id,
                    crate::_internal::db::cache::CatalogFamily::Indexes,
                ) || self.index_is_present(&index_id)
                {
                    return MutationResult::conflict(format!(
                        "\"{}\" is not an index for table \"{}\"",
                        index_name, table_id
                    ));
                }
                return self.unresolved(EvidenceCode::UnknownObjectState);
            };
            if definition.has_predicate() {
                return MutationResult::conflict(format!(
                    "cannot cluster on partial index \"{}\"",
                    index_name
                ));
            }
            self.snapshot_relation(table_id);
            if let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(table_id) {
                rel.cluster_index = Some(index_name.clone());
            }
        } else {
            let has_cluster_index = self
                .local
                .relations
                .get(table_id)
                .is_some_and(|overlay| {
                    matches!(overlay, RelationOverlay::Present(rel) if rel.cluster_index.is_some())
                });
            if !has_cluster_index {
                return MutationResult::conflict(format!(
                    "there is no previously clustered index for table \"{}\"",
                    table_id
                ));
            }
        }
        MutationResult::Applied
    }

    pub(super) fn apply_alter_system(
        &mut self,
        _asys: &crate::_internal::analysis::mutations::AlterSystemMutation,
    ) -> MutationResult {
        if self.in_transaction() {
            return MutationResult::conflict(
                "ALTER SYSTEM cannot run inside a transaction block".to_string(),
            );
        }
        // Cluster-wide configuration in postgresql.auto.conf is outside the
        // per-database schema model, so record unmodeled-state taint rather than
        // claiming an exact state transition.
        self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        MutationResult::Applied
    }
}
