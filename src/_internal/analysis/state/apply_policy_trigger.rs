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
        let columns_known = !rel.columns.is_empty() || rel.estimated_rows.is_some();
        if !columns_known {
            return Ok(());
        }
        for col in using_columns
            .into_iter()
            .flatten()
            .chain(check_columns.into_iter().flatten())
        {
            if !rel.has_column(col) {
                return Err(MutationResult::conflict(format!(
                    "column \"{}\" of relation \"{}\" does not exist",
                    col, table
                )));
            }
        }
        Ok(())
    }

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
                MutationResult::Applied
            }
            AlterPolicyActionFact::AlterOptions {
                roles,
                using_columns,
                check_columns,
            } => {
                let exists = self
                    .local
                    .relations
                    .get(&alter_policy.table)
                    .is_some_and(|overlay| {
                        matches!(overlay, RelationOverlay::Present(rel) if rel.policies.contains(&alter_policy.name))
                    });
                if !exists {
                    return MutationResult::conflict(format!(
                        "policy '{}' does not exist on relation '{}'",
                        alter_policy.name, alter_policy.table
                    ));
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
                self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                MutationResult::Applied
            }
        }
    }

    pub(super) fn apply_drop_policy(&mut self, drop_policy: &DropPolicyMutation) -> MutationResult {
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
        } else {
            return MutationResult::conflict(format!(
                "relation '{}' does not exist",
                drop_policy.table
            ));
        }
        MutationResult::Applied
    }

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
        MutationResult::Applied
    }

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
        let trigger_id = Self::trigger_key(&create_trigger.table, &create_trigger.name);
        if self.trigger_lookup(&trigger_id) == TriggerLookup::Present {
            return MutationResult::conflict(format!(
                "trigger '{}' already exists on relation '{}'",
                create_trigger.name, create_trigger.table
            ));
        }
        if let Err(result) = self.ensure_relation_target(
            &create_trigger.table,
            |kind| matches!(kind, RelationKind::Table | RelationKind::View),
            format!(
                "trigger target relation '{}' does not exist",
                create_trigger.table
            ),
            format!(
                "trigger target '{}' is not a table or view",
                create_trigger.table
            ),
        ) {
            return result;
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
                parent_trigger_id: None,
                enabled_mode: TriggerEnableMode::Origin,
                generation,
            }),
        );
        self.snapshot_relation(&create_trigger.table);
        if let Some(RelationOverlay::Present(rel)) =
            self.local.relations.get_mut(&create_trigger.table)
        {
            rel.triggers.insert(create_trigger.name.clone());
        }
        self.snapshot_graph();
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

    pub(super) fn apply_drop_trigger(
        &mut self,
        drop_trigger: &DropTriggerMutation,
    ) -> MutationResult {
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
        let member_id = ObjectId::new(
            drop_trigger.table.schema.clone(),
            format!("{}.{}", drop_trigger.table.name, drop_trigger.name),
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
}
