//! Snapshot recording and object-removal helpers on [`AnalysisState`] and [`LocalState`].
//!
//! Pushes pre-image [`StateChange`] entries onto the active transaction frame's undo log before
//! mutating catalog overlays or dependency graph edges.

use super::*;

impl LocalState {
    pub(super) fn records_undo(&self) -> bool {
        self.statement_undo_log.is_some() || !self.transactions.is_empty()
    }

    pub(crate) fn record_table_rewrite_statement(&mut self, id: ObjectId) {
        if let std::collections::hash_map::Entry::Vacant(entry) =
            self.table_rewrite_statements.entry(id.clone())
        {
            entry.insert(self.current_statement_seq);
            if self.records_undo() {
                self.push_undo(StateChange::TableRewriteStatement { id });
            }
        }
    }

    pub(super) fn push_undo(&mut self, change: StateChange) {
        // A statement journal takes precedence so a failing transaction-control
        // statement cannot rewrite an enclosing frame's undo history.
        if let Some(log) = self.statement_undo_log.as_mut() {
            log.push(change);
        } else if let Some(frame) = self.transactions.last_mut() {
            frame.undo_log.push(change);
        } else {
            debug_assert!(false, "undo change recorded without an undo target");
        }
    }
}

impl AnalysisState {
    pub(super) fn snapshot_relation(&mut self, id: &ObjectId) {
        if !self.local.records_undo() {
            return;
        }
        // Keep the first snapshot per statement: later changes in the same
        // statement must roll back to its pre-statement value.
        if !self.local.statement_snapshot_ids.insert(id.clone()) {
            return;
        }
        let previous = self.local.relations.get(id).cloned();
        self.local.push_undo(StateChange::RelationSnapshot {
            id: id.clone(),
            previous: Box::new(previous),
        });
    }

    /// A rename only snapshots the destination: rollback moves the renamed
    /// overlay back and restores whatever occupied the destination beforehand.
    pub(super) fn snapshot_relation_rename(&mut self, old: &ObjectId, new: &ObjectId) {
        if !self.local.records_undo() || old == new {
            return;
        }
        debug_assert!(
            !matches!(
                self.local.relations.get(new),
                Some(RelationOverlay::Present(_))
            ),
            "rename target must be absent or a tombstone"
        );
        let previous_new = self.local.relations.get(new).cloned();
        self.local.push_undo(StateChange::RelationRename {
            old_id: old.clone(),
            new_id: new.clone(),
            previous_new: Box::new(previous_new),
        });
    }

    pub(super) fn snapshot_schema(&mut self, name: &str) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.schemas.get(name).cloned().map(Box::new);
        self.local.push_undo(StateChange::SchemaSnapshot {
            name: name.to_string(),
            previous,
        });
    }

    pub(super) fn snapshot_namespace(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let snapshot = NamespaceSnapshot {
            schemas: self.local.schemas.clone(),
            relations: self.local.relations.clone(),
            types: self.local.types.clone(),
            functions: self.local.functions.clone(),
            sequences: self.local.sequences.clone(),
            collations: self.local.collations.clone(),
            opclasses: self.local.opclasses.clone(),
            transforms: self.local.transforms.clone(),
            operators: self.local.operators.clone(),
            opfamilies: self.local.opfamilies.clone(),
            conversions: self.local.conversions.clone(),
            ts_parsers: self.local.ts_parsers.clone(),
            ts_templates: self.local.ts_templates.clone(),
            ts_dicts: self.local.ts_dicts.clone(),
            ts_configs: self.local.ts_configs.clone(),
            view_operator_deps: self.local.view_operator_deps.clone(),
            casts: self.local.casts.clone(),
            extensions: self.local.extensions.clone(),
            publications: self.local.publications.clone(),
            publication_rel_columns: self.local.publication_rel_columns.clone(),
            triggers: self.local.triggers.clone(),
            constraints: self.local.constraints.clone(),
            graph: self.local.graph.edges().to_vec(),
            baseline_relations: self.baseline_relations.clone(),
            baseline_indexes: self.baseline_indexes.clone(),
            baseline_foreign_keys: self.baseline_foreign_keys.clone(),
            baseline_constraints: self.baseline_constraints.clone(),
            baseline_fk_dependencies: self.baseline_fk_dependencies.clone(),
            baseline_sequences: self.baseline_sequences.clone(),
            baseline_functions: self.baseline_functions.clone(),
            scoped_external_dependencies: self.scoped_external_dependencies.clone(),
            baseline_schemas: self.baseline_schemas.clone(),
            search_path: self.local.search_path.clone(),
            search_path_template: self.local.search_path_template.clone(),
            session_search_path_template: self.local.session_search_path_template.clone(),
        };
        self.local
            .push_undo(StateChange::NamespaceSnapshot(Box::new(snapshot)));
    }

    pub(super) fn snapshot_created_tablespaces(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.created_tablespaces.clone();
        self.local
            .push_undo(StateChange::CreatedTablespacesSnapshot { previous });
    }

    pub(super) fn snapshot_access_methods(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.access_methods.clone();
        let authoritative = self.local.access_methods_authoritative;
        self.local.push_undo(StateChange::AccessMethodsSnapshot {
            previous,
            authoritative,
        });
    }

    pub(super) fn snapshot_tablespaces(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.tablespaces.clone();
        let default_tablespace = self.database_default_tablespace.clone();
        self.local.push_undo(StateChange::TablespacesSnapshot {
            previous,
            default_tablespace,
        });
    }

    pub(super) fn snapshot_event_triggers(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.event_triggers.clone();
        self.local
            .push_undo(StateChange::EventTriggersSnapshot { previous });
    }

    pub(super) fn snapshot_foreign_data_wrappers(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.foreign_data_wrappers.clone();
        self.local
            .push_undo(StateChange::ForeignDataWrappersSnapshot { previous });
    }

    pub(super) fn snapshot_foreign_servers(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.foreign_servers.clone();
        self.local
            .push_undo(StateChange::ForeignServersSnapshot { previous });
    }

    pub(super) fn snapshot_user_mappings(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.user_mappings.clone();
        self.local
            .push_undo(StateChange::UserMappingsSnapshot { previous });
    }

    pub(super) fn snapshot_languages(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.languages.clone();
        self.local
            .push_undo(StateChange::LanguagesSnapshot { previous });
    }

    pub(super) fn snapshot_transforms(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.transforms.clone();
        self.local
            .push_undo(StateChange::TransformsSnapshot { previous });
    }

    pub(super) fn snapshot_operators(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.operators.clone();
        self.local
            .push_undo(StateChange::OperatorsSnapshot { previous });
    }

    pub(super) fn snapshot_opfamilies(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.opfamilies.clone();
        self.local
            .push_undo(StateChange::OpfamiliesSnapshot { previous });
    }

    pub(super) fn snapshot_opclasses(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.opclasses.clone();
        self.local
            .push_undo(StateChange::OpclassesSnapshot { previous });
    }

    pub(super) fn snapshot_collations(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.collations.clone();
        self.local
            .push_undo(StateChange::CollationsSnapshot { previous });
    }

    pub(super) fn snapshot_conversions(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.conversions.clone();
        self.local
            .push_undo(StateChange::ConversionsSnapshot { previous });
    }

    pub(super) fn snapshot_ts_parsers(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.ts_parsers.clone();
        self.local
            .push_undo(StateChange::TsParsersSnapshot { previous });
    }

    pub(super) fn snapshot_ts_templates(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.ts_templates.clone();
        self.local
            .push_undo(StateChange::TsTemplatesSnapshot { previous });
    }

    pub(super) fn snapshot_ts_dicts(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.ts_dicts.clone();
        self.local
            .push_undo(StateChange::TsDictsSnapshot { previous });
    }

    pub(super) fn snapshot_ts_configs(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.ts_configs.clone();
        self.local
            .push_undo(StateChange::TsConfigsSnapshot { previous });
    }

    pub(super) fn snapshot_view_operator_deps(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.view_operator_deps.clone();
        self.local
            .push_undo(StateChange::ViewOperatorDepsSnapshot { previous });
    }

    pub(super) fn snapshot_default_acls(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.default_acls.clone();
        self.local
            .push_undo(StateChange::DefaultAclsSnapshot { previous });
    }

    pub(super) fn snapshot_non_table_privileges(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        self.local
            .push_undo(StateChange::NonTablePrivilegesSnapshot(Box::new(
                crate::_internal::analysis::transaction::NonTablePrivilegesSnapshot {
                    schemas: self.local.schema_privileges.clone(),
                    functions: self.local.function_privileges.clone(),
                    types: self.local.type_privileges.clone(),
                    sequences: self.local.sequence_privileges.clone(),
                },
            )));
    }

    pub(super) fn snapshot_casts(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        self.local.push_undo(StateChange::CastsSnapshot {
            previous: self.local.casts.clone(),
        });
    }

    pub(super) fn snapshot_type(&mut self, id: &ObjectId) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.types.get(id).cloned().map(Box::new);
        self.local.push_undo(StateChange::TypeSnapshot {
            id: id.clone(),
            previous,
        });
    }

    pub(super) fn snapshot_sequence_rename(&mut self, old: &ObjectId, new: &ObjectId) {
        if !self.local.records_undo() || old == new {
            return;
        }
        debug_assert!(
            !matches!(
                self.local.sequences.get(new),
                Some(SequenceOverlay::Present(_))
            ),
            "rename target must be absent or a tombstone"
        );
        let previous_new = self.local.sequences.get(new).cloned();
        self.local.push_undo(StateChange::SequenceRename {
            old_id: old.clone(),
            new_id: new.clone(),
            previous_new: Box::new(previous_new),
        });
    }

    pub(super) fn snapshot_sequence(&mut self, id: &ObjectId) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.sequences.get(id).cloned().map(Box::new);
        self.local.push_undo(StateChange::SequenceSnapshot {
            id: id.clone(),
            previous,
        });
    }

    pub(super) fn snapshot_extension(&mut self, name: &str) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.extensions.get(name).cloned().map(Box::new);
        self.local.push_undo(StateChange::ExtensionSnapshot {
            name: name.to_string(),
            previous,
        });
    }

    pub(super) fn move_function(&mut self, old_id: &ObjectId, new_id: &ObjectId) {
        self.snapshot_function(old_id);
        self.snapshot_function(new_id);
        self.snapshot_baseline_set_rename(BaselineSet::Functions, old_id, new_id);
        if self.baseline_functions.remove(old_id) {
            self.baseline_functions.insert(new_id.clone());
        } else if old_id != new_id {
            self.baseline_functions.remove(new_id);
        }
        if let Some(crate::_internal::model::function::FunctionOverlay::Present(mut function)) =
            self.local.functions.remove(old_id)
        {
            function.id = new_id.clone();
            self.local.functions.insert(
                new_id.clone(),
                crate::_internal::model::function::FunctionOverlay::Present(function),
            );
        }

        if !self.local.casts.casts_using_function(old_id).is_empty() {
            self.snapshot_casts();
            self.local.casts.rewire_function_id(old_id, new_id);
        }
        let trigger_ids: Vec<ObjectId> = self
            .local
            .triggers
            .iter()
            .filter_map(|(trigger_id, overlay)| match overlay {
                crate::_internal::model::trigger::TriggerOverlay::Present(trigger)
                    if trigger.function_id == *old_id =>
                {
                    Some(trigger_id.clone())
                }
                _ => None,
            })
            .collect();
        for trigger_id in trigger_ids {
            self.snapshot_trigger(&trigger_id);
            if let Some(crate::_internal::model::trigger::TriggerOverlay::Present(trigger)) =
                self.local.triggers.get_mut(&trigger_id)
            {
                trigger.function_id = new_id.clone();
            }
        }
        if self
            .local
            .event_triggers
            .values()
            .any(|et| et.function_id == *old_id)
        {
            self.snapshot_event_triggers();
            for et in self.local.event_triggers.values_mut() {
                if et.function_id == *old_id {
                    et.function_id = new_id.clone();
                }
            }
        }
        if self
            .local
            .access_methods
            .values()
            .any(|am| am.handler.as_ref() == Some(old_id))
        {
            self.snapshot_access_methods();
            for am in self.local.access_methods.values_mut() {
                if am.handler.as_ref() == Some(old_id) {
                    am.handler = Some(new_id.clone());
                }
            }
        }
        if self.local.foreign_data_wrappers.values().any(|fdw| {
            fdw.handler.as_ref() == Some(old_id) || fdw.validator.as_ref() == Some(old_id)
        }) {
            self.snapshot_foreign_data_wrappers();
            for fdw in self.local.foreign_data_wrappers.values_mut() {
                if fdw.handler.as_ref() == Some(old_id) {
                    fdw.handler = Some(new_id.clone());
                }
                if fdw.validator.as_ref() == Some(old_id) {
                    fdw.validator = Some(new_id.clone());
                }
            }
        }
        let support_users: Vec<ObjectId> = self
            .local
            .functions
            .iter()
            .filter_map(|(fn_id, overlay)| match overlay {
                crate::_internal::model::function::FunctionOverlay::Present(func)
                    if func.support_function.as_ref() == Some(old_id) =>
                {
                    Some(fn_id.clone())
                }
                _ => None,
            })
            .collect();
        for fn_id in support_users {
            self.snapshot_function(&fn_id);
            if let Some(crate::_internal::model::function::FunctionOverlay::Present(func)) =
                self.local.functions.get_mut(&fn_id)
            {
                func.support_function = Some(new_id.clone());
            }
        }
        self.snapshot_graph_full();
        self.local.graph.propagate_function_rename(old_id, new_id);
        self.remap_range_routine_reference(old_id, new_id);
        self.local.graph.add_edge(DependencyEdge::new(
            old_id.clone(),
            new_id.clone(),
            DependencyKind::RenameTo,
        ));

        // A name-only view reference follows the move only when the whole
        // written name moved. If an overload of the old name remains, the
        // reference may name either routine, so the chain stops being exact.
        let (old_schema, old_name) = DependencyGraph::split_routine_signature(old_id);
        let old_written_name = ObjectId::new(old_schema, old_name.to_string());
        if self
            .local
            .graph
            .has_view_reference_to_name(&old_written_name)
        {
            if self.routine_overloads_under(&old_written_name).count() > 0 {
                self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
            } else {
                let (new_schema, new_name) = DependencyGraph::split_routine_signature(new_id);
                self.local.graph.propagate_view_reference_rename(
                    &old_written_name,
                    &ObjectId::new(new_schema, new_name.to_string()),
                );
            }
        }
    }

    pub(super) fn validate_function_move(
        &mut self,
        old_id: &ObjectId,
        new_id: &ObjectId,
    ) -> Result<(), MutationResult> {
        if old_id == new_id {
            return Ok(());
        }
        self.ensure_schema_target(&new_id.schema)?;
        match self.local.functions.get(new_id) {
            Some(crate::_internal::model::function::FunctionOverlay::Present(_)) => Err(
                MutationResult::conflict(format!("routine '{}' already exists", new_id)),
            ),
            // A prior DROP in this migration leaves a tombstone but the
            // namespace is available again, just as it is in PostgreSQL.
            Some(crate::_internal::model::function::FunctionOverlay::Dropped) => Ok(()),
            None => Ok(()),
        }
    }

    /// Marks routine `id` as dropped, removes any custom casts implemented by `id`,
    /// and deletes all dependency edges referencing or owned by `id`.
    pub(super) fn drop_routine_with_edges(&mut self, id: &ObjectId) {
        if !self.local.casts.casts_using_function(id).is_empty() {
            self.snapshot_casts();
            self.local.casts.remove_casts_using_function(id);
        }
        let mut stats_to_drop: Vec<(ObjectId, ObjectId)> = Vec::new();
        let mut stats_drop_ids: HashSet<ObjectId> = HashSet::new();
        let mut taint_surviving_overload = false;
        let stat_edges: Vec<(ObjectId, ObjectId, Option<ObjectId>)> = self
            .local
            .graph
            .statistics_for_function(id)
            .into_iter()
            .filter_map(|e| match &e.kind {
                DependencyKind::StatisticsUsesRoutine {
                    table_id,
                    unresolved_name,
                } => Some((
                    e.dependent.clone(),
                    table_id.clone(),
                    unresolved_name.clone(),
                )),
                _ => None,
            })
            .collect();
        for (stats_id, table_id, unresolved_name) in stat_edges {
            if let Some(ref name_id) = unresolved_name
                && self.routine_overloads_under(name_id).any(|ov| ov != id)
            {
                taint_surviving_overload = true;
                continue;
            }
            if stats_drop_ids.insert(stats_id.clone()) {
                stats_to_drop.push((stats_id, table_id));
            }
        }
        if taint_surviving_overload {
            self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
        }
        if !stats_to_drop.is_empty() {
            for (stats_id, table_id) in &stats_to_drop {
                let resolved_table = self.local.graph.resolve_rename(table_id).clone();
                if self.local.relations.contains_key(&resolved_table) {
                    self.snapshot_relation(&resolved_table);
                    if let Some(RelationOverlay::Present(rel)) =
                        self.local.relations.get_mut(&resolved_table)
                    {
                        rel.extended_statistics.remove(stats_id);
                    }
                }
            }
            self.snapshot_graph_full();
            self.local.graph.retain_edges(|edge| {
                !(stats_drop_ids.contains(&edge.dependent)
                    && matches!(
                        edge.kind,
                        DependencyKind::StatisticsUsesRoutine { .. }
                            | DependencyKind::StatisticsUsesType { .. }
                    ))
            });
        }
        let col_default_edges: Vec<(ObjectId, String, Option<ObjectId>)> = self
            .local
            .graph
            .column_defaults_for_function(id)
            .into_iter()
            .filter_map(|e| match &e.kind {
                DependencyKind::ColumnDefaultOnRoutine {
                    column,
                    unresolved_name,
                } => Some((e.dependent.clone(), column.clone(), unresolved_name.clone())),
                _ => None,
            })
            .collect();
        let mut defaults_to_clear: Vec<(ObjectId, String)> = Vec::new();
        let mut taint_default_overload = false;
        for (table_id, col_name, unresolved_name) in col_default_edges {
            if let Some(ref name_id) = unresolved_name
                && self.routine_overloads_under(name_id).any(|ov| ov != id)
            {
                taint_default_overload = true;
                continue;
            }
            defaults_to_clear.push((table_id, col_name));
        }
        if taint_default_overload {
            self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
        }
        if !defaults_to_clear.is_empty() {
            for (table_id, col_name) in &defaults_to_clear {
                let resolved_table = self.local.graph.resolve_rename(table_id).clone();
                if self.local.relations.contains_key(&resolved_table) {
                    self.snapshot_relation(&resolved_table);
                    if let Some(RelationOverlay::Present(rel)) =
                        self.local.relations.get_mut(&resolved_table)
                        && let Some(col) = rel.columns.iter_mut().find(|c| c.name == *col_name)
                    {
                        col.default = None;
                        col.default_expr_text = None;
                    }
                }
            }
            let clear_set: HashSet<(ObjectId, String)> = defaults_to_clear.into_iter().collect();
            self.snapshot_graph_full();
            self.local.graph.retain_edges(|edge| {
                !matches!(
                    &edge.kind,
                    DependencyKind::ColumnDefaultOnRoutine { column, .. }
                        if clear_set.contains(&(edge.dependent.clone(), column.clone()))
                )
            });
        }
        self.snapshot_function(id);
        self.local.functions.insert(
            id.clone(),
            crate::_internal::model::function::FunctionOverlay::Dropped,
        );
        let has_routine_edges = self.local.graph.edges().iter().any(|edge| {
            edge.dependent == *id
                && matches!(
                    edge.kind,
                    DependencyKind::RoutineUsesRoutine { .. }
                        | DependencyKind::RoutineUsesRelation { .. }
                        | DependencyKind::RoutineUsesType
                )
        });
        if has_routine_edges {
            self.snapshot_graph_full();
            self.local.graph.retain_edges(|edge| {
                !(edge.dependent == *id
                    && matches!(
                        edge.kind,
                        DependencyKind::RoutineUsesRoutine { .. }
                            | DependencyKind::RoutineUsesRelation { .. }
                            | DependencyKind::RoutineUsesType
                    ))
            });
        }
    }

    pub(super) fn snapshot_function(&mut self, id: &ObjectId) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.functions.get(id).cloned().map(Box::new);
        self.local.push_undo(StateChange::FunctionSnapshot {
            id: id.clone(),
            previous,
        });
    }

    pub(super) fn snapshot_publication_rel_columns(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        self.local
            .push_undo(StateChange::PublicationRelColumnsSnapshot {
                previous: self.local.publication_rel_columns.clone(),
            });
    }

    pub(super) fn snapshot_publication(&mut self, name: &str) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.publications.get(name).cloned().map(Box::new);
        self.local.push_undo(StateChange::PublicationSnapshot {
            id: ObjectId::new("", name),
            previous,
        });
    }

    pub(super) fn snapshot_subscription(&mut self, name: &str) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.subscriptions.get(name).cloned().map(Box::new);
        let previous_baseline_name = self.local.subscription_baseline_names.get(name).cloned();
        self.local.push_undo(StateChange::SubscriptionSnapshot {
            id: ObjectId::new("", name),
            previous,
            previous_baseline_name,
        });
    }

    pub(super) fn snapshot_role(&mut self, id: &ObjectId) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.roles.get(id).cloned().map(Box::new);
        self.local.push_undo(StateChange::RoleSnapshot {
            id: id.clone(),
            previous,
        });
    }

    pub(super) fn snapshot_role_membership_grantors(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.role_membership_grantors.clone();
        let previous_complete = self.local.role_membership_grantors_complete;
        self.local
            .push_undo(StateChange::RoleMembershipGrantorsSnapshot {
                previous,
                previous_complete,
            });
    }

    pub(super) fn snapshot_trigger(&mut self, id: &ObjectId) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.triggers.get(id).cloned().map(Box::new);
        self.local.push_undo(StateChange::TriggerSnapshot {
            id: id.clone(),
            previous,
        });
    }

    pub(super) fn snapshot_constraint(&mut self, table_id: &ObjectId, name: &str) {
        if !self.local.records_undo() {
            return;
        }
        let key = (table_id.clone(), name.to_string());
        let previous = self.local.constraints.get(&key).cloned().map(Box::new);
        self.local.push_undo(StateChange::ConstraintSnapshot {
            table_id: table_id.clone(),
            name: name.to_string(),
            previous,
        });
    }

    pub(super) fn snapshot_role_context(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        self.local
            .push_undo(StateChange::RoleContextSnapshot(Box::new(
                crate::_internal::analysis::transaction::RoleContextSnapshot {
                    current_role: self.local.current_role.clone(),
                    current_role_known: self.local.current_role_known,
                    persistent_current_role: self.local.persistent_current_role.clone(),
                    persistent_current_role_known: self.local.persistent_current_role_known,
                    session_role: self.local.session_role.clone(),
                    session_role_known: self.local.session_role_known,
                    persistent_session_role: self.local.persistent_session_role.clone(),
                    persistent_session_role_known: self.local.persistent_session_role_known,
                    authenticated_role: self.local.authenticated_role.clone(),
                    authenticated_role_known: self.local.authenticated_role_known,
                },
            )));
    }

    pub(super) fn snapshot_temp_namespace(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.temp_namespace_created;
        let previous_search_path = self.local.search_path.clone();
        self.local.push_undo(StateChange::TempNamespaceSnapshot {
            previous,
            previous_search_path,
        });
    }

    pub(super) fn snapshot_search_path(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.search_path.clone();
        let previous_template = self.local.search_path_template.clone();
        let previous_session_template = self.local.session_search_path_template.clone();
        self.local.push_undo(StateChange::SearchPathSnapshot {
            previous,
            previous_template,
            previous_session_template,
        });
    }

    pub(super) fn snapshot_timeout_settings(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let lock_timeout = self.local.lock_timeout.clone();
        let statement_timeout = self.local.statement_timeout.clone();
        let idle_in_transaction_session_timeout =
            self.local.idle_in_transaction_session_timeout.clone();
        let transaction_timeout = self.local.transaction_timeout.clone();
        let check_function_bodies = self.local.check_function_bodies.clone();
        let timezone_is_utc = self.local.timezone_is_utc.clone();
        self.local
            .push_undo(StateChange::TimeoutSettingsSnapshot(Box::new(
                crate::_internal::analysis::transaction::TimeoutSettingsSnapshot {
                    lock_timeout,
                    statement_timeout,
                    idle_in_transaction_session_timeout,
                    transaction_timeout,
                    check_function_bodies,
                    timezone_is_utc,
                },
            )));
    }

    pub(super) fn snapshot_generation_counter(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.generation_counter;
        self.local
            .push_undo(StateChange::GenerationCounterSnapshot { previous });
    }

    pub(super) fn snapshot_baseline_set_rename(
        &mut self,
        set: BaselineSet,
        old: &ObjectId,
        new: &ObjectId,
    ) {
        if !self.local.records_undo() {
            return;
        }
        let (old_present, new_present) = match set {
            BaselineSet::Relations => (
                self.baseline_relations.contains(old),
                self.baseline_relations.contains(new),
            ),
            BaselineSet::Indexes => (
                self.baseline_indexes.contains(old),
                self.baseline_indexes.contains(new),
            ),
            BaselineSet::FkDependencies => (
                self.baseline_fk_dependencies.contains(old),
                self.baseline_fk_dependencies.contains(new),
            ),
            BaselineSet::Sequences => (
                self.baseline_sequences.contains(old),
                self.baseline_sequences.contains(new),
            ),
            BaselineSet::Functions => (
                self.baseline_functions.contains(old),
                self.baseline_functions.contains(new),
            ),
        };
        self.local
            .push_undo(StateChange::BaselineSetRenameSnapshot {
                set,
                old: old.clone(),
                new: new.clone(),
                old_present,
                new_present,
            });
    }

    pub(super) fn snapshot_confidence(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.confidence.clone();
        self.local
            .push_undo(StateChange::ConfidenceSnapshot { previous });
    }

    pub(super) fn snapshot_evidence(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let len = self.local.evidence.records().len();
        self.local
            .push_undo(StateChange::EvidenceLengthMarker { len });
    }

    pub(super) fn snapshot_not_evaluated(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let len = self.not_evaluated.len();
        self.local
            .push_undo(StateChange::NotEvaluatedLength { len });
    }

    pub(super) fn snapshot_co_dropped_objects(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.co_dropped_objects.clone();
        self.local
            .push_undo(StateChange::CoDroppedObjectsSnapshot { previous });
    }
}
