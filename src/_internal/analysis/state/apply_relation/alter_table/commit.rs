//! Commit phase for `ALTER TABLE` subcommands after preflight validation succeeds.
//!
//! Mutates [`RelationState`], constraints, indexes, sequences, triggers, and dependency graph edges
//! while recording undo snapshots on the active transaction frame.

use super::*;
use crate::_internal::analysis::mutations::IdentitySequenceOptionsMutation;

impl AnalysisState {
    /// Applies a validated [`AlterTable`] action to the catalog state and dependency graph.
    pub(super) fn commit_alter_table(
        &mut self,
        alter: &AlterTable,
        context: AlterTableContext,
    ) -> MutationResult {
        let AlterTableContext {
            recursive_rename_descendants,
            relation_columns_known,
            effective_fk_target_columns,
            implicit_add,
            owned_sequences_for_column,
            drop_column_constraints,
            drop_column_indexes,
            drop_column_statistics,
            cascade_generated_columns,
            cascade_view_roots,
            cascade_routine_roots,
        } = context;
        let action_type_id = match &alter.action {
            AlterTableActionMutation::AddColumn { ty, .. } => ty
                .as_deref()
                .and_then(|raw| self.resolve_type_reference(raw)),
            AlterTableActionMutation::SetType { ty, .. } => self.resolve_type_reference(ty),
            _ => None,
        };
        // Not-null constraint state lives in `self.local.constraints` and the
        // graph, not the relation overlay. Collect the transitions applied to
        // `rel` here and replay them once the `rel` borrow (below) is released
        // so the `&mut self` calls do not contend with the overlay borrow.
        let mut deferred_not_null: Vec<(String, bool)> = Vec::new();
        // Before the overlay borrow: tainting needs `&mut self`.
        if let AlterTableActionMutation::SetType { ty, .. } = &alter.action
            && let Some(conflict) = self.check_declared_type(ty)
        {
            return conflict;
        }
        // Resolved before the mutable borrow below, which the catalogue lookup
        // cannot coexist with.
        let declared_type_modifier = match &alter.action {
            AlterTableActionMutation::SetType { ty, .. } => {
                ParsedDataType::parse(ty, self.builtin_types()).atttypmod()
            }
            _ => None,
        };
        // Reloption validation reads the target's catalogue kind and taints,
        // both of which the overlay borrow below would otherwise block.
        match &alter.action {
            AlterTableActionMutation::SetTableOptions { attributes } => {
                if let Err(result) = self.validate_alter_table_set_options(&alter.id, attributes) {
                    return result;
                }
            }
            AlterTableActionMutation::ResetTableOptions { attributes } => {
                if let Err(result) = self.validate_alter_table_reset_options(&alter.id, attributes)
                {
                    return result;
                }
            }
            AlterTableActionMutation::SetColumnOptions { attributes, .. } => {
                if let Err(result) = self.validate_column_options(attributes) {
                    return result;
                }
            }
            AlterTableActionMutation::ResetColumnOptions { attributes, .. } => {
                if let Err(result) = self.validate_column_reset_options(attributes) {
                    return result;
                }
            }
            _ => {}
        }

        if self
            .local
            .relations
            .get(&alter.id)
            .is_some_and(|overlay| matches!(overlay, RelationOverlay::Present(_)))
        {
            if let Some(early) = self.commit_alter_table_column_and_property_overlay(
                alter,
                action_type_id,
                declared_type_modifier,
                &implicit_add,
                &drop_column_statistics,
                &cascade_generated_columns,
                &mut deferred_not_null,
            ) {
                return early;
            }
            if let Some(early) = self.commit_alter_table_fk_check_and_lifecycle_constraints(
                alter,
                relation_columns_known,
                effective_fk_target_columns,
            ) {
                return early;
            }
            if let Some(early) = self.commit_alter_table_key_constraints_and_hierarchy_overlay(
                alter,
                relation_columns_known,
            ) {
                return early;
            }
        }
        // Phase 1 already renamed `from` -> `to` on `alter.id`, so Phase 5's
        // `rename_relations_column_metadata_batch` only records undo entries for descendants.
        if let AlterTableActionMutation::RenameColumn { from, to } = &alter.action
            && self.local.records_undo()
        {
            self.local.push_undo(
                crate::_internal::analysis::transaction::StateChange::ColumnRename {
                    table_id: alter.id.clone(),
                    old_name: from.clone(),
                    new_name: to.clone(),
                },
            );
        }
        for (column, register) in deferred_not_null {
            if register {
                self.register_not_null_constraint(&alter.id, &column);
            } else {
                self.drop_not_null_constraint(&alter.id, &column);
            }
        }
        if !drop_column_statistics.is_empty() {
            self.snapshot_graph_full();
            self.local.graph.retain_edges(|edge| {
                !(drop_column_statistics.contains(&edge.dependent)
                    && matches!(
                        edge.kind,
                        DependencyKind::StatisticsUsesRoutine { .. }
                            | DependencyKind::StatisticsUsesType { .. }
                    ))
            });
        }
        if let Some(early) = self.commit_alter_table_hierarchy_and_edge_phases(
            alter,
            recursive_rename_descendants,
            implicit_add,
        ) {
            return early;
        }
        self.commit_alter_table_drop_and_rename_cleanup(
            alter,
            owned_sequences_for_column,
            drop_column_constraints,
            drop_column_indexes,
            cascade_generated_columns,
            cascade_view_roots,
            cascade_routine_roots,
        );
        MutationResult::Applied
    }

    /// Applies column and table-property overlay mutations directly to the target `RelationState`.
    #[allow(clippy::too_many_arguments)]
    fn commit_alter_table_column_and_property_overlay(
        &mut self,
        alter: &AlterTable,
        action_type_id: Option<ObjectId>,
        declared_type_modifier: Option<i32>,
        implicit_add: &Option<(
            ObjectId,
            String,
            SequenceKind,
            Option<IdentitySequenceOptionsMutation>,
        )>,
        drop_column_statistics: &HashSet<ObjectId>,
        cascade_generated_columns: &HashSet<String>,
        deferred_not_null: &mut Vec<(String, bool)>,
    ) -> Option<MutationResult> {
        let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(&alter.id) else {
            return None;
        };
        match &alter.action {
            AlterTableActionMutation::AddColumn {
                name,
                ty,
                if_not_exists,
                not_null,
                default,
                depends_on,
                generation,
                identity_sequence: _,
                generated_expr,
                generated_expr_sql,
            } => {
                if let Some(existing_col) = rel.columns.iter().find(|c| c.name == *name) {
                    if *if_not_exists {
                        return Some(MutationResult::NoOp);
                    }
                    return Some(MutationResult::conflict(format!(
                        "column '{}' already exists with type {}; this statement adds it again with type {}",
                        name,
                        existing_col.data_type.as_deref().unwrap_or("unknown"),
                        ty.as_deref().unwrap_or("unknown")
                    )));
                }
                if rel.columns.len() >= 1600 {
                    return Some(MutationResult::conflict(
                        "tables can have at most 1600 columns".to_string(),
                    ));
                }
                rel.apply_column_action(&ColumnAction::Add {
                    name: name.clone(),
                    data_type: ty.clone(),
                    not_null: *not_null,
                    default: default.clone(),
                });
                if *not_null {
                    deferred_not_null.push((name.clone(), true));
                }
                if let Some(column) = rel.columns.iter_mut().find(|column| column.name == *name) {
                    column.type_id = action_type_id.clone();
                    if matches!(
                        generation,
                        crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                            | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                    ) {
                        column.generated = Some(true);
                    }
                }
                match generation {
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                    | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual => {
                        rel.generated_columns.insert(
                                name.clone(),
                                crate::_internal::model::relation::GeneratedColumnState {
                                    kind: match generation {
                                        crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored => crate::_internal::model::relation::GeneratedColumnKind::Stored,
                                        crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual => crate::_internal::model::relation::GeneratedColumnKind::Virtual,
                                        _ => unreachable!("generated kind checked above"),
                                    },
                                    expression: generated_expr_sql.clone(),
                                },
                            );
                    }
                    crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways => {
                        rel.identity_columns.insert(
                            name.clone(),
                            crate::_internal::model::relation::IdentityGeneration::Always,
                        );
                    }
                    crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault => {
                        rel.identity_columns.insert(
                            name.clone(),
                            crate::_internal::model::relation::IdentityGeneration::ByDefault,
                        );
                    }
                    _ => {}
                }

                if let Some((sequence_id, column_name, _, _)) = implicit_add
                    && column_name == name
                    && let Some(column) = rel.columns.iter_mut().find(|column| column.name == *name)
                {
                    column.default = Some(Self::sequence_nextval_default(sequence_id));
                    column.default_expr_text = Some(format!(
                        "nextval('{}.{}'::regclass)",
                        sequence_id.schema, sequence_id.name
                    ));
                    column.is_nullable = false;
                }

                if let Some((source_table, source_col)) = depends_on {
                    self.snapshot_graph();
                    self.local.graph.add_edge(DependencyEdge::new(
                        alter.id.clone(),
                        source_table.clone(),
                        DependencyKind::ColumnGeneratedFrom {
                            column: name.clone(),
                            depends_on_column: source_col.clone(),
                        },
                    ));
                }
                if let Some(expr) = generated_expr
                    && let Some(references) = expr.referenced_columns()
                {
                    self.snapshot_graph();
                    for depends_on_column in references {
                        self.local.graph.add_edge(DependencyEdge::new(
                            alter.id.clone(),
                            alter.id.clone(),
                            DependencyKind::ColumnGeneratedFrom {
                                column: name.clone(),
                                depends_on_column,
                            },
                        ));
                    }
                }
            }
            AlterTableActionMutation::DropColumn {
                name,
                if_exists,
                cascade,
            } => {
                if !rel.has_column(name) {
                    if *if_exists {
                        // Column doesn't exist and IF EXISTS was specified: no-op
                        return Some(MutationResult::NoOp);
                    }
                    return Some(MutationResult::conflict(format!(
                        "column '{}' does not exist on relation '{}'",
                        name, alter.id
                    )));
                }
                rel.apply_column_action(&ColumnAction::Drop { name: name.clone() });
                if !drop_column_statistics.is_empty() {
                    rel.extended_statistics
                        .retain(|id, _| !drop_column_statistics.contains(id));
                }
                if *cascade {
                    let dropped_policies: Vec<String> = rel
                        .policy_columns
                        .iter()
                        .filter(|(_, cols)| {
                            cols.contains(name)
                                || cascade_generated_columns
                                    .iter()
                                    .any(|gen_col| cols.contains(gen_col))
                        })
                        .map(|(pol, _)| pol.clone())
                        .collect();
                    for pol in dropped_policies {
                        rel.policies.remove(&pol);
                        rel.policy_commands.remove(&pol);
                        rel.policy_permissive.remove(&pol);
                        rel.policy_columns.remove(&pol);
                        rel.policy_clause_columns.remove(&pol);
                    }
                }
                for generated_column in cascade_generated_columns {
                    if rel.has_column(generated_column) {
                        rel.apply_column_action(&ColumnAction::Drop {
                            name: generated_column.clone(),
                        });
                        deferred_not_null.push((generated_column.clone(), false));
                    }
                }
            }
            AlterTableActionMutation::RenameColumn { from, to } => {
                rel.apply_column_action(&ColumnAction::Rename {
                    from: from.clone(),
                    to: to.clone(),
                });
            }
            AlterTableActionMutation::SetNotNull { column } => {
                rel.apply_column_action(&ColumnAction::SetNotNull {
                    name: column.clone(),
                });
                deferred_not_null.push((column.clone(), true));
            }
            AlterTableActionMutation::AddNotNullConstraint { column, .. } => {
                rel.apply_column_action(&ColumnAction::SetNotNull {
                    name: column.clone(),
                });
            }
            AlterTableActionMutation::DropNotNull { column } => {
                rel.apply_column_action(&ColumnAction::DropNotNull {
                    name: column.clone(),
                });
                deferred_not_null.push((column.clone(), false));
            }
            AlterTableActionMutation::SetType { column, ty, .. } => {
                rel.apply_column_action(&ColumnAction::SetType {
                    name: column.clone(),
                    data_type: ty.clone(),
                });
                if let Some(col) = rel.columns.iter_mut().find(|entry| entry.name == *column) {
                    col.type_id = action_type_id.clone();
                    // Keep type_modifier in sync with the new DDL-declared type so
                    // partition-column compatibility checks (which compare type_modifier
                    // between parent and child columns) remain correct after a type change.
                    col.type_modifier = declared_type_modifier;
                }
            }
            AlterTableActionMutation::SetDefault { column, default } => {
                rel.apply_column_action(&ColumnAction::SetDefault {
                    name: column.clone(),
                    default: default.clone(),
                });
            }
            AlterTableActionMutation::AddIdentity {
                column, generation, ..
            } => {
                rel.identity_columns.insert(
                    column.clone(),
                    match generation {
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways => {
                            crate::_internal::model::relation::IdentityGeneration::Always
                        }
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault => {
                            crate::_internal::model::relation::IdentityGeneration::ByDefault
                        }
                        _ => unreachable!("ADD IDENTITY carries an identity generation"),
                    },
                );
                if let Some((sequence_id, column_name, _, _)) = implicit_add
                    && column_name == column
                    && let Some(column_state) =
                        rel.columns.iter_mut().find(|state| state.name == *column)
                {
                    column_state.default = Some(Self::sequence_nextval_default(sequence_id));
                    column_state.default_expr_text = Some(format!(
                        "nextval('{}.{}'::regclass)",
                        sequence_id.schema, sequence_id.name
                    ));
                    column_state.is_nullable = false;
                }
            }
            AlterTableActionMutation::DropIdentity { column, .. } => {
                rel.identity_columns.remove(column);
                if let Some(column_state) =
                    rel.columns.iter_mut().find(|state| state.name == *column)
                {
                    column_state.default = None;
                    column_state.default_expr_text = None;
                }
            }
            AlterTableActionMutation::SetIdentityGeneration {
                column,
                generation: Some(generation),
                ..
            } => {
                rel.identity_columns.insert(
                    column.clone(),
                    match generation {
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways => {
                            crate::_internal::model::relation::IdentityGeneration::Always
                        }
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault => {
                            crate::_internal::model::relation::IdentityGeneration::ByDefault
                        }
                        _ => unreachable!("SET GENERATED carries an identity generation"),
                    },
                );
            }
            AlterTableActionMutation::SetIdentityGeneration {
                generation: None, ..
            } => {}
            AlterTableActionMutation::SetStorage { column, mode } => {
                rel.apply_column_action(&ColumnAction::SetStorage {
                    name: column.clone(),
                    mode: mode.clone(),
                });
            }
            AlterTableActionMutation::SetCompression { column, method } => {
                rel.apply_column_action(&ColumnAction::SetCompression {
                    name: column.clone(),
                    method: method.clone(),
                });
            }
            AlterTableActionMutation::SetStatistics { column, target } => {
                rel.apply_column_action(&ColumnAction::SetStatistics {
                    name: column.clone(),
                    target: *target,
                });
            }
            AlterTableActionMutation::SetColumnOptions { column, attributes } => {
                rel.apply_column_action(&ColumnAction::SetOptions {
                    name: column.clone(),
                    options: attributes
                        .iter()
                        .map(|attribute| {
                            (
                                attribute.key(),
                                attribute
                                    .value
                                    .clone()
                                    .unwrap_or_else(|| "true".to_string()),
                            )
                        })
                        .collect(),
                });
            }
            AlterTableActionMutation::ResetColumnOptions { column, attributes } => {
                rel.apply_column_action(&ColumnAction::ResetOptions {
                    name: column.clone(),
                    names: attributes.iter().map(|attribute| attribute.key()).collect(),
                });
            }
            AlterTableActionMutation::DropGeneratedExpression { column, .. } => {
                if let Some(entry) = rel.columns.iter_mut().find(|entry| entry.name == *column) {
                    entry.generated = Some(false);
                }
                rel.generated_columns.remove(column);
            }
            AlterTableActionMutation::SetTablespace { tablespace } => {
                rel.tablespace = Some(tablespace.clone());
            }
            AlterTableActionMutation::SetAccessMethod { access_method } => {
                rel.access_method = access_method.clone();
            }
            AlterTableActionMutation::SetPersistence { persistence } => {
                rel.persistence = persistence.clone();
            }
            AlterTableActionMutation::SetCluster { index } => {
                rel.cluster_index = index.as_ref().map(|index| index.name.clone());
            }
            AlterTableActionMutation::SetRowSecurity { enabled } => {
                rel.row_security = Some(*enabled);
            }
            AlterTableActionMutation::SetForceRowSecurity { enabled } => {
                rel.force_row_security = Some(*enabled);
            }
            AlterTableActionMutation::SetReplicaIdentity { option } => {
                rel.replica_identity = Some(match option {
                    crate::_internal::analysis::mutations::ReplicaIdentityMutation::Default => {
                        "DEFAULT".to_string()
                    }
                    crate::_internal::analysis::mutations::ReplicaIdentityMutation::Full => {
                        "FULL".to_string()
                    }
                    crate::_internal::analysis::mutations::ReplicaIdentityMutation::Nothing => {
                        "NOTHING".to_string()
                    }
                    crate::_internal::analysis::mutations::ReplicaIdentityMutation::UsingIndex(
                        index,
                    ) => format!("USING INDEX {}", index.name),
                });
            }
            AlterTableActionMutation::SetOfType { type_id } => {
                rel.of_type = type_id.clone();
            }
            AlterTableActionMutation::SetTableOptions { attributes } => {
                crate::_internal::analysis::state::apply_view::store_relation_options(
                    &mut rel.table_options,
                    attributes,
                );
            }
            AlterTableActionMutation::ResetTableOptions { attributes } => {
                for attribute in attributes {
                    rel.table_options.remove(&attribute.key());
                }
            }
            AlterTableActionMutation::SetGeneratedExpression {
                column,
                expression_sql,
                ..
            } => {
                if let Some(generated) = rel.generated_columns.get_mut(column) {
                    generated.expression = Some(expression_sql.clone());
                }
            }
            AlterTableActionMutation::AlterColumnInheritance => {
                // This form has a typed parse but changes inheritance metadata
                // that RelationState cannot yet represent. Never leave
                // subsequent statements exact.
                self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
            }
            AlterTableActionMutation::MergePartitions { sources, target } => {
                let merged_bound = self
                    .compute_merged_partition_bound(&alter.id, sources)
                    .ok()
                    .flatten();
                if merged_bound.is_none() {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                }
                let mut all_known_rows = true;
                let mut total_rows: u64 = 0;
                for src in sources {
                    match self.local.relations.get(src) {
                        Some(RelationOverlay::Present(r)) => match r.estimated_rows {
                            Some(rows) => total_rows = total_rows.saturating_add(rows),
                            None => all_known_rows = false,
                        },
                        _ => all_known_rows = false,
                    }
                }
                let parent_template = match self.local.relations.get(&alter.id) {
                    Some(RelationOverlay::Present(parent)) => Some((
                        parent.columns.clone(),
                        parent.columns_complete,
                        parent.persistence.clone(),
                        parent.owner.clone(),
                    )),
                    _ => None,
                };
                let reused_target_rel = if sources.contains(target) {
                    match self.local.relations.get(target) {
                        Some(RelationOverlay::Present(existing)) => Some(existing.clone()),
                        _ => None,
                    }
                } else {
                    None
                };
                self.snapshot_graph_full();
                for src in sources {
                    self.snapshot_relation(src);
                    if src != target {
                        self.local
                            .relations
                            .insert(src.clone(), RelationOverlay::Dropped);
                    }
                    self.local.graph.retain_edges(|edge| {
                        !(matches!(edge.kind, DependencyKind::PartitionOf)
                            && edge.dependent == *src
                            && edge.referenced == alter.id)
                    });
                }
                self.snapshot_relation(target);
                let new_rel = if let Some(mut existing) = reused_target_rel {
                    existing.partition_bound = merged_bound;
                    existing.estimated_rows = all_known_rows.then_some(total_rows);
                    existing
                } else {
                    let mut created = RelationState {
                        id: target.clone(),
                        kind: RelationKind::Table,
                        created_at_tx_depth: self.local.transactions.len(),
                        partition_bound: merged_bound,
                        estimated_rows: all_known_rows.then_some(total_rows),
                        ..Default::default()
                    };
                    if let Some((cols, cols_complete, persistence, owner)) = parent_template {
                        for col in &cols {
                            created.column_inheritance.insert(
                                col.name.clone(),
                                crate::_internal::model::relation::ColumnInheritance {
                                    parent_count: 1,
                                    is_local: false,
                                },
                            );
                        }
                        created.columns = cols;
                        created.columns_complete = cols_complete;
                        created.persistence = persistence;
                        created.owner = owner;
                    }
                    created
                };
                self.local
                    .relations
                    .insert(target.clone(), RelationOverlay::Present(new_rel));
                self.local.graph.add_edge(DependencyEdge::new(
                    target.clone(),
                    alter.id.clone(),
                    DependencyKind::PartitionOf,
                ));
            }
            AlterTableActionMutation::SplitPartition { source, targets } => {
                let all_bounds_modeled = self
                    .validate_split_partition_bounds(&alter.id, source, targets)
                    .unwrap_or(false);
                if !all_bounds_modeled {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                }
                let parent_template = match self.local.relations.get(&alter.id) {
                    Some(RelationOverlay::Present(parent)) => Some((
                        parent.columns.clone(),
                        parent.columns_complete,
                        parent.persistence.clone(),
                        parent.owner.clone(),
                    )),
                    _ => None,
                };
                let source_estimated_rows = match self.local.relations.get(source) {
                    Some(RelationOverlay::Present(rel)) => rel.estimated_rows,
                    _ => None,
                };
                let target_estimated_rows = if source_estimated_rows == Some(0) {
                    Some(0)
                } else {
                    None
                };
                let reused_source_rel = match self.local.relations.get(source) {
                    Some(RelationOverlay::Present(existing)) => Some(existing.clone()),
                    _ => None,
                };
                self.snapshot_graph_full();
                self.snapshot_relation(source);
                let source_reused = targets.iter().any(|t| t.id == *source);
                if !source_reused {
                    self.local
                        .relations
                        .insert(source.clone(), RelationOverlay::Dropped);
                }
                self.local.graph.retain_edges(|edge| {
                    !(matches!(edge.kind, DependencyKind::PartitionOf)
                        && edge.dependent == *source
                        && edge.referenced == alter.id)
                });
                for t in targets {
                    self.snapshot_relation(&t.id);
                    let new_rel = if t.id == *source
                        && let Some(mut existing) = reused_source_rel.clone()
                    {
                        existing.partition_bound = Some(canonical_partition_bound(&t.bound));
                        existing.estimated_rows = target_estimated_rows;
                        existing
                    } else {
                        let mut created = RelationState {
                            id: t.id.clone(),
                            kind: RelationKind::Table,
                            partition_bound: Some(canonical_partition_bound(&t.bound)),
                            estimated_rows: target_estimated_rows,
                            created_at_tx_depth: self.local.transactions.len(),
                            ..Default::default()
                        };
                        if let Some((cols, cols_complete, persistence, owner)) = &parent_template {
                            for col in cols {
                                created.column_inheritance.insert(
                                    col.name.clone(),
                                    crate::_internal::model::relation::ColumnInheritance {
                                        parent_count: 1,
                                        is_local: false,
                                    },
                                );
                            }
                            created.columns = cols.clone();
                            created.columns_complete = *cols_complete;
                            created.persistence = persistence.clone();
                            created.owner = owner.clone();
                        }
                        created
                    };
                    self.local
                        .relations
                        .insert(t.id.clone(), RelationOverlay::Present(new_rel));
                    self.local.graph.add_edge(DependencyEdge::new(
                        t.id.clone(),
                        alter.id.clone(),
                        DependencyKind::PartitionOf,
                    ));
                }
            }
            _ => {}
        }
        None
    }

    /// Applies foreign-key, CHECK, drop/rename constraint, and constraint-validation overlay mutations.
    fn commit_alter_table_fk_check_and_lifecycle_constraints(
        &mut self,
        alter: &AlterTable,
        relation_columns_known: bool,
        effective_fk_target_columns: Option<Vec<String>>,
    ) -> Option<MutationResult> {
        let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&alter.id) else {
            return None;
        };
        let generation = rel.generation;
        match &alter.action {
            AlterTableActionMutation::AddForeignKey {
                constraint_name,
                to_table,
                from_columns,
                to_columns,
                not_valid,
                not_enforced,
                on_delete_cascade,
                on_update_cascade,
                ..
            } => {
                let constraint_name = constraint_name.clone().unwrap_or_else(|| {
                    self.next_generated_constraint_name_avoiding(
                        &alter.id,
                        &alter.id.name,
                        Some(&from_columns.join("_")),
                        "fkey",
                        &HashSet::new(),
                    )
                });
                self.snapshot_constraint(&alter.id, &constraint_name);
                self.local.constraints.insert(
                    (alter.id.clone(), constraint_name.clone()),
                    ConstraintState {
                        table_id: alter.id.clone(),
                        name: constraint_name.clone(),
                        kind: ConstraintKind::ForeignKey,
                        validated: !*not_valid && !*not_enforced,
                        enforced: !*not_enforced,
                        definition: None,
                        backing_index: None,
                    },
                );
                if (*on_delete_cascade || *on_update_cascade)
                    && let Some(RelationOverlay::Present(r)) =
                        self.local.relations.get_mut(&alter.id)
                {
                    if *on_delete_cascade {
                        r.on_delete_cascade_fks.insert(constraint_name.clone());
                    }
                    if *on_update_cascade {
                        r.on_update_cascade_fks.insert(constraint_name.clone());
                    }
                }
                let edge = DependencyEdge::new(
                    alter.id.clone(),
                    to_table.clone(),
                    DependencyKind::ForeignKey {
                        constraint_name: Some(constraint_name),
                        from_columns: from_columns.clone(),
                        to_columns: effective_fk_target_columns
                            .clone()
                            .unwrap_or_else(|| to_columns.clone()),
                        operator_evidence: None,
                        from_generation: generation,
                    },
                );
                self.snapshot_graph();
                self.local.graph.add_edge(edge.clone());
                self.clone_foreign_key_to_partition_descendants(&alter.id, &edge);
            }
            AlterTableActionMutation::DropConstraint { name, .. } => {
                if let Some(RelationOverlay::Present(r)) = self.local.relations.get_mut(&alter.id) {
                    r.on_delete_cascade_fks.remove(name);
                    r.on_update_cascade_fks.remove(name);
                }
                self.snapshot_constraint(&alter.id, name);
                let removed_constraint = self
                    .local
                    .constraints
                    .remove(&(alter.id.clone(), name.clone()));
                if let Some(index) = removed_constraint
                    .as_ref()
                    .filter(|constraint| {
                        matches!(
                            constraint.kind,
                            ConstraintKind::PrimaryKey
                                | ConstraintKind::Unique
                                | ConstraintKind::Exclusion
                        )
                    })
                    .and_then(|constraint| constraint.backing_index.as_ref())
                {
                    self.snapshot_relation(&alter.id);
                    if let Some(RelationOverlay::Present(relation)) =
                        self.local.relations.get_mut(&alter.id)
                    {
                        relation.clear_index_settings(&index.name);
                    }
                    self.snapshot_graph_full();
                    self.local.graph.retain_edges(|edge| {
                        !(edge.dependent == *index
                            && matches!(edge.kind, DependencyKind::IndexOnRelation { .. }))
                    });
                }
                if let Some(ref c) = removed_constraint
                    && c.kind == crate::_internal::model::constraint::ConstraintKind::NotNull
                {
                    // A not-null constraint guards exactly one column; PG18
                    // allows it to be dropped by name like any other
                    // constraint, which releases the column's nullability.
                    let resolution_graph = self.local.graph.clone();
                    let guarded_column: Option<String> =
                        self.local.graph.edges().iter().find_map(|edge| {
                            if resolution_graph.resolve_rename(&edge.dependent) != &alter.id {
                                return None;
                            }
                            if let DependencyKind::ConstraintOnRelation {
                                constraint_name,
                                columns,
                                is_primary: false,
                                ..
                            } = &edge.kind
                                && constraint_name == name
                                && columns.len() == 1
                            {
                                Some(columns[0].clone())
                            } else {
                                None
                            }
                        });
                    if let Some(column) = guarded_column {
                        self.snapshot_relation(&alter.id);
                        if let Some(RelationOverlay::Present(rel)) =
                            self.local.relations.get_mut(&alter.id)
                            && let Some(col) = rel.columns.iter_mut().find(|c| c.name == column)
                        {
                            col.is_nullable = true;
                        }
                    }
                }

                if self
                    .baseline_foreign_keys
                    .contains(&(alter.id.clone(), name.clone()))
                {
                    self.snapshot_baseline_foreign_keys();
                    self.baseline_foreign_keys
                        .remove(&(alter.id.clone(), name.clone()));
                }
                if self
                    .baseline_constraints
                    .contains(&(alter.id.clone(), name.clone()))
                {
                    self.snapshot_baseline_constraints();
                    self.baseline_constraints
                        .remove(&(alter.id.clone(), name.clone()));
                }
                // Cascade constraint & backing-index removal to partition descendants.
                let parent_cols: Option<Vec<String>> =
                    self.local.graph.edges().iter().find_map(|e| {
                        if self.local.graph.resolve_rename(&e.dependent) != &alter.id {
                            return None;
                        }
                        match &e.kind {
                            DependencyKind::ConstraintOnRelation {
                                constraint_name,
                                columns,
                                ..
                            } if constraint_name == name => Some(columns.clone()),
                            _ => None,
                        }
                    });
                let parent_kind = removed_constraint.as_ref().map(|c| c.kind);
                let parent_backing_idx = removed_constraint
                    .as_ref()
                    .and_then(|c| c.backing_index.clone());
                let attached_child_indexes: HashSet<ObjectId> = parent_backing_idx
                    .as_ref()
                    .map(|pidx| {
                        let mut set = HashSet::new();
                        let mut queue = vec![pidx.clone()];
                        while let Some(cur) = queue.pop() {
                            for e in self.local.graph.edges() {
                                if matches!(e.kind, DependencyKind::IndexPartitionOf)
                                    && self.local.graph.resolve_rename(&e.referenced) == &cur
                                {
                                    let dep = self.local.graph.resolve_rename(&e.dependent).clone();
                                    if set.insert(dep.clone()) {
                                        queue.push(dep);
                                    }
                                }
                            }
                        }
                        set
                    })
                    .unwrap_or_default();
                let mut descendants = self.local.graph.partition_descendants(&alter.id);
                if parent_kind == Some(ConstraintKind::NotNull) && !alter.only {
                    for inh in self.inherited_descendants(&alter.id) {
                        if !descendants.contains(&inh) {
                            descendants.push(inh);
                        }
                    }
                }
                let mut child_drops: Vec<(ObjectId, String, Option<ObjectId>)> = Vec::new();
                for child in &descendants {
                    // For PK/UNIQUE on partitioned tables, prefer the child constraint owning an attached child index.
                    let matched_via_index: Option<String> = if !attached_child_indexes.is_empty()
                        && matches!(
                            parent_kind,
                            Some(ConstraintKind::PrimaryKey | ConstraintKind::Unique)
                        ) {
                        self.local.constraints.iter().find_map(|((tid, cname), c)| {
                            (tid == child
                                && parent_kind.is_none_or(|pk| c.kind == pk)
                                && c.backing_index
                                    .as_ref()
                                    .is_some_and(|bi| attached_child_indexes.contains(bi)))
                            .then(|| cname.clone())
                        })
                    } else {
                        None
                    };
                    // Otherwise match by exact name (and kind), or fallback by kind+columns with exact ConstraintKind verification.
                    let matched_cname: Option<String> = matched_via_index.or_else(|| {
                        if self
                            .local
                            .constraints
                            .get(&(child.clone(), name.clone()))
                            .is_some_and(|c| parent_kind.is_none_or(|pk| c.kind == pk))
                        {
                            Some(name.clone())
                        } else if let (Some(kind), Some(cols)) = (&parent_kind, &parent_cols)
                            && matches!(kind, ConstraintKind::PrimaryKey | ConstraintKind::Unique)
                        {
                            self.local.graph.edges().iter().find_map(|e| {
                                if self.local.graph.resolve_rename(&e.dependent) != child {
                                    return None;
                                }
                                if let DependencyKind::ConstraintOnRelation {
                                    constraint_name,
                                    columns,
                                    is_primary,
                                    ..
                                } = &e.kind
                                    && columns == cols
                                    && ((*kind == ConstraintKind::PrimaryKey && *is_primary)
                                        || (*kind == ConstraintKind::Unique && !*is_primary))
                                    && self
                                        .local
                                        .constraints
                                        .get(&(child.clone(), constraint_name.clone()))
                                        .is_some_and(|c| c.kind == *kind)
                                {
                                    Some(constraint_name.clone())
                                } else {
                                    None
                                }
                            })
                        } else {
                            None
                        }
                    });
                    if let Some(cname) = matched_cname {
                        self.snapshot_constraint(child, &cname);
                        let removed_child = self
                            .local
                            .constraints
                            .remove(&(child.clone(), cname.clone()));
                        let child_idx = removed_child
                            .as_ref()
                            .filter(|c| {
                                matches!(
                                    c.kind,
                                    ConstraintKind::PrimaryKey
                                        | ConstraintKind::Unique
                                        | ConstraintKind::Exclusion
                                )
                            })
                            .and_then(|c| c.backing_index.clone());
                        if let Some(ref idx) = child_idx {
                            self.snapshot_relation(child);
                            if let Some(RelationOverlay::Present(rel)) =
                                self.local.relations.get_mut(child)
                            {
                                rel.clear_index_settings(&idx.name);
                            }
                        }
                        if self
                            .baseline_constraints
                            .contains(&(child.clone(), cname.clone()))
                        {
                            self.snapshot_baseline_constraints();
                            self.baseline_constraints
                                .remove(&(child.clone(), cname.clone()));
                        }
                        if self
                            .baseline_foreign_keys
                            .contains(&(child.clone(), cname.clone()))
                        {
                            self.snapshot_baseline_foreign_keys();
                            self.baseline_foreign_keys
                                .remove(&(child.clone(), cname.clone()));
                        }
                        child_drops.push((child.clone(), cname, child_idx));
                    }
                }
                let child_dropped_indexes: HashSet<ObjectId> = child_drops
                    .iter()
                    .filter_map(|(_, _, idx)| idx.clone())
                    .collect();
                let child_dropped_constraints: HashSet<(ObjectId, String)> = child_drops
                    .into_iter()
                    .map(|(cid, cname, _)| (cid, cname))
                    .collect();

                self.snapshot_graph_full();
                let resolution_graph = self.local.graph.clone();
                self.local.graph.retain_edges(|e| {
                    let dependent = resolution_graph.resolve_rename(&e.dependent);
                    match &e.kind {
                        DependencyKind::IndexOnRelation { .. } => {
                            !child_dropped_indexes.contains(&e.dependent)
                        }
                        DependencyKind::IndexPartitionOf => {
                            !child_dropped_indexes.contains(&e.dependent)
                                && !child_dropped_indexes.contains(&e.referenced)
                        }
                        DependencyKind::ForeignKey {
                            constraint_name, ..
                        } => {
                            !(dependent == &alter.id && constraint_name.as_ref() == Some(name))
                                && !constraint_name.as_ref().is_some_and(|cn| {
                                    child_dropped_constraints
                                        .contains(&(dependent.clone(), cn.clone()))
                                })
                        }
                        DependencyKind::ConstraintOnRelation {
                            constraint_name, ..
                        }
                        | DependencyKind::ConstraintDependency {
                            constraint_name, ..
                        } => {
                            !(dependent == &alter.id && constraint_name == name)
                                && !child_dropped_constraints
                                    .contains(&(dependent.clone(), constraint_name.clone()))
                        }
                        _ => true,
                    }
                });
                if parent_kind == Some(ConstraintKind::NotNull)
                    && let Some(cols) = &parent_cols
                    && let Some(col_name) = cols.first()
                {
                    for (cid, _) in &child_dropped_constraints {
                        let still_not_null = self.local.graph.edges().iter().any(|e| {
                            if self.local.graph.resolve_rename(&e.dependent) != cid {
                                return false;
                            }
                            if let DependencyKind::ConstraintOnRelation {
                                constraint_name,
                                columns,
                                is_primary,
                            } = &e.kind
                                && columns.contains(col_name)
                            {
                                *is_primary
                                    || self
                                        .local
                                        .constraints
                                        .get(&(cid.clone(), constraint_name.clone()))
                                        .is_some_and(|c| c.kind == ConstraintKind::NotNull)
                            } else {
                                false
                            }
                        });
                        if !still_not_null {
                            self.snapshot_relation(cid);
                            if let Some(RelationOverlay::Present(child_rel)) =
                                self.local.relations.get_mut(cid)
                            {
                                child_rel.apply_column_action(&ColumnAction::DropNotNull {
                                    name: col_name.clone(),
                                });
                            }
                        }
                    }
                }
            }
            AlterTableActionMutation::RenameConstraint { old_name, new_name } => {
                self.snapshot_constraint(&alter.id, old_name);
                self.snapshot_constraint(&alter.id, new_name);
                let mut renamed_backing_index: Option<(ObjectId, ObjectId)> = None;
                if let Some(mut constraint) = self
                    .local
                    .constraints
                    .remove(&(alter.id.clone(), old_name.clone()))
                {
                    constraint.name = new_name.clone();
                    if let Some(ref mut idx) = constraint.backing_index
                        && idx.name == *old_name
                    {
                        let old_idx = idx.clone();
                        let new_idx = ObjectId::new(idx.schema.clone(), new_name.clone());
                        *idx = new_idx.clone();
                        renamed_backing_index = Some((old_idx, new_idx));
                    }
                    self.local
                        .constraints
                        .insert((alter.id.clone(), new_name.clone()), constraint);
                }
                if let Some((ref old_idx, ref new_idx)) = renamed_backing_index {
                    self.snapshot_relation(&alter.id);
                    if let Some(RelationOverlay::Present(rel)) =
                        self.local.relations.get_mut(&alter.id)
                    {
                        if rel.replica_identity.as_deref()
                            == Some(format!("USING INDEX {}", old_idx.name).as_str())
                        {
                            rel.replica_identity = Some(format!("USING INDEX {}", new_idx.name));
                        }
                        if rel.cluster_index.as_deref() == Some(old_idx.name.as_str()) {
                            rel.cluster_index = Some(new_idx.name.clone());
                        }
                    }
                    if let Some(edge) = self
                        .local
                        .graph
                        .edges()
                        .iter()
                        .find(|e| {
                            e.dependent == *old_idx
                                && matches!(e.kind, DependencyKind::IndexOnRelation { .. })
                        })
                        .cloned()
                    {
                        self.snapshot_graph_full();
                        self.local.graph.retain_edges(|e| {
                            !(e.dependent == *old_idx
                                && matches!(e.kind, DependencyKind::IndexOnRelation { .. }))
                        });
                        self.local.graph.add_edge(DependencyEdge::new(
                            new_idx.clone(),
                            edge.referenced,
                            edge.kind,
                        ));
                    }
                }
                if self
                    .baseline_foreign_keys
                    .contains(&(alter.id.clone(), old_name.clone()))
                {
                    self.snapshot_baseline_foreign_keys();
                    self.baseline_foreign_keys
                        .remove(&(alter.id.clone(), old_name.clone()));
                    self.baseline_foreign_keys
                        .insert((alter.id.clone(), new_name.clone()));
                }
                if self
                    .baseline_constraints
                    .contains(&(alter.id.clone(), old_name.clone()))
                {
                    self.snapshot_baseline_constraints();
                    self.baseline_constraints
                        .remove(&(alter.id.clone(), old_name.clone()));
                    self.baseline_constraints
                        .insert((alter.id.clone(), new_name.clone()));
                }
                if let Some(RelationOverlay::Present(r)) = self.local.relations.get_mut(&alter.id) {
                    if r.on_delete_cascade_fks.remove(old_name) {
                        r.on_delete_cascade_fks.insert(new_name.clone());
                    }
                    if r.on_update_cascade_fks.remove(old_name) {
                        r.on_update_cascade_fks.insert(new_name.clone());
                    }
                }
                self.snapshot_graph_full();
                self.local
                    .graph
                    .rename_constraint(&alter.id, old_name, new_name);
            }
            AlterTableActionMutation::AddNotNullConstraint {
                constraint_name,
                column,
                not_valid,
                no_inherit,
            } => {
                let name = constraint_name.clone().unwrap_or_else(|| {
                    self.next_generated_constraint_name_avoiding(
                        &alter.id,
                        &alter.id.name,
                        Some(column.as_str()),
                        "not_null",
                        &HashSet::new(),
                    )
                });
                self.snapshot_constraint(&alter.id, &name);
                self.local.constraints.insert(
                    (alter.id.clone(), name.clone()),
                    ConstraintState {
                        table_id: alter.id.clone(),
                        name: name.clone(),
                        kind: ConstraintKind::NotNull,
                        validated: !*not_valid,
                        enforced: true,
                        definition: Some(format!("NOT NULL {column}")),
                        backing_index: None,
                    },
                );
                self.snapshot_graph();
                self.local.graph.add_edge(DependencyEdge::new(
                    alter.id.clone(),
                    alter.id.clone(),
                    DependencyKind::ConstraintOnRelation {
                        constraint_name: name.clone(),
                        columns: vec![column.clone()],
                        is_primary: false,
                    },
                ));
                if !alter.only && !*no_inherit {
                    let mut descendants = self.local.graph.partition_descendants(&alter.id);
                    for inh in self.inherited_descendants(&alter.id) {
                        if !descendants.contains(&inh) {
                            descendants.push(inh);
                        }
                    }
                    for pid in descendants {
                        self.snapshot_relation(&pid);
                        if let Some(RelationOverlay::Present(child)) =
                            self.local.relations.get_mut(&pid)
                        {
                            child.apply_column_action(&ColumnAction::SetNotNull {
                                name: column.clone(),
                            });
                        }
                        self.snapshot_constraint(&pid, &name);
                        self.local.constraints.insert(
                            (pid.clone(), name.clone()),
                            ConstraintState {
                                table_id: pid.clone(),
                                name: name.clone(),
                                kind: ConstraintKind::NotNull,
                                validated: !*not_valid,
                                enforced: true,
                                definition: None,
                                backing_index: None,
                            },
                        );
                        self.snapshot_graph();
                        self.local.graph.add_edge(DependencyEdge::new(
                            pid.clone(),
                            pid,
                            DependencyKind::ConstraintOnRelation {
                                constraint_name: name.clone(),
                                columns: vec![column.clone()],
                                is_primary: false,
                            },
                        ));
                    }
                }
            }
            AlterTableActionMutation::AddCheckConstraint {
                constraint_name,
                definition,
                columns,
                columns_complete,
                not_valid,
                not_enforced,
                no_inherit,
                ..
            } => {
                let constraint_name = constraint_name.clone().unwrap_or_else(|| {
                    self.next_generated_constraint_name_avoiding(
                        &alter.id,
                        &alter.id.name,
                        (*columns_complete && columns.len() == 1).then(|| columns[0].as_str()),
                        "check",
                        &HashSet::new(),
                    )
                });
                self.snapshot_constraint(&alter.id, &constraint_name);
                self.local.constraints.insert(
                    (alter.id.clone(), constraint_name.clone()),
                    ConstraintState {
                        table_id: alter.id.clone(),
                        name: constraint_name.clone(),
                        kind: ConstraintKind::Check,
                        validated: !*not_valid && !*not_enforced,
                        enforced: !*not_enforced,
                        definition: Some(definition.clone()),
                        backing_index: None,
                    },
                );
                if !relation_columns_known || !columns_complete {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                } else {
                    self.snapshot_graph();
                    self.local.graph.add_edge(DependencyEdge::new(
                        alter.id.clone(),
                        alter.id.clone(),
                        DependencyKind::ConstraintDependency {
                            constraint_name: constraint_name.clone(),
                            columns: columns.clone(),
                        },
                    ));
                }
                if !*no_inherit && !alter.only {
                    let mut descendants = self.local.graph.partition_descendants(&alter.id);
                    for inh in self.inherited_descendants(&alter.id) {
                        if !descendants.contains(&inh) {
                            descendants.push(inh);
                        }
                    }
                    for desc_id in descendants {
                        self.snapshot_constraint(&desc_id, &constraint_name);
                        self.local.constraints.insert(
                            (desc_id.clone(), constraint_name.clone()),
                            ConstraintState {
                                table_id: desc_id.clone(),
                                name: constraint_name.clone(),
                                kind: ConstraintKind::Check,
                                validated: !*not_valid && !*not_enforced,
                                enforced: !*not_enforced,
                                definition: Some(definition.clone()),
                                backing_index: None,
                            },
                        );
                        if relation_columns_known && *columns_complete {
                            self.snapshot_graph();
                            self.local.graph.add_edge(DependencyEdge::new(
                                desc_id.clone(),
                                desc_id,
                                DependencyKind::ConstraintDependency {
                                    constraint_name: constraint_name.clone(),
                                    columns: columns.clone(),
                                },
                            ));
                        }
                    }
                }
            }
            AlterTableActionMutation::AlterConstraint {
                name,
                enforced,
                deferrable,
                initially_deferred,
                inherit,
            } => {
                let name = name.as_ref()?;
                let key = (alter.id.clone(), name.clone());
                let existing = self.local.constraints.get(&key).cloned()?;
                let has_unmodeled_attrs =
                    deferrable.is_some() || initially_deferred.is_some() || inherit.is_some();
                if let Some(target_enforced) = *enforced {
                    let enforced_changed = target_enforced != existing.enforced;
                    if !enforced_changed && !has_unmodeled_attrs {
                        return Some(MutationResult::NoOp);
                    }
                    if enforced_changed {
                        self.snapshot_constraint(&alter.id, name);
                        if let Some(c) = self.local.constraints.get_mut(&key) {
                            c.enforced = target_enforced;
                            c.validated = target_enforced;
                        }
                        if existing.kind == ConstraintKind::ForeignKey {
                            let parent_fk_sig = self.local.graph.edges().iter().find_map(|edge| {
                                if edge.dependent != alter.id {
                                    return None;
                                }
                                if let DependencyKind::ForeignKey {
                                    constraint_name: Some(cname),
                                    from_columns,
                                    to_columns,
                                    ..
                                } = &edge.kind
                                    && cname == name
                                {
                                    Some((
                                        edge.referenced.clone(),
                                        from_columns.clone(),
                                        to_columns.clone(),
                                    ))
                                } else {
                                    None
                                }
                            });
                            if let Some((ref_table, from_cols, to_cols)) = parent_fk_sig {
                                let descendants = self.local.graph.partition_descendants(&alter.id);
                                let mut child_targets: Vec<(ObjectId, String)> = Vec::new();
                                for pid in descendants {
                                    for edge in self.local.graph.edges() {
                                        if edge.dependent == pid
                                            && edge.referenced == ref_table
                                            && let DependencyKind::ForeignKey {
                                                constraint_name: Some(cname),
                                                from_columns,
                                                to_columns,
                                                ..
                                            } = &edge.kind
                                            && *from_columns == from_cols
                                            && *to_columns == to_cols
                                        {
                                            child_targets.push((pid.clone(), cname.clone()));
                                        }
                                    }
                                }
                                for (pid, child_name) in child_targets {
                                    self.snapshot_constraint(&pid, &child_name);
                                    if let Some(c) =
                                        self.local.constraints.get_mut(&(pid, child_name))
                                    {
                                        c.enforced = target_enforced;
                                        c.validated = target_enforced;
                                    }
                                }
                            }
                        } else if existing.kind == ConstraintKind::Check && !alter.only {
                            let mut descendants = self.local.graph.partition_descendants(&alter.id);
                            for inh in self.inherited_descendants(&alter.id) {
                                if !descendants.contains(&inh) {
                                    descendants.push(inh);
                                }
                            }
                            for desc_id in descendants {
                                if self
                                    .local
                                    .constraints
                                    .contains_key(&(desc_id.clone(), name.clone()))
                                {
                                    self.snapshot_constraint(&desc_id, name);
                                    if let Some(c) =
                                        self.local.constraints.get_mut(&(desc_id, name.clone()))
                                    {
                                        c.enforced = target_enforced;
                                        c.validated = target_enforced;
                                    }
                                }
                            }
                        }
                    }
                    if !target_enforced || has_unmodeled_attrs {
                        self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                    }
                } else {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                }
            }
            AlterTableActionMutation::ValidateConstraint { constraint_name } => {
                self.snapshot_constraint(&alter.id, constraint_name);
                let mut validated_not_null_cols: Vec<String> = Vec::new();
                if let Some(constraint) = self
                    .local
                    .constraints
                    .get_mut(&(alter.id.clone(), constraint_name.clone()))
                {
                    constraint.validated = true;
                    if constraint.kind == ConstraintKind::NotNull {
                        for edge in self.local.graph.edges() {
                            if self.dependency_edge_is_current(edge)
                                && self.local.graph.resolve_rename(&edge.dependent) == &alter.id
                                && let DependencyKind::ConstraintOnRelation {
                                    constraint_name: edge_cname,
                                    columns,
                                    ..
                                } = &edge.kind
                                && edge_cname == constraint_name
                            {
                                validated_not_null_cols.extend(columns.iter().cloned());
                            }
                        }
                    }
                }
                for col in validated_not_null_cols {
                    self.snapshot_relation(&alter.id);
                    if let Some(RelationOverlay::Present(rel)) =
                        self.local.relations.get_mut(&alter.id)
                    {
                        rel.apply_column_action(&ColumnAction::SetNotNull { name: col.clone() });
                    }
                    if !alter.only {
                        let mut descendants = self.local.graph.partition_descendants(&alter.id);
                        for inh in self.inherited_descendants(&alter.id) {
                            if !descendants.contains(&inh) {
                                descendants.push(inh);
                            }
                        }
                        for pid in descendants {
                            self.snapshot_relation(&pid);
                            if let Some(RelationOverlay::Present(child)) =
                                self.local.relations.get_mut(&pid)
                            {
                                child.apply_column_action(&ColumnAction::SetNotNull {
                                    name: col.clone(),
                                });
                            }
                        }
                    }
                }
                if !alter.only {
                    let mut descendants = self.local.graph.partition_descendants(&alter.id);
                    for inh in self.inherited_descendants(&alter.id) {
                        if !descendants.contains(&inh) {
                            descendants.push(inh);
                        }
                    }
                    for pid in descendants {
                        if self
                            .local
                            .constraints
                            .contains_key(&(pid.clone(), constraint_name.clone()))
                        {
                            self.snapshot_constraint(&pid, constraint_name);
                            if let Some(child_c) = self
                                .local
                                .constraints
                                .get_mut(&(pid.clone(), constraint_name.clone()))
                            {
                                child_c.validated = true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        None
    }

    /// Applies index-backed constraint (`UNIQUE`, `PRIMARY KEY`, `EXCLUDE`) and table hierarchy edge mutations.
    fn commit_alter_table_key_constraints_and_hierarchy_overlay(
        &mut self,
        alter: &AlterTable,
        relation_columns_known: bool,
    ) -> Option<MutationResult> {
        match &alter.action {
            AlterTableActionMutation::AddUniqueConstraint {
                constraint_name,
                columns,
                using_index,
                without_overlaps,
                is_deferrable,
                ..
            } => {
                let constraint_name = constraint_name
                    .clone()
                    .or_else(|| using_index.as_ref().map(|index| index.name.clone()))
                    .unwrap_or_else(|| {
                        self.next_generated_relation_name_avoiding(
                            &alter.id.schema,
                            &alter.id.name,
                            Some(&columns.join("_")),
                            "key",
                            &HashSet::new(),
                        )
                        .name
                    });
                let backing_index = Some(ObjectId::new(&alter.id.schema, &constraint_name));
                if let Some(index) = using_index {
                    self.adopt_index_for_constraint(index, &alter.id, &constraint_name);
                } else {
                    self.snapshot_graph();
                    self.local.graph.add_edge(DependencyEdge::new(
                        ObjectId::new(&alter.id.schema, &constraint_name),
                        alter.id.clone(),
                        Self::constraint_index_dependency(
                            columns.clone(),
                            true,
                            *without_overlaps,
                            *is_deferrable,
                        ),
                    ));
                }
                self.snapshot_constraint(&alter.id, &constraint_name);
                self.local.constraints.insert(
                    (alter.id.clone(), constraint_name.clone()),
                    ConstraintState {
                        table_id: alter.id.clone(),
                        name: constraint_name.clone(),
                        kind: ConstraintKind::Unique,
                        validated: true,
                        enforced: true,
                        definition: None,
                        backing_index,
                    },
                );
                if columns.is_empty() || !relation_columns_known {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                } else {
                    self.snapshot_graph();
                    self.local.graph.add_edge(DependencyEdge::new(
                        alter.id.clone(),
                        alter.id.clone(),
                        DependencyKind::ConstraintOnRelation {
                            constraint_name: constraint_name.clone(),
                            columns: columns.clone(),
                            is_primary: false,
                        },
                    ));
                    if using_index.is_none() && !alter.only {
                        let parent_index_id = ObjectId::new(&alter.id.schema, &constraint_name);
                        let descendants = self.local.graph.partition_descendants(&alter.id);
                        for pid in descendants {
                            let child_cname = self
                                .next_generated_relation_name_avoiding(
                                    &pid.schema,
                                    &pid.name,
                                    Some(&columns.join("_")),
                                    "key",
                                    &HashSet::new(),
                                )
                                .name;
                            let child_index_id = ObjectId::new(&pid.schema, &child_cname);
                            self.snapshot_graph();
                            self.local.graph.add_edge(DependencyEdge::new(
                                child_index_id.clone(),
                                pid.clone(),
                                Self::constraint_index_dependency(
                                    columns.clone(),
                                    true,
                                    *without_overlaps,
                                    *is_deferrable,
                                ),
                            ));
                            self.local.graph.add_edge(DependencyEdge::new(
                                child_index_id.clone(),
                                parent_index_id.clone(),
                                DependencyKind::IndexPartitionOf,
                            ));
                            self.snapshot_constraint(&pid, &child_cname);
                            self.local.constraints.insert(
                                (pid.clone(), child_cname.clone()),
                                ConstraintState {
                                    table_id: pid.clone(),
                                    name: child_cname.clone(),
                                    kind: ConstraintKind::Unique,
                                    validated: true,
                                    enforced: true,
                                    definition: None,
                                    backing_index: Some(child_index_id),
                                },
                            );
                            self.local.graph.add_edge(DependencyEdge::new(
                                pid.clone(),
                                pid,
                                DependencyKind::ConstraintOnRelation {
                                    constraint_name: child_cname,
                                    columns: columns.clone(),
                                    is_primary: false,
                                },
                            ));
                        }
                    }
                }
            }
            AlterTableActionMutation::AddPrimaryKeyConstraint {
                constraint_name,
                columns,
                using_index,
                without_overlaps,
                is_deferrable,
            } => {
                let constraint_name = constraint_name
                    .clone()
                    .or_else(|| using_index.as_ref().map(|index| index.name.clone()))
                    .unwrap_or_else(|| {
                        self.next_generated_relation_name_avoiding(
                            &alter.id.schema,
                            &alter.id.name,
                            None,
                            "pkey",
                            &HashSet::new(),
                        )
                        .name
                    });
                let backing_index = Some(ObjectId::new(&alter.id.schema, &constraint_name));
                if let Some(index) = using_index {
                    self.adopt_index_for_constraint(index, &alter.id, &constraint_name);
                } else {
                    self.snapshot_graph();
                    self.local.graph.add_edge(DependencyEdge::new(
                        ObjectId::new(&alter.id.schema, &constraint_name),
                        alter.id.clone(),
                        Self::constraint_index_dependency(
                            columns.clone(),
                            true,
                            *without_overlaps,
                            *is_deferrable,
                        ),
                    ));
                }
                self.snapshot_constraint(&alter.id, &constraint_name);
                self.local.constraints.insert(
                    (alter.id.clone(), constraint_name.clone()),
                    ConstraintState {
                        table_id: alter.id.clone(),
                        name: constraint_name.clone(),
                        kind: ConstraintKind::PrimaryKey,
                        validated: true,
                        enforced: true,
                        definition: None,
                        backing_index,
                    },
                );
                if columns.is_empty() || !relation_columns_known {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                } else {
                    self.snapshot_graph();
                    self.local.graph.add_edge(DependencyEdge::new(
                        alter.id.clone(),
                        alter.id.clone(),
                        DependencyKind::ConstraintOnRelation {
                            constraint_name: constraint_name.clone(),
                            columns: columns.clone(),
                            is_primary: true,
                        },
                    ));
                    for column in columns.iter() {
                        if let Some(RelationOverlay::Present(relation)) =
                            self.local.relations.get_mut(&alter.id)
                        {
                            relation.apply_column_action(&ColumnAction::SetNotNull {
                                name: column.clone(),
                            });
                        }
                        self.register_not_null_constraint(&alter.id, column);
                    }
                    if using_index.is_none() && !alter.only {
                        let parent_index_id = ObjectId::new(&alter.id.schema, &constraint_name);
                        let descendants = self.local.graph.partition_descendants(&alter.id);
                        for pid in descendants {
                            let child_cname = self
                                .next_generated_relation_name_avoiding(
                                    &pid.schema,
                                    &pid.name,
                                    None,
                                    "pkey",
                                    &HashSet::new(),
                                )
                                .name;
                            let child_index_id = ObjectId::new(&pid.schema, &child_cname);
                            self.snapshot_graph();
                            self.local.graph.add_edge(DependencyEdge::new(
                                child_index_id.clone(),
                                pid.clone(),
                                Self::constraint_index_dependency(
                                    columns.clone(),
                                    true,
                                    *without_overlaps,
                                    *is_deferrable,
                                ),
                            ));
                            self.local.graph.add_edge(DependencyEdge::new(
                                child_index_id.clone(),
                                parent_index_id.clone(),
                                DependencyKind::IndexPartitionOf,
                            ));
                            self.snapshot_constraint(&pid, &child_cname);
                            self.local.constraints.insert(
                                (pid.clone(), child_cname.clone()),
                                ConstraintState {
                                    table_id: pid.clone(),
                                    name: child_cname.clone(),
                                    kind: ConstraintKind::PrimaryKey,
                                    validated: true,
                                    enforced: true,
                                    definition: None,
                                    backing_index: Some(child_index_id),
                                },
                            );
                            self.local.graph.add_edge(DependencyEdge::new(
                                pid.clone(),
                                pid.clone(),
                                DependencyKind::ConstraintOnRelation {
                                    constraint_name: child_cname,
                                    columns: columns.clone(),
                                    is_primary: true,
                                },
                            ));
                            self.snapshot_relation(&pid);
                            for column in columns.iter() {
                                if let Some(RelationOverlay::Present(child_rel)) =
                                    self.local.relations.get_mut(&pid)
                                {
                                    child_rel.apply_column_action(&ColumnAction::SetNotNull {
                                        name: column.clone(),
                                    });
                                }
                                self.register_not_null_constraint(&pid, column);
                            }
                        }
                    }
                }
            }
            AlterTableActionMutation::AddExcludeConstraint {
                constraint_name,
                columns,
                referenced_columns,
                columns_complete,
                ..
            } => {
                let constraint_name = constraint_name.clone().unwrap_or_else(|| {
                    let name2 = (*columns_complete).then(|| columns.join("_"));
                    self.next_generated_relation_name_avoiding(
                        &alter.id.schema,
                        &alter.id.name,
                        name2.as_deref(),
                        "excl",
                        &HashSet::new(),
                    )
                    .name
                });
                let backing_index = ObjectId::new(&alter.id.schema, &constraint_name);
                if self.relation_namespace_is_taken(&backing_index) {
                    return Some(MutationResult::conflict(format!(
                        "relation '{}' already exists",
                        backing_index
                    )));
                }
                self.snapshot_constraint(&alter.id, &constraint_name);
                self.local.constraints.insert(
                    (alter.id.clone(), constraint_name.clone()),
                    ConstraintState {
                        table_id: alter.id.clone(),
                        name: constraint_name.clone(),
                        kind: ConstraintKind::Exclusion,
                        validated: true,
                        enforced: true,
                        definition: None,
                        backing_index: Some(backing_index.clone()),
                    },
                );
                if !relation_columns_known || !columns_complete {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                } else {
                    self.snapshot_graph_full();
                    self.local.graph.add_edge(DependencyEdge::new(
                        backing_index,
                        alter.id.clone(),
                        DependencyKind::IndexOnRelation {
                            definition: IndexDefinition {
                                method: None,
                                keys: index_keys(columns.clone()),
                                included: index_keys(Vec::new()),
                                expression_keys: 0,
                                unique: false,
                                nulls_not_distinct: Some(false),
                                predicate: IndexPredicate::None,
                                // An exclusion constraint's backing index shape
                                // is not established from the constraint columns
                                // alone.
                                unestablished: true,
                                valid: true,
                                ready: true,
                                live: true,
                            },
                            dependency_columns: columns
                                .iter()
                                .chain(referenced_columns.iter())
                                .cloned()
                                .collect(),
                            dependency_columns_known: true,
                            is_concurrent: false,
                            is_immediate: true,
                            eligibility_known: false,
                        },
                    ));
                    self.local.graph.add_edge(DependencyEdge::new(
                        alter.id.clone(),
                        alter.id.clone(),
                        DependencyKind::ConstraintDependency {
                            constraint_name,
                            columns: columns
                                .iter()
                                .chain(referenced_columns.iter())
                                .cloned()
                                .collect(),
                        },
                    ));
                }
            }
            AlterTableActionMutation::AttachPartition { child, .. } => {
                // Validation above rejects cyclic attachments before state mutation.
                if self.local.graph.check_partition_cycle(&alter.id, child) {
                    return Some(MutationResult::conflict(format!(
                        "attaching partition '{}' to '{}' would create a partition cycle",
                        child, alter.id
                    )));
                } else {
                    self.snapshot_graph();
                    self.local.graph.add_edge(DependencyEdge::new(
                        child.clone(),
                        alter.id.clone(),
                        DependencyKind::PartitionOf,
                    ));
                }
            }
            AlterTableActionMutation::DetachPartition { child, mode } => {
                self.snapshot_graph_full();
                match mode {
                    crate::_internal::analysis::facts::DetachPartitionMode::Immediate
                    | crate::_internal::analysis::facts::DetachPartitionMode::Finalize => {
                        let kind = match mode {
                                crate::_internal::analysis::facts::DetachPartitionMode::Immediate => {
                                    DependencyKind::PartitionOf
                                }
                                crate::_internal::analysis::facts::DetachPartitionMode::Finalize => {
                                    DependencyKind::PartitionDetachPending
                                }
                                crate::_internal::analysis::facts::DetachPartitionMode::Concurrently => {
                                    unreachable!("concurrent detach is handled separately")
                                }
                            };
                        self.local.graph.retain_edges(|edge| {
                            !(edge.kind == kind
                                && edge.dependent == *child
                                && edge.referenced == alter.id)
                        });
                    }
                    crate::_internal::analysis::facts::DetachPartitionMode::Concurrently => {
                        self.local.graph.retain_edges(|edge| {
                            !(matches!(edge.kind, DependencyKind::PartitionOf)
                                && edge.dependent == *child
                                && edge.referenced == alter.id)
                        });
                        // PostgreSQL 14-18 retains a CHECK duplicating the
                        // partition predicate on concurrent detach; PG 19+ no
                        // longer adds a retained CHECK to the detached table.
                        if self.pg_version().num().is_none_or(|v| v < 190_000) {
                            match self.retained_check_for_detached_partition(&alter.id, child) {
                                RetainedCheckSynthesis::NoCheck => {}
                                RetainedCheckSynthesis::CantResolve => {
                                    self.taint(
                                        EvidenceCode::UnsupportedSemantics,
                                        EvidenceScope::Chain,
                                    );
                                }
                                RetainedCheckSynthesis::Definition(definition) => {
                                    self.register_retained_partition_check(child, definition);
                                }
                            }
                        }
                    }
                }
                // Detaching a partition detaches its indexes too, so a later
                // DROP INDEX on either side must be allowed.
                self.detach_index_partitions_of_table(child);
            }
            AlterTableActionMutation::InheritTable { parent } => {
                self.snapshot_graph();
                self.local.graph.add_edge(DependencyEdge::new(
                    alter.id.clone(),
                    parent.clone(),
                    DependencyKind::InheritanceOf,
                ));
            }
            AlterTableActionMutation::NoInheritTable { parent } => {
                self.snapshot_graph_full();
                self.local.graph.retain_edges(|edge| {
                    !(edge.dependent == alter.id
                        && edge.referenced == *parent
                        && matches!(edge.kind, DependencyKind::InheritanceOf))
                });
            }
            _ => {}
        }
        None
    }

    /// Runs post-overlay Phases 2-6: inheritance provenance, partition clones, default/generated edges,
    /// recursive column rename propagation, and implicit backing sequence creation.
    fn commit_alter_table_hierarchy_and_edge_phases(
        &mut self,
        alter: &AlterTable,
        recursive_rename_descendants: Vec<ObjectId>,
        implicit_add: Option<(
            ObjectId,
            String,
            SequenceKind,
            Option<IdentitySequenceOptionsMutation>,
        )>,
    ) -> Option<MutationResult> {
        // Phase 2: Update inheritance provenance, partition constraints/clones, and identity propagation.
        match &alter.action {
            AlterTableActionMutation::InheritTable { parent }
            | AlterTableActionMutation::NoInheritTable { parent } => {
                let columns = match self.local.relations.get(parent) {
                    Some(RelationOverlay::Present(parent)) => parent
                        .columns
                        .iter()
                        .map(|column| column.name.clone())
                        .collect::<Vec<_>>(),
                    _ => Vec::new(),
                };
                let adding = matches!(alter.action, AlterTableActionMutation::InheritTable { .. });
                let mut incomplete = false;
                self.snapshot_relation(&alter.id);
                if let Some(RelationOverlay::Present(relation)) =
                    self.local.relations.get_mut(&alter.id)
                {
                    for column in columns {
                        let Some(provenance) = relation.column_inheritance.get_mut(&column) else {
                            incomplete = true;
                            continue;
                        };
                        let count = if adding {
                            provenance.parent_count.checked_add(1)
                        } else {
                            provenance.parent_count.checked_sub(1)
                        };
                        if let Some(count) = count {
                            provenance.parent_count = count;
                            if count == 0 {
                                provenance.is_local = true;
                            }
                        } else {
                            relation.column_inheritance.remove(&column);
                            incomplete = true;
                        }
                    }
                }
                if incomplete {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                }
            }
            AlterTableActionMutation::AttachPartition { child, bound, .. } => {
                self.invalidate_descendant_partition_predicates(child);
                let canonical_bound = bound.as_deref().map(canonical_partition_bound);
                let generated_partition_constraint = self
                    .local
                    .relations
                    .get(child)
                    .and_then(|overlay| match overlay {
                        RelationOverlay::Present(relation) => Some(relation),
                        RelationOverlay::Dropped => None,
                    })
                    .and_then(|relation| {
                        let parent_strategy = self.local.relations.get(&alter.id).and_then(
                            |overlay| match overlay {
                                RelationOverlay::Present(parent) => {
                                    parent.partition_type.as_deref()
                                }
                                RelationOverlay::Dropped => None,
                            },
                        )?;
                        let keys = self.partition_key_columns(&alter.id)?;
                        if canonical_bound
                            .as_deref()
                            .is_some_and(|value| value.eq_ignore_ascii_case("DEFAULT"))
                        {
                            return self.synthesize_default_partition_constraint(&alter.id);
                        }
                        self.synthesize_partition_check(
                            parent_strategy,
                            canonical_bound.as_deref()?,
                            &keys,
                            relation,
                        )
                    });
                self.snapshot_relation(child);
                if let Some(RelationOverlay::Present(relation)) =
                    self.local.relations.get_mut(child)
                {
                    relation.partition_bound = canonical_bound;
                    relation.partition_constraint = generated_partition_constraint;
                    for column in &relation.columns {
                        relation.column_inheritance.insert(
                            column.name.clone(),
                            crate::_internal::model::relation::ColumnInheritance {
                                parent_count: 1,
                                is_local: false,
                            },
                        );
                    }
                }
                self.refresh_default_partition_constraints(&alter.id);
                self.ensure_partition_indexes_and_constraints(&alter.id, child);
                self.clone_partition_foreign_keys(&alter.id, child);
                self.propagate_attached_partition_identity(&alter.id, child);
                let result = self.clone_row_triggers_to_partition(&alter.id, child);
                debug_assert!(matches!(result, MutationResult::Applied));
                if !matches!(result, MutationResult::Applied) {
                    return Some(result);
                }
            }
            AlterTableActionMutation::DetachPartition { child, .. } => {
                // The retained CHECK for a concurrent detach is synthesized in
                // the apply arm; this block only resets partition metadata.
                self.invalidate_descendant_partition_predicates(child);
                self.snapshot_relation(child);
                if let Some(RelationOverlay::Present(relation)) =
                    self.local.relations.get_mut(child)
                {
                    relation.partition_bound = None;
                    relation.partition_constraint = None;
                    for column in &relation.columns {
                        relation.column_inheritance.insert(
                            column.name.clone(),
                            crate::_internal::model::relation::ColumnInheritance {
                                parent_count: 0,
                                is_local: true,
                            },
                        );
                    }
                }
                self.remove_partition_trigger_clones(&alter.id, child);
                self.remove_inherited_partition_identity(&alter.id, child);
                self.refresh_default_partition_constraints(&alter.id);
            }
            AlterTableActionMutation::AddIdentity {
                column, generation, ..
            } => {
                if let Some((sequence_id, _, _, _)) = &implicit_add {
                    self.propagate_identity_to_partition_descendants(
                        &alter.id,
                        column,
                        *generation,
                        sequence_id,
                    );
                }
            }
            _ => {}
        }
        // Phase 3: Refresh `ColumnDefaultOnSequence` and `ColumnDefaultOnRoutine` edges on `DEFAULT` changes.
        if let AlterTableActionMutation::AddColumn {
            name,
            default: Some(default_expr),
            ..
        } = &alter.action
        {
            let raw_routines = default_expr.extract_routine_refs();
            let has_nextval = Self::expression_contains_nextval(default_expr);
            if !raw_routines.is_empty() || has_nextval {
                self.snapshot_graph_full();
                if !raw_routines.is_empty() {
                    self.record_column_default_routine_deps(&alter.id, name, &raw_routines);
                }
                if has_nextval {
                    self.record_column_default_sequence_deps(&alter.id, name, default_expr);
                }
            }
        }
        if let AlterTableActionMutation::SetDefault { column, default } = &alter.action {
            self.snapshot_graph_full();
            self.local.graph.retain_edges(|edge| {
                !matches!(
                    &edge.kind,
                    DependencyKind::ColumnDefaultOnSequence { column: edge_column }
                        | DependencyKind::ColumnDefaultOnRoutine {
                            column: edge_column,
                            ..
                        }
                        if edge.dependent == alter.id && edge_column == column
                )
            });
            if let Some(default_expr) = default {
                let raw_routines = default_expr.extract_routine_refs();
                self.record_column_default_routine_deps(&alter.id, column, &raw_routines);
            }
            if let Some(default) = default {
                self.record_column_default_sequence_deps(&alter.id, column, default);
            }
        }
        // Phase 4: Refresh `ColumnGeneratedFrom` edges when a generated column expression is updated or dropped.
        match &alter.action {
            AlterTableActionMutation::SetGeneratedExpression { column, expr, .. } => {
                let references = expr
                    .referenced_columns()
                    .expect("generated expression was validated before state mutation");
                self.snapshot_graph_full();
                self.local.graph.retain_edges(|edge| {
                    !matches!(
                        &edge.kind,
                        DependencyKind::ColumnGeneratedFrom { column: generated_column, .. }
                            if edge.dependent == alter.id
                                && edge.referenced == alter.id
                                && generated_column == column
                    )
                });
                for source_column in references {
                    self.local.graph.add_edge(DependencyEdge::new(
                        alter.id.clone(),
                        alter.id.clone(),
                        DependencyKind::ColumnGeneratedFrom {
                            column: column.clone(),
                            depends_on_column: source_column,
                        },
                    ));
                }
            }
            AlterTableActionMutation::DropGeneratedExpression { column, .. } => {
                self.snapshot_graph_full();
                self.local.graph.retain_edges(|edge| {
                    !matches!(
                        &edge.kind,
                        DependencyKind::ColumnGeneratedFrom { column: generated_column, .. }
                            if edge.dependent == alter.id
                                && edge.referenced == alter.id
                                && generated_column == column
                    )
                });
            }
            _ => {}
        }
        // Phase 5: Propagate `RENAME COLUMN` across inheritance/partition descendants and publication column lists.
        if let AlterTableActionMutation::RenameColumn { from, to } = &alter.action {
            let mut all_affected = Vec::with_capacity(recursive_rename_descendants.len() + 1);
            all_affected.push(alter.id.clone());
            all_affected.extend(recursive_rename_descendants);
            self.rename_relations_column_metadata_batch(&all_affected, from, to);

            // Publication column lists are catalog identities, not merely
            // display text. PostgreSQL follows a renamed column in an
            // explicit publication list, so keep the modeled scope aligned.
            let affected_set: HashSet<ObjectId> = all_affected
                .iter()
                .map(|id| self.local.graph.resolve_rename(id).clone())
                .collect();
            let publication_updates: Vec<(String, Vec<usize>)> = self
                .local
                .publications
                .iter()
                .filter_map(|(name, overlay)| {
                    let crate::_internal::model::replication::PublicationOverlay::Present(publication) =
                        overlay
                    else {
                        return None;
                    };
                    let indexes = match &publication.scope {
                        crate::_internal::analysis::facts::PublicationScope::Explicit(objects) => objects
                            .iter()
                            .enumerate()
                            .filter_map(|(index, object)| {
                                let crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                    name: table_name,
                                    columns,
                                    row_filter,
                                    ..
                                } = object
                                else {
                                    return None;
                                };
                                let pub_tid = self.resolve_relation_id(table_name);
                                let resolved_pub_tid = self.local.graph.resolve_rename(&pub_tid);
                                let has_col = columns
                                    .as_ref()
                                    .is_some_and(|cols| cols.iter().any(|column| column == from));
                                let has_filter = row_filter.is_some();
                                (affected_set.contains(resolved_pub_tid) && (has_col || has_filter))
                                    .then_some(index)
                            })
                            .collect::<Vec<_>>(),
                        _ => Vec::new(),
                    };
                    (!indexes.is_empty()).then(|| (name.clone(), indexes))
                })
                .collect();
            let pub_col_keys: Vec<_> = self
                .local
                .publication_rel_columns
                .iter()
                .filter(|((_, tid), cols)| {
                    affected_set.contains(self.local.graph.resolve_rename(tid))
                        && cols.contains(from)
                })
                .map(|(k, _)| k.clone())
                .collect();
            if !pub_col_keys.is_empty() {
                self.snapshot_publication_rel_columns();
                for key in pub_col_keys {
                    if let Some(cols) = self.local.publication_rel_columns.get_mut(&key) {
                        cols.remove(from);
                        cols.insert(to.clone());
                    }
                }
            }
            let mut taint_row_filter_rename = false;
            for (publication_name, object_indexes) in publication_updates {
                self.snapshot_publication(&publication_name);
                if let Some(crate::_internal::model::replication::PublicationOverlay::Present(
                    publication,
                )) = self.local.publications.get_mut(&publication_name)
                    && let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) =
                        &mut publication.scope
                {
                    for index in object_indexes {
                        if let Some(
                            crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                name: tbl_name,
                                columns,
                                row_filter,
                                ..
                            },
                        ) = objects.get_mut(index)
                        {
                            if let Some(columns) = columns {
                                for column in columns {
                                    if column == from {
                                        *column = to.clone();
                                    }
                                }
                            }
                            if let Some(filter) = row_filter {
                                let tbl_str = tbl_name.name.resolve();
                                match filter {
                                    crate::_internal::analysis::facts::PublicationRowFilter::CatalogSql(sql) => {
                                        if let Some(rewritten) = crate::_internal::analysis::expr_visitor::ExprVisitor::rename_column_source(
                                            sql,
                                            &tbl_str,
                                            from,
                                            to,
                                        ) {
                                            *sql = rewritten;
                                        } else {
                                            taint_row_filter_rename = true;
                                        }
                                    }
                                    crate::_internal::analysis::facts::PublicationRowFilter::Parsed(ir) => {
                                        let _ = ir.rename_column_for_table(Some(&alter.id.name), from, to);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if taint_row_filter_rename {
                self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
            }
        }
        // Phase 6: Materialize the backing sequence for newly added `SERIAL` or `GENERATED ... AS IDENTITY` columns.
        if let Some((sequence_id, column_name, kind, identity_options)) = implicit_add {
            let (column_type, persistence) = self
                .local
                .relations
                .get(&alter.id)
                .and_then(|overlay| match overlay {
                    RelationOverlay::Present(table) => Some((
                        table
                            .get_column(&column_name)
                            .and_then(|column| column.data_type.clone()),
                        table.persistence.clone(),
                    )),
                    RelationOverlay::Dropped => None,
                })
                .unwrap_or((
                    None,
                    crate::_internal::model::relation::Persistence::Permanent,
                ));
            let parameters = if kind == SequenceKind::SerialLike {
                Self::default_column_sequence_parameters(column_type.as_deref(), &persistence)
            } else {
                match Self::identity_sequence_parameters(
                    column_type.as_deref(),
                    &persistence,
                    identity_options.as_ref(),
                ) {
                    Ok(parameters) => parameters,
                    Err(result) => return Some(result),
                }
            };
            self.snapshot_sequence(&sequence_id);
            self.snapshot_generation_counter();
            self.local.generation_counter += 1;
            let runtime =
                crate::_internal::model::sequence::SequenceRuntime::fresh(parameters.start_value);
            self.local.sequences.insert(
                sequence_id.clone(),
                SequenceOverlay::Present(SequenceState {
                    id: sequence_id.clone(),
                    owner: self
                        .local
                        .relations
                        .get(&alter.id)
                        .and_then(|overlay| match overlay {
                            RelationOverlay::Present(table) => Some(table.owner.clone()),
                            RelationOverlay::Dropped => None,
                        })
                        .unwrap_or_else(|| ObjectId::new("", &self.local.current_role)),
                    owned_by: Some((alter.id.clone(), column_name.clone())),
                    kind,
                    parameters,
                    runtime,
                    runtime_exact: true,
                    generation: self.local.generation_counter,
                }),
            );
            self.snapshot_graph();
            self.local.graph.add_edge(DependencyEdge::new(
                sequence_id,
                alter.id.clone(),
                DependencyKind::SequenceOwnedBy {
                    column: column_name,
                },
            ));
        }
        if let AlterTableActionMutation::SetIdentityGeneration {
            column,
            sequence_options,
            ..
        } = &alter.action
            && !sequence_options.is_empty()
        {
            let owned_seq = self.local.graph.edges().iter().find_map(|edge| {
                if self.dependency_edge_is_current(edge)
                    && self.local.graph.resolve_rename(&edge.referenced) == &alter.id
                    && matches!(
                        &edge.kind,
                        DependencyKind::SequenceOwnedBy { column: c } if c == column
                    )
                {
                    Some(self.local.graph.resolve_rename(&edge.dependent).clone())
                } else {
                    None
                }
            });
            if let Some(seq_id) = owned_seq {
                let res = self.apply_alter_sequence(
                    &crate::_internal::analysis::mutations::AlterSequenceMutation {
                        id: seq_id,
                        if_exists: false,
                        options: sequence_options.clone(),
                        action: None,
                    },
                );
                if res.is_conflict() {
                    return Some(res);
                }
            } else {
                self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
            }
        }
        None
    }

    /// Runs Phase 7 cleanup for `DROP COLUMN` and `RENAME COLUMN` across constraints, views, routines, indexes, and owned sequences.
    #[allow(clippy::too_many_arguments)]
    fn commit_alter_table_drop_and_rename_cleanup(
        &mut self,
        alter: &AlterTable,
        owned_sequences_for_column: Vec<ObjectId>,
        drop_column_constraints: HashSet<(ObjectId, String)>,
        drop_column_indexes: HashSet<ObjectId>,
        cascade_generated_columns: HashSet<String>,
        cascade_view_roots: HashSet<ObjectId>,
        cascade_routine_roots: HashSet<ObjectId>,
    ) {
        // Phase 7: Clean up dependent constraints, cascade views/routines, indexes, and owned sequences for `DROP COLUMN`.
        if matches!(alter.action, AlterTableActionMutation::DropColumn { .. })
            && !drop_column_constraints.is_empty()
        {
            for (table_id, cname) in &drop_column_constraints {
                self.snapshot_relation(table_id);
                if let Some(RelationOverlay::Present(r)) = self.local.relations.get_mut(table_id) {
                    r.on_delete_cascade_fks.remove(cname);
                    r.on_update_cascade_fks.remove(cname);
                }
            }
            self.remove_dropped_constraints(&HashSet::new(), &drop_column_constraints);
            self.snapshot_graph_full();
            let resolution_graph = self.local.graph.clone();
            self.local.graph.retain_edges(|edge| {
                let dependent = resolution_graph.resolve_rename(&edge.dependent);
                match &edge.kind {
                    DependencyKind::ForeignKey {
                        constraint_name: Some(name),
                        ..
                    } => !drop_column_constraints.contains(&(dependent.clone(), name.clone())),
                    DependencyKind::ConstraintOnRelation {
                        constraint_name: name,
                        ..
                    } => !drop_column_constraints.contains(&(dependent.clone(), name.clone())),
                    DependencyKind::ConstraintDependency {
                        constraint_name: name,
                        ..
                    } => !drop_column_constraints.contains(&(dependent.clone(), name.clone())),
                    _ => {
                        // The preflight above has already rejected unknown
                        // column-bearing edges; this arm keeps unrelated
                        // topology intact.
                        true
                    }
                }
            });
        }
        if !cascade_view_roots.is_empty() {
            let views = cascade_view_roots.into_iter().collect::<Vec<_>>();
            // Preflight established a column-level dependency and CASCADE;
            // this applies the recursive view/index closure PostgreSQL drops.
            let _ = self.apply_drop_relation_family(&views, true, "view");
        }
        if !cascade_routine_roots.is_empty() {
            let mut surviving_reference = false;
            for routine_id in &cascade_routine_roots {
                if self.apply_routine_cascade_drop(routine_id, &[], &[], &cascade_routine_roots) {
                    surviving_reference = true;
                }
            }
            if surviving_reference {
                self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
            }
        }
        if let AlterTableActionMutation::DropColumn { name, .. } = &alter.action {
            let resolved_table = self.local.graph.resolve_rename(&alter.id).clone();
            let resolution_graph = self.local.graph.clone();
            if self.local.graph.edges().iter().any(|edge| {
                resolution_graph.resolve_rename(&edge.dependent) == &resolved_table
                    && matches!(
                        &edge.kind,
                        DependencyKind::ColumnGeneratedFrom { column, .. }
                            | DependencyKind::ColumnDefaultOnSequence { column }
                            | DependencyKind::ColumnDefaultOnRoutine { column, .. }
                            if column == name || cascade_generated_columns.contains(column)
                    )
            }) {
                self.snapshot_graph_full();
                self.local.graph.retain_edges(|edge| {
                    !(resolution_graph.resolve_rename(&edge.dependent) == &resolved_table
                        && matches!(
                            &edge.kind,
                            DependencyKind::ColumnGeneratedFrom { column, .. }
                                | DependencyKind::ColumnDefaultOnSequence { column }
                                | DependencyKind::ColumnDefaultOnRoutine { column, .. }
                                if column == name || cascade_generated_columns.contains(column)
                        ))
                });
            }
        }
        if let AlterTableActionMutation::DropColumn { name, .. } = &alter.action {
            let resolved_table = self.local.graph.resolve_rename(&alter.id).clone();
            let descendants = self.local.graph.partition_descendants(&resolved_table);
            let mut all_dropped_indexes: HashSet<ObjectId> =
                drop_column_indexes.iter().cloned().collect();
            // Include partition child indexes attached via IndexPartitionOf or referencing the dropped column.
            let mut desc_idx_by_rel: std::collections::HashMap<ObjectId, Vec<ObjectId>> =
                std::collections::HashMap::new();
            loop {
                let mut added = false;
                for edge in self.local.graph.edges() {
                    if matches!(edge.kind, DependencyKind::IndexPartitionOf)
                        && all_dropped_indexes.contains(&edge.referenced)
                        && all_dropped_indexes.insert(edge.dependent.clone())
                    {
                        added = true;
                    }
                }
                if !added {
                    break;
                }
            }
            for edge in self.local.graph.edges() {
                if let DependencyKind::IndexOnRelation {
                    dependency_columns: columns,
                    ..
                } = &edge.kind
                {
                    let target_rel = self.local.graph.resolve_rename(&edge.referenced).clone();
                    if descendants.contains(&target_rel)
                        && (all_dropped_indexes.contains(&edge.dependent)
                            || columns
                                .iter()
                                .any(|c| c == name || cascade_generated_columns.contains(c)))
                    {
                        all_dropped_indexes.insert(edge.dependent.clone());
                        desc_idx_by_rel
                            .entry(target_rel)
                            .or_default()
                            .push(edge.dependent.clone());
                    }
                }
            }
            if !drop_column_indexes.is_empty() {
                self.snapshot_relation(&resolved_table);
                if let Some(RelationOverlay::Present(rel)) =
                    self.local.relations.get_mut(&resolved_table)
                {
                    for idx_id in &drop_column_indexes {
                        rel.clear_index_settings(&idx_id.name);
                    }
                }
            }
            for (desc_rel, idxs) in &desc_idx_by_rel {
                self.snapshot_relation(desc_rel);
                if let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(desc_rel)
                {
                    for idx_id in idxs {
                        rel.clear_index_settings(&idx_id.name);
                    }
                }
            }
            if !all_dropped_indexes.is_empty() {
                self.snapshot_graph_full();
                self.local.graph.retain_edges(|edge| {
                    !(matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                        && all_dropped_indexes.contains(&edge.dependent))
                        && !(matches!(edge.kind, DependencyKind::IndexPartitionOf)
                            && (all_dropped_indexes.contains(&edge.dependent)
                                || all_dropped_indexes.contains(&edge.referenced)))
                });
            }
        }
        match &alter.action {
            AlterTableActionMutation::DropColumn { name, cascade, .. } => {
                if *cascade {
                    let resolved_table = self.local.graph.resolve_rename(&alter.id).clone();
                    let mut evicted_targets = HashSet::from([resolved_table.clone()]);
                    evicted_targets.extend(self.local.graph.partition_descendants(&resolved_table));
                    if !alter.only {
                        evicted_targets.extend(self.inherited_descendants(&resolved_table));
                    }
                    // Drop RLS policies referencing dropped columns on descendant tables too.
                    let descendant_targets: Vec<ObjectId> = evicted_targets
                        .iter()
                        .filter(|tid| *tid != &resolved_table)
                        .cloned()
                        .collect();
                    for desc_tid in descendant_targets {
                        let desc_dropped_policies: Vec<String> =
                            match self.local.relations.get(&desc_tid) {
                                Some(RelationOverlay::Present(rel)) => rel
                                    .policy_columns
                                    .iter()
                                    .filter(|(_, cols)| {
                                        cols.contains(name)
                                            || cascade_generated_columns
                                                .iter()
                                                .any(|gen_col| cols.contains(gen_col))
                                    })
                                    .map(|(pol, _)| pol.clone())
                                    .collect(),
                                _ => Vec::new(),
                            };
                        if !desc_dropped_policies.is_empty() {
                            self.snapshot_relation(&desc_tid);
                            if let Some(RelationOverlay::Present(rel)) =
                                self.local.relations.get_mut(&desc_tid)
                            {
                                for pol in desc_dropped_policies {
                                    rel.policies.remove(&pol);
                                    rel.policy_commands.remove(&pol);
                                    rel.policy_permissive.remove(&pol);
                                    rel.policy_columns.remove(&pol);
                                    rel.policy_clause_columns.remove(&pol);
                                }
                            }
                        }
                    }
                    let cascaded_triggers: Vec<(ObjectId, ObjectId, String)> = self
                        .local
                        .triggers
                        .iter()
                        .filter_map(|(trig_id, overlay)| {
                            let crate::_internal::model::trigger::TriggerOverlay::Present(trig) =
                                overlay
                            else {
                                return None;
                            };
                            let resolved_trig_table =
                                self.local.graph.resolve_rename(&trig.table_id);
                            let refs_col = trig.update_of_columns.iter().any(|c| {
                                c == name || cascade_generated_columns.iter().any(|g| g == c)
                            }) || trig.when_columns.iter().any(|c| {
                                c == name || cascade_generated_columns.iter().any(|g| g == c)
                            });
                            (evicted_targets.contains(resolved_trig_table) && refs_col).then(|| {
                                (
                                    trig_id.clone(),
                                    resolved_trig_table.clone(),
                                    trig.name.clone(),
                                )
                            })
                        })
                        .collect();
                    if !cascaded_triggers.is_empty() {
                        let dropped_trig_set: HashSet<ObjectId> = cascaded_triggers
                            .iter()
                            .map(|(trig_id, _, _)| trig_id.clone())
                            .collect();
                        for (trig_id, trig_table, trig_name) in &cascaded_triggers {
                            self.snapshot_trigger(trig_id);
                            self.local.triggers.insert(
                                trig_id.clone(),
                                crate::_internal::model::trigger::TriggerOverlay::Dropped,
                            );
                            self.snapshot_relation(trig_table);
                            if let Some(RelationOverlay::Present(rel)) =
                                self.local.relations.get_mut(trig_table)
                            {
                                rel.triggers.remove(trig_name);
                            }
                        }
                        self.snapshot_graph_full();
                        self.local.graph.retain_edges(|edge| {
                            !(matches!(edge.kind, DependencyKind::TriggerOnTable { .. })
                                && dropped_trig_set.contains(&edge.dependent))
                        });
                    }
                    let evicted_pubs: Vec<(String, ObjectId)> = self
                        .local
                        .publication_rel_columns
                        .iter()
                        .filter(|((_, tid), cols)| {
                            evicted_targets.contains(self.local.graph.resolve_rename(tid))
                                && (cols.contains(name)
                                    || cascade_generated_columns.iter().any(|g| cols.contains(g)))
                        })
                        .map(|(k, _)| k.clone())
                        .collect();
                    if !evicted_pubs.is_empty() {
                        self.snapshot_publication_rel_columns();
                        for (pub_name, tid) in evicted_pubs {
                            self.local
                                .publication_rel_columns
                                .remove(&(pub_name.clone(), tid.clone()));
                            self.snapshot_publication(&pub_name);
                            let table_candidates: Vec<(
                                usize,
                                crate::_internal::ast::identifiers::QualifiedName,
                            )> = if let Some(
                                crate::_internal::model::replication::PublicationOverlay::Present(
                                    publication,
                                ),
                            ) = self.local.publications.get(&pub_name)
                                && let crate::_internal::analysis::facts::PublicationScope::Explicit(
                                    objects,
                                ) = &publication.scope
                            {
                                objects
                                        .iter()
                                        .enumerate()
                                        .filter_map(|(idx, obj)| match obj {
                                            crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                                name: tbl,
                                                ..
                                            } => Some((idx, tbl.clone())),
                                            _ => None,
                                        })
                                        .collect()
                            } else {
                                Vec::new()
                            };
                            let resolved_tid = self.local.graph.resolve_rename(&tid).clone();
                            let matches: Vec<usize> = table_candidates
                                .into_iter()
                                .filter(|(_, tbl)| {
                                    let resolved = self.resolve_relation_id(tbl);
                                    self.local.graph.resolve_rename(&resolved) == &resolved_tid
                                })
                                .map(|(idx, _)| idx)
                                .collect();
                            if !matches.is_empty()
                                && let Some(crate::_internal::model::replication::PublicationOverlay::Present(
                                    publication,
                                )) = self.local.publications.get_mut(&pub_name)
                                && let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) =
                                    &mut publication.scope
                            {
                                for idx in matches.into_iter().rev() {
                                    objects.remove(idx);
                                }
                            }
                            self.snapshot_graph_full();
                            let resolution_graph = self.local.graph.clone();
                            self.local.graph.retain_edges(|edge| {
                                !(matches!(
                                    &edge.kind,
                                    DependencyKind::PublicationIncludes { publication_name }
                                        if publication_name == &pub_name
                                ) && resolution_graph.resolve_rename(&edge.dependent)
                                    == &resolved_tid)
                            });
                        }
                    }
                }
                self.drop_not_null_constraint(&alter.id, name);
                if !alter.only {
                    let resolved_table = self.local.graph.resolve_rename(&alter.id).clone();
                    let part_descendants = self.local.graph.partition_descendants(&resolved_table);
                    for pid in &part_descendants {
                        self.snapshot_relation(pid);
                        if let Some(RelationOverlay::Present(child)) =
                            self.local.relations.get_mut(pid)
                            && child.has_column(name)
                        {
                            child.apply_column_action(&ColumnAction::Drop { name: name.clone() });
                            for gen_col in &cascade_generated_columns {
                                if child.has_column(gen_col) {
                                    child.apply_column_action(&ColumnAction::Drop {
                                        name: gen_col.clone(),
                                    });
                                }
                            }
                        }
                        self.drop_not_null_constraint(pid, name);
                        for gen_col in &cascade_generated_columns {
                            self.drop_not_null_constraint(pid, gen_col);
                        }
                    }
                    // Propagate level-by-level through direct INHERITS edges so
                    // dropping a column stops at any intermediate child that
                    // retains the column locally or via another parent.
                    let direct_inh_children = |state: &AnalysisState, parent: &ObjectId| {
                        let mut children: Vec<ObjectId> = state
                            .local
                            .graph
                            .inheritance_children_of(parent)
                            .into_iter()
                            .filter(|child| !part_descendants.contains(child))
                            .cloned()
                            .collect();
                        children.sort();
                        children.dedup();
                        children
                    };
                    let mut inh_queue = std::collections::VecDeque::from(direct_inh_children(
                        self,
                        &resolved_table,
                    ));
                    let mut dropped_inh_nodes: HashSet<ObjectId> = HashSet::new();
                    while let Some(inh) = inh_queue.pop_front() {
                        if dropped_inh_nodes.contains(&inh) {
                            continue;
                        }
                        self.snapshot_relation(&inh);
                        let mut should_drop = false;
                        if let Some(RelationOverlay::Present(child)) =
                            self.local.relations.get_mut(&inh)
                            && child.has_column(name)
                        {
                            if let Some(prov) = child.column_inheritance.get_mut(name) {
                                prov.parent_count = prov.parent_count.saturating_sub(1);
                                if prov.parent_count == 0 && !prov.is_local {
                                    should_drop = true;
                                }
                            } else {
                                should_drop = true;
                            }
                            if should_drop {
                                child.apply_column_action(&ColumnAction::Drop {
                                    name: name.clone(),
                                });
                                for gen_col in &cascade_generated_columns {
                                    if !child.has_column(gen_col) {
                                        continue;
                                    }
                                    let drop_gen = if let Some(prov) =
                                        child.column_inheritance.get_mut(gen_col)
                                    {
                                        prov.parent_count = prov.parent_count.saturating_sub(1);
                                        prov.parent_count == 0 && !prov.is_local
                                    } else {
                                        true
                                    };
                                    if drop_gen {
                                        child.apply_column_action(&ColumnAction::Drop {
                                            name: gen_col.clone(),
                                        });
                                    }
                                }
                            }
                        }
                        if should_drop {
                            self.drop_not_null_constraint(&inh, name);
                            for gen_col in &cascade_generated_columns {
                                if !matches!(
                                    self.local.relations.get(&inh),
                                    Some(RelationOverlay::Present(c)) if c.has_column(gen_col)
                                ) {
                                    self.drop_not_null_constraint(&inh, gen_col);
                                }
                            }
                            dropped_inh_nodes.insert(inh.clone());
                            for next in direct_inh_children(self, &inh) {
                                inh_queue.push_back(next);
                            }
                        }
                    }
                }
                for sequence_id in owned_sequences_for_column {
                    self.snapshot_sequence(&sequence_id);
                    self.local
                        .sequences
                        .insert(sequence_id.clone(), SequenceOverlay::Dropped);
                    self.snapshot_graph_full();
                    self.local.graph.retain_edges(|edge| {
                        !(matches!(edge.kind, DependencyKind::SequenceOwnedBy { .. })
                            && edge.dependent == sequence_id)
                    });
                }
            }
            AlterTableActionMutation::SetType { column, ty, .. } => {
                if !alter.only {
                    let parent_col_meta = self.local.relations.get(&alter.id).and_then(|ov| {
                        let RelationOverlay::Present(parent) = ov else {
                            return None;
                        };
                        parent
                            .columns
                            .iter()
                            .find(|c| c.name == *column)
                            .map(|c| (c.type_id.clone(), c.type_modifier))
                    });
                    if let Some((type_id, type_modifier)) = parent_col_meta {
                        let mut descendants = self.local.graph.partition_descendants(&alter.id);
                        for inh in self.inherited_descendants(&alter.id) {
                            if !descendants.contains(&inh) {
                                descendants.push(inh);
                            }
                        }
                        for desc_id in descendants {
                            self.snapshot_relation(&desc_id);
                            if let Some(RelationOverlay::Present(child)) =
                                self.local.relations.get_mut(&desc_id)
                                && child.has_column(column)
                            {
                                child.apply_column_action(&ColumnAction::SetType {
                                    name: column.clone(),
                                    data_type: ty.clone(),
                                });
                                if let Some(c) =
                                    child.columns.iter_mut().find(|entry| entry.name == *column)
                                {
                                    c.type_id = type_id.clone();
                                    c.type_modifier = type_modifier;
                                }
                            }
                        }
                    }
                }
            }
            AlterTableActionMutation::DropIdentity { column, .. } => {
                for descendant in self.partition_descendants(&alter.id) {
                    self.snapshot_relation(&descendant);
                    if let Some(RelationOverlay::Present(child)) =
                        self.local.relations.get_mut(&descendant)
                        && child.identity_columns.remove(column).is_some()
                        && let Some(c) = child.columns.iter_mut().find(|c| c.name == *column)
                    {
                        let references_dropped_seq =
                            c.default_expr_text.as_deref().is_some_and(|expr| {
                                let lower = expr.to_ascii_lowercase();
                                lower.contains("nextval(")
                                    && owned_sequences_for_column.iter().any(|seq_id| {
                                        lower.contains(&seq_id.name.to_ascii_lowercase())
                                    })
                            });
                        if references_dropped_seq {
                            c.default = None;
                            c.default_expr_text = None;
                        }
                    }
                }
                for sequence_id in owned_sequences_for_column {
                    self.snapshot_sequence(&sequence_id);
                    self.local
                        .sequences
                        .insert(sequence_id.clone(), SequenceOverlay::Dropped);
                    self.snapshot_graph_full();
                    self.local.graph.retain_edges(|edge| {
                        !(matches!(edge.kind, DependencyKind::SequenceOwnedBy { .. })
                            && edge.dependent == sequence_id)
                    });
                }
            }
            AlterTableActionMutation::RenameColumn { from, to } => {
                if self.local.relations.get(&alter.id).is_some_and(|ov| {
                    matches!(
                        ov,
                        RelationOverlay::Present(r)
                            if matches!(r.kind, RelationKind::View | RelationKind::MaterializedView)
                    )
                }) {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                }
                self.snapshot_graph_full();
                let resolved_table = self.local.graph.resolve_rename(&alter.id).clone();
                self.local
                    .graph
                    .rename_index_column(&resolved_table, from, to);
                for sequence_id in owned_sequences_for_column {
                    self.snapshot_sequence(&sequence_id);
                    if let Some(SequenceOverlay::Present(sequence)) =
                        self.local.sequences.get_mut(&sequence_id)
                        && let Some((_, column)) = &mut sequence.owned_by
                    {
                        *column = to.clone();
                    }
                    self.snapshot_graph_full();
                    self.local
                        .graph
                        .rename_owned_sequence_column(&sequence_id, from, to);
                }
            }
            _ => {}
        }
    }
}
