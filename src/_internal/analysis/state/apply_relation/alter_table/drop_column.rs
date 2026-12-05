use super::*;

pub(super) struct DropColumnPlan {
    pub(super) constraints: HashSet<(ObjectId, String)>,
    pub(super) indexes: HashSet<ObjectId>,
    pub(super) statistics: HashSet<ObjectId>,
    pub(super) cascade_generated_columns: HashSet<String>,
    pub(super) cascade_view_roots: HashSet<ObjectId>,
    pub(super) cascade_routine_roots: HashSet<ObjectId>,
}

impl AnalysisState {
    pub(super) fn plan_drop_column_dependents(
        &mut self,
        alter: &AlterTable,
    ) -> Result<DropColumnPlan, MutationResult> {
        let mut drop_column_constraints: HashSet<(ObjectId, String)> = HashSet::new();
        let mut drop_column_indexes: HashSet<ObjectId> = HashSet::new();
        let mut drop_column_statistics: HashSet<ObjectId> = HashSet::new();
        let mut cascade_generated_columns: HashSet<String> = HashSet::new();
        let mut cascade_view_roots: HashSet<ObjectId> = HashSet::new();
        let mut cascade_routine_roots: HashSet<ObjectId> = HashSet::new();
        if let AlterTableActionMutation::DropColumn { name, cascade, .. } = &alter.action {
            let resolved_table = self.local.graph.resolve_rename(&alter.id).clone();
            // The same rule as DROP TABLE: an unproven dependency set widens what the
            // drop may take with it, it does not cancel the drop. PostgreSQL
            // removes the column either way.
            let unproven_dependents = self.baseline_relation_is_known(&resolved_table)
                && (!self.baseline_has_coverage(
                    crate::_internal::db::cache::CatalogFamily::Dependencies,
                ) || self.baseline_scoped_family_object(
                    &resolved_table,
                    crate::_internal::db::cache::CatalogFamily::Relations,
                ));
            if unproven_dependents {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
            let mut unknown_dependency = false;
            let mut known_dependency = false;
            self.collect_dropped_column_statistics(
                &alter.id,
                std::slice::from_ref(name),
                &mut drop_column_statistics,
                &mut unknown_dependency,
            );
            for edge in self.local.graph.edges() {
                if !self.dependency_edge_is_current(edge) {
                    continue;
                }
                let dependent = self.local.graph.resolve_rename(&edge.dependent);
                let referenced = self.local.graph.resolve_rename(&edge.referenced);
                match &edge.kind {
                    DependencyKind::ForeignKey {
                        constraint_name,
                        from_columns,
                        to_columns,
                        ..
                    } if dependent == &resolved_table || referenced == &resolved_table => {
                        if dependent == &resolved_table {
                            if from_columns.is_empty() {
                                unknown_dependency = true;
                            } else if from_columns.iter().any(|column| column == name) {
                                known_dependency = true;
                                if let Some(constraint_name) = constraint_name {
                                    drop_column_constraints
                                        .insert((resolved_table.clone(), constraint_name.clone()));
                                } else {
                                    unknown_dependency = true;
                                }
                            }
                        }
                        if referenced == &resolved_table {
                            if to_columns.is_empty() {
                                unknown_dependency = true;
                            } else if to_columns.iter().any(|column| column == name) {
                                known_dependency = true;
                                if let Some(constraint_name) = constraint_name {
                                    drop_column_constraints
                                        .insert((dependent.clone(), constraint_name.clone()));
                                } else {
                                    unknown_dependency = true;
                                }
                            }
                        }
                    }
                    DependencyKind::ConstraintOnRelation {
                        constraint_name,
                        columns,
                        ..
                    } if dependent == &resolved_table => {
                        // A NOT NULL constraint is dropped implicitly with its
                        // column in PostgreSQL; it is not a dependent object
                        // that requires CASCADE on DROP COLUMN. The execution
                        // path removes the constraint state along with the
                        // column, so it must not gate or conflict here.
                        let is_not_null = self
                            .local
                            .constraints
                            .get(&(dependent.clone(), constraint_name.clone()))
                            .is_some_and(|constraint| {
                                matches!(constraint.kind, ConstraintKind::NotNull)
                            });
                        if is_not_null {
                            // Auto-dropped with the column; nothing to gate on.
                        } else if columns.is_empty() {
                            unknown_dependency = true;
                        } else if columns.iter().any(|column| column == name) {
                            known_dependency = true;
                            drop_column_constraints
                                .insert((resolved_table.clone(), constraint_name.clone()));
                        }
                    }
                    DependencyKind::IndexOnRelation {
                        definition,
                        dependency_columns,
                        dependency_columns_known,
                        ..
                    } if referenced == &resolved_table => {
                        // PostgreSQL automatically removes an index when a
                        // dependent column is dropped; it does not require
                        // CASCADE. Synchronized catalog rows prove expression
                        // and predicate columns through pg_depend. Locally
                        // parsed expression/predicate indexes do not have
                        // equivalent evidence and remain conservative.
                        if !*dependency_columns_known {
                            unknown_dependency = true;
                        } else if dependency_columns.iter().any(|column| column == name) {
                            drop_column_indexes.insert(dependent.clone());
                        } else if !definition.has_expression_keys() && !definition.has_predicate() {
                            debug_assert!(
                                definition
                                    .key_column_names()
                                    .into_iter()
                                    .chain(definition.included_column_names())
                                    .all(|column| dependency_columns.contains(&column))
                            );
                        }
                    }
                    DependencyKind::ViewDependency {
                        referenced_column, ..
                    } if referenced == &resolved_table => match referenced_column {
                        Some(column) if column == name => {
                            known_dependency = true;
                            if *cascade {
                                cascade_view_roots.insert(dependent.clone());
                            }
                        }
                        Some(_) => {}
                        None => unknown_dependency = true,
                    },
                    DependencyKind::RoutineUsesRelation {
                        referenced_column: Some(column),
                    } if referenced == &resolved_table && column == name => {
                        match self.local.functions.get(dependent) {
                            Some(crate::_internal::model::function::FunctionOverlay::Present(
                                _,
                            )) => {
                                known_dependency = true;
                                if *cascade {
                                    cascade_routine_roots.insert(dependent.clone());
                                }
                            }
                            Some(crate::_internal::model::function::FunctionOverlay::Dropped) => {}
                            None if *cascade => unknown_dependency = true,
                            None => known_dependency = true,
                        }
                    }
                    DependencyKind::ConstraintDependency {
                        constraint_name,
                        columns,
                    } if dependent == &resolved_table => {
                        if columns.iter().any(|column| column == name) {
                            let is_table_owned_check = self
                                .local
                                .constraints
                                .get(&(resolved_table.clone(), constraint_name.clone()))
                                .is_some_and(|c| c.kind == ConstraintKind::Check);
                            if !is_table_owned_check {
                                known_dependency = true;
                            }
                            drop_column_constraints
                                .insert((resolved_table.clone(), constraint_name.clone()));
                        }
                    }
                    DependencyKind::ColumnGeneratedFrom {
                        column,
                        depends_on_column,
                    } if (dependent == &resolved_table || referenced == &resolved_table)
                        && column != name
                        && depends_on_column == name =>
                    {
                        known_dependency = true;
                        if *cascade {
                            cascade_generated_columns.insert(column.clone());
                        }
                    }
                    _ => {}
                }
            }

            // A generated dependent can itself participate in another
            // dependency. Compute the complete generated-column closure first
            // so CASCADE does not drop the source and leave a typed edge
            // referring to a generated column that PostgreSQL also removes.
            loop {
                let additional: Vec<String> = self
                    .local
                    .graph
                    .edges()
                    .iter()
                    .filter_map(|edge| {
                        let dependent = self.local.graph.resolve_rename(&edge.dependent);
                        let referenced = self.local.graph.resolve_rename(&edge.referenced);
                        match &edge.kind {
                            DependencyKind::ColumnGeneratedFrom {
                                column,
                                depends_on_column,
                            } if dependent == &resolved_table
                                && referenced == &resolved_table
                                && cascade_generated_columns.contains(depends_on_column)
                                && column != name
                                && !cascade_generated_columns.contains(column) =>
                            {
                                Some(column.clone())
                            }
                            _ => None,
                        }
                    })
                    .collect();
                if additional.is_empty() {
                    break;
                }
                cascade_generated_columns.extend(additional);
            }

            // A generated dependent can itself participate in another
            // dependency. Preserve exactness only for closures whose
            // dependent constraint identity is available; otherwise leave the
            // operation conservative rather than dropping a column while
            // retaining a typed foreign-key/constraint edge.
            if !cascade_generated_columns.is_empty() {
                let cascaded_cols: Vec<String> =
                    cascade_generated_columns.iter().cloned().collect();
                self.collect_dropped_column_statistics(
                    &alter.id,
                    &cascaded_cols,
                    &mut drop_column_statistics,
                    &mut unknown_dependency,
                );
                for edge in self.local.graph.edges() {
                    if !self.dependency_edge_is_current(edge) {
                        continue;
                    }
                    let dependent = self.local.graph.resolve_rename(&edge.dependent);
                    let referenced = self.local.graph.resolve_rename(&edge.referenced);
                    match &edge.kind {
                        DependencyKind::IndexOnRelation {
                            dependency_columns,
                            dependency_columns_known,
                            ..
                        } if referenced == &resolved_table => {
                            if !*dependency_columns_known {
                                unknown_dependency = true;
                            } else if dependency_columns
                                .iter()
                                .any(|column| cascade_generated_columns.contains(column))
                            {
                                drop_column_indexes.insert(dependent.clone());
                            }
                        }
                        DependencyKind::ViewDependency {
                            referenced_column, ..
                        } if referenced == &resolved_table => match referenced_column {
                            Some(column) if cascade_generated_columns.contains(column) => {
                                cascade_view_roots.insert(dependent.clone());
                            }
                            Some(_) => {}
                            None => unknown_dependency = true,
                        },
                        DependencyKind::RoutineUsesRelation {
                            referenced_column: Some(column),
                        } if referenced == &resolved_table
                            && cascade_generated_columns.contains(column) =>
                        {
                            match self.local.functions.get(dependent) {
                                Some(
                                    crate::_internal::model::function::FunctionOverlay::Present(_),
                                ) => {
                                    cascade_routine_roots.insert(dependent.clone());
                                }
                                Some(
                                    crate::_internal::model::function::FunctionOverlay::Dropped,
                                ) => {}
                                None => unknown_dependency = true,
                            }
                        }
                        DependencyKind::ForeignKey {
                            constraint_name,
                            from_columns,
                            to_columns,
                            ..
                        } if (dependent == &resolved_table
                            && from_columns
                                .iter()
                                .any(|column| cascade_generated_columns.contains(column)))
                            || (referenced == &resolved_table
                                && to_columns
                                    .iter()
                                    .any(|column| cascade_generated_columns.contains(column))) =>
                        {
                            if let Some(constraint_name) = constraint_name {
                                known_dependency = true;
                                drop_column_constraints
                                    .insert((dependent.clone(), constraint_name.clone()));
                            } else {
                                unknown_dependency = true;
                            }
                        }
                        DependencyKind::ConstraintOnRelation {
                            constraint_name,
                            columns,
                            ..
                        }
                        | DependencyKind::ConstraintDependency {
                            constraint_name,
                            columns,
                        } if dependent == &resolved_table
                            && columns
                                .iter()
                                .any(|column| cascade_generated_columns.contains(column)) =>
                        {
                            known_dependency = true;
                            drop_column_constraints
                                .insert((dependent.clone(), constraint_name.clone()));
                        }
                        DependencyKind::ColumnGeneratedFrom {
                            column,
                            depends_on_column,
                        } if referenced == &resolved_table
                            && cascade_generated_columns.contains(depends_on_column)
                            && !cascade_generated_columns.contains(column) => {}
                        _ => {}
                    }
                }
            }

            // Every CHECK/EXCLUDE constraint must have a typed dependency edge.
            // An empty edge is authoritative for a constant expression; a
            // missing edge means the cache is incomplete.
            for (table_id, constraint_name) in self.local.constraints.keys() {
                if self.local.graph.resolve_rename(table_id) != &resolved_table {
                    continue;
                }
                let represented = self.local.graph.edges().iter().any(|edge| {
                    (edge.dependent == resolved_table
                        && matches!(
                            &edge.kind,
                            DependencyKind::ConstraintOnRelation {
                                constraint_name: name,
                                ..
                            } if name == constraint_name
                        ))
                        || matches!(
                            &edge.kind,
                            DependencyKind::ConstraintDependency {
                                constraint_name: name,
                                ..
                            } if edge.dependent == resolved_table && name == constraint_name
                        )
                        || matches!(
                            &edge.kind,
                            DependencyKind::ForeignKey {
                                constraint_name: Some(name),
                                ..
                            } if (edge.dependent == resolved_table
                                || edge.referenced == resolved_table)
                                && name == constraint_name
                        )
                });
                if !represented {
                    unknown_dependency = true;
                }
            }

            if known_dependency && !cascade {
                return Err(MutationResult::conflict(format!(
                    "column '{}.{}' has dependent objects; use CASCADE",
                    alter.id, name
                )));
            }
            if unknown_dependency {
                // PostgreSQL drops the column; only the fate of dependents the
                // pre-scan could not classify is open. Record that and fall
                // through, because abandoning the mutation would claim the
                // column survives when it cannot.
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
        }

        Ok(DropColumnPlan {
            constraints: drop_column_constraints,
            indexes: drop_column_indexes,
            statistics: drop_column_statistics,
            cascade_generated_columns,
            cascade_view_roots,
            cascade_routine_roots,
        })
    }
}
