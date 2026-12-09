//! Column-level dependency validation and cascade planning for `ALTER TABLE`.
//!
//! Handles `DROP COLUMN`, `RENAME COLUMN`, and `ALTER COLUMN ... SET DATA TYPE` checks across
//! inheritance children, partitions, views, routines, foreign keys, constraints, indexes,
//! policies, triggers, publications, and extended statistics.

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
    /// Computes the full set of dependent objects affected by `ALTER TABLE ... DROP COLUMN`,
    /// rejecting the drop under `RESTRICT` when external views, routines, foreign keys,
    /// publications, or partitioned-table keys depend on the column.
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
                        // Table-owned constraints (PRIMARY KEY, UNIQUE, CHECK,
                        // EXCLUDE, NOT NULL) are auto-dropped with the column
                        // in PostgreSQL without CASCADE; external FKs
                        // referencing the column are gated by ForeignKey edges.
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

            if let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&resolved_table)
                && rel.policy_columns.values().any(|cols| cols.contains(name))
            {
                known_dependency = true;
            }
            let mut drop_targets = HashSet::from([resolved_table.clone()]);
            drop_targets.extend(self.local.graph.partition_descendants(&resolved_table));
            if self
                .local
                .publication_rel_columns
                .iter()
                .any(|((_, tid), cols)| {
                    drop_targets.contains(self.local.graph.resolve_rename(tid))
                        && cols.contains(name)
                })
            {
                known_dependency = true;
            }
            if self.local.triggers.values().any(|ov| {
                matches!(
                    ov,
                    crate::_internal::model::trigger::TriggerOverlay::Present(t)
                        if self.local.graph.resolve_rename(&t.table_id) == &resolved_table
                            && (t.update_of_columns.iter().any(|c| c == name)
                                || t.when_columns.iter().any(|c| c == name))
                )
            }) {
                known_dependency = true;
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

    pub(super) fn collect_dropped_column_statistics(
        &self,
        table_id: &ObjectId,
        columns: &[String],
        drop_column_statistics: &mut HashSet<ObjectId>,
        unknown_dependency: &mut bool,
    ) {
        let Some(RelationOverlay::Present(relation)) = self.local.relations.get(table_id) else {
            return;
        };
        for statistics in relation.extended_statistics.values() {
            if statistics
                .columns
                .iter()
                .any(|col| columns.iter().any(|c| c == col))
            {
                drop_column_statistics.insert(statistics.id.clone());
                continue;
            }
            let Some(raw_exprs) = statistics.expressions.as_deref() else {
                continue;
            };
            let Some(exprs) =
                crate::_internal::analysis::expr_visitor::ExprVisitor::parse_expression_list_preserving_partials(
                    raw_exprs,
                )
            else {
                *unknown_dependency = true;
                continue;
            };
            let mut matched = false;
            let mut opaque = false;
            for expr in &exprs {
                let known = expr.known_referenced_columns_for_table(Some(&table_id.name));
                if known.iter().any(|col| columns.iter().any(|c| c == col)) {
                    matched = true;
                }
                if expr.referenced_columns().is_none() {
                    opaque = true;
                }
            }
            if matched {
                drop_column_statistics.insert(statistics.id.clone());
            } else if opaque {
                *unknown_dependency = true;
            }
        }
    }

    /// Verifies that `ALTER TABLE ... RENAME COLUMN` can be applied across all inheritance
    /// and partition descendants without colliding with an existing column name or `ONLY` restriction.
    pub(in crate::_internal::analysis::state) fn validate_rename_column_descendants(
        &mut self,
        alter_id: &ObjectId,
        from: &str,
        to: &str,
        recursive_rename_descendants: &[ObjectId],
    ) -> Option<MutationResult> {
        let resolved_alter_id = self.local.graph.resolve_rename(alter_id);
        let closure_set: HashSet<&ObjectId> = recursive_rename_descendants
            .iter()
            .map(|id| self.local.graph.resolve_rename(id))
            .collect();
        for descendant in recursive_rename_descendants {
            let Some(RelationOverlay::Present(relation)) = self.local.relations.get(descendant)
            else {
                return Some(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
            };
            if relation.has_column(to) {
                return Some(MutationResult::conflict(format!(
                    "column '{}' already exists on relation '{}'",
                    to, descendant
                )));
            }
            if relation.generated_columns.values().any(|generated| {
                generated.expression.as_deref().is_none_or(|source| {
                    crate::_internal::analysis::expr_visitor::ExprVisitor::rename_column_source(
                        source,
                        &descendant.name,
                        from,
                        to,
                    )
                    .is_none()
                })
            }) {
                return Some(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
            }
            let Some(provenance) = relation.column_inheritance.get(from) else {
                return Some(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
            };
            let expected_parents = self
                .local
                .graph
                .inheritance_parents_of(descendant)
                .into_iter()
                .filter(|&parent| parent == resolved_alter_id || closure_set.contains(parent))
                .count() as u32;
            if provenance.parent_count > expected_parents {
                return Some(MutationResult::conflict(format!(
                    "cannot rename inherited column '{}'",
                    from
                )));
            }
        }
        None
    }

    /// Validates `ALTER TABLE ... ALTER COLUMN ... TYPE` against dependent views, rules, triggers,
    /// partition keys, foreign keys, generated columns, indexes, constraints, and extended statistics.
    pub(in crate::_internal::analysis::state) fn check_column_set_type_dependents(
        &mut self,
        table_id: &ObjectId,
        column: &str,
        new_ty: &str,
    ) -> Option<MutationResult> {
        use crate::_internal::analysis::expr_visitor::ExprVisitor;
        use crate::_internal::model::index::IndexKeyKind;
        let resolved_table = self.local.graph.resolve_rename(table_id).clone();
        if let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&resolved_table)
            && rel
                .policy_columns
                .values()
                .any(|cols| cols.contains(column))
        {
            return Some(MutationResult::conflict(format!(
                "cannot alter type of a column \"{column}\" used in a policy definition"
            )));
        }
        if self.local.triggers.values().any(|ov| {
            matches!(
                ov,
                crate::_internal::model::trigger::TriggerOverlay::Present(t)
                    if self.local.graph.resolve_rename(&t.table_id) == &resolved_table
                        && (t.when_columns.iter().any(|c| c == column)
                            || t.update_of_columns.iter().any(|c| c == column))
            )
        }) {
            return Some(MutationResult::conflict(format!(
                "cannot alter type of a column \"{column}\" used in a trigger definition"
            )));
        }
        if let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&resolved_table)
            && rel.partition_type.is_some()
        {
            if let Some((part_cols, _)) =
                Self::parse_partition_key_items(rel.partition_by.as_deref(), &rel.partition_keys)
                && part_cols.iter().any(|c| c == column)
            {
                return Some(MutationResult::conflict(format!(
                    "cannot alter type of column \"{column}\" because it is part of the partition key of relation \"{resolved_table}\""
                )));
            }
            if let Some(ref pb) = rel.partition_by
                && let Some(ir) = ExprVisitor::parse_expression_preserving_partials(pb)
                && Self::expr_ir_references_column(&ir, &resolved_table.name, column)
            {
                return Some(MutationResult::conflict(format!(
                    "cannot alter type of column \"{column}\" because it is part of the partition key of relation \"{resolved_table}\""
                )));
            }
        }
        let canonical_target_ty =
            crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                new_ty,
                self.builtin_types(),
            )
            .render();
        let base_target_ty = self.unwrap_domain_to_base(canonical_target_ty);
        let fk_type_family = |raw: &str| -> String {
            let trimmed = raw
                .split('(')
                .next()
                .unwrap_or(raw)
                .trim()
                .to_ascii_lowercase();
            match trimmed.as_str() {
                "smallint" | "int2" | "integer" | "int4" | "int" | "bigint" | "int8" => {
                    "int_family".to_string()
                }
                "text" | "varchar" | "character varying" | "bpchar" | "char" | "character"
                | "name" => "str_family".to_string(),
                "real" | "float4" | "double precision" | "float8" => "float_family".to_string(),
                "timestamp"
                | "timestamp without time zone"
                | "timestamptz"
                | "timestamp with time zone" => "ts_family".to_string(),
                other => other.to_string(),
            }
        };
        let new_fk_family = fk_type_family(&base_target_ty);
        for edge in self.local.graph.edges() {
            if !self.dependency_edge_is_current(edge) {
                continue;
            }
            let DependencyKind::ForeignKey {
                from_columns,
                to_columns,
                ..
            } = &edge.kind
            else {
                continue;
            };
            let dep_table = self.local.graph.resolve_rename(&edge.dependent);
            let ref_table = self.local.graph.resolve_rename(&edge.referenced);
            if dep_table != &resolved_table && ref_table != &resolved_table {
                continue;
            }
            for (from_col, to_col) in from_columns.iter().zip(to_columns.iter()) {
                let other_lookup = if dep_table == &resolved_table && from_col == column {
                    if ref_table == &resolved_table && to_col == column {
                        None
                    } else {
                        Some((ref_table, to_col.as_str()))
                    }
                } else if ref_table == &resolved_table && to_col == column {
                    Some((dep_table, from_col.as_str()))
                } else {
                    None
                };
                if let Some((other_tbl, other_col)) = other_lookup
                    && let Some(RelationOverlay::Present(other_rel)) =
                        self.local.relations.get(other_tbl)
                    && let Some(other_raw_ty) = other_rel
                        .get_column(other_col)
                        .and_then(|c| c.data_type.as_deref())
                {
                    let other_canonical =
                        crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                            other_raw_ty,
                            self.builtin_types(),
                        )
                        .render();
                    let other_base = self.unwrap_domain_to_base(other_canonical);
                    let other_family = fk_type_family(&other_base);
                    if !new_fk_family.is_empty()
                        && !other_family.is_empty()
                        && new_fk_family != other_family
                    {
                        return Some(MutationResult::conflict(format!(
                            "foreign key constraint cannot be implemented between \"{new_ty}\" and \"{other_raw_ty}\""
                        )));
                    }
                }
            }
        }
        let mut has_unknown_view_dep = false;
        let mut dependent_exprs = Vec::new();
        let mut predicate_exprs = Vec::new();
        for edge in self.local.graph.edges() {
            if !self.dependency_edge_is_current(edge) {
                continue;
            }
            if self.local.graph.resolve_rename(&edge.referenced) != &resolved_table {
                continue;
            }
            match &edge.kind {
                DependencyKind::ViewDependency {
                    referenced_column: Some(col),
                    ..
                } if col == column => {
                    let dependent = self.local.graph.resolve_rename(&edge.dependent);
                    let view_present = matches!(
                        self.local.relations.get(dependent),
                        Some(RelationOverlay::Present(rel))
                            if matches!(
                                rel.kind,
                                crate::_internal::model::relation::RelationKind::View
                                    | crate::_internal::model::relation::RelationKind::MaterializedView
                            )
                    ) || self
                        .baseline_schemas
                        .as_ref()
                        .is_some_and(|schemas| !schemas.contains(&dependent.schema));
                    if view_present {
                        return Some(MutationResult::conflict(format!(
                            "cannot alter type of a column used by a view or rule ({})",
                            edge.dependent
                        )));
                    }
                }
                DependencyKind::ViewDependency {
                    referenced_column: None,
                    ..
                } => {
                    let dependent = self.local.graph.resolve_rename(&edge.dependent).clone();
                    let has_specific_col_edge = self.local.graph.edges().iter().any(|other| {
                        self.dependency_edge_is_current(other)
                            && self.local.graph.resolve_rename(&other.dependent) == &dependent
                            && self.local.graph.resolve_rename(&other.referenced) == &resolved_table
                            && matches!(
                                other.kind,
                                DependencyKind::ViewDependency {
                                    referenced_column: Some(_),
                                    ..
                                }
                            )
                    });
                    if !has_specific_col_edge {
                        has_unknown_view_dep = true;
                    }
                }
                DependencyKind::RoutineUsesRelation {
                    referenced_column: Some(col),
                } if col == column => {
                    let dependent = self.local.graph.resolve_rename(&edge.dependent);
                    if !matches!(
                        self.local.functions.get(dependent),
                        Some(crate::_internal::model::function::FunctionOverlay::Dropped)
                    ) {
                        return Some(MutationResult::conflict(format!(
                            "cannot alter type of a column used by a function or procedure ({})",
                            edge.dependent
                        )));
                    }
                }
                DependencyKind::ColumnGeneratedFrom {
                    column: gen_col,
                    depends_on_column,
                } if depends_on_column == column && gen_col != column => {
                    let col_exists = matches!(
                        self.local.relations.get(&resolved_table),
                        Some(RelationOverlay::Present(rel)) if rel.has_column(gen_col)
                    );
                    if col_exists {
                        return Some(MutationResult::conflict(format!(
                            "cannot alter type of a column used by a generated column: column \"{column}\" is used by generated column \"{gen_col}\""
                        )));
                    }
                }
                DependencyKind::IndexOnRelation { definition, .. } => {
                    for key in &definition.keys {
                        if let IndexKeyKind::Expression(Some(ir))
                        | IndexKeyKind::CatalogExpression(ir) = &key.kind
                        {
                            dependent_exprs.push(ir.clone());
                        }
                    }
                    if let IndexPredicate::Parsed(ir) | IndexPredicate::Catalog(ir) =
                        &definition.predicate
                    {
                        predicate_exprs.push(ir.clone());
                    }
                }
                _ => {}
            }
        }
        if let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&resolved_table) {
            for (gen_col, gen_state) in &rel.generated_columns {
                if gen_col != column
                    && let Some(ref expr_sql) = gen_state.expression
                    && let Some(ir) = ExprVisitor::parse_expression_preserving_partials(expr_sql)
                    && Self::expr_ir_references_column(&ir, &resolved_table.name, column)
                {
                    return Some(MutationResult::conflict(format!(
                        "cannot alter type of a column used by a generated column: column \"{column}\" is used by generated column \"{gen_col}\""
                    )));
                }
            }
            for stat in rel.extended_statistics.values() {
                if let Some(ref exprs_sql) = stat.expressions
                    && let Some(irs) =
                        ExprVisitor::parse_expression_list_preserving_partials(exprs_sql)
                {
                    dependent_exprs.extend(irs);
                }
            }
        }
        for constraint in self.local.constraints.values() {
            if self.local.graph.resolve_rename(&constraint.table_id) == &resolved_table
                && constraint.kind == ConstraintKind::Check
                && let Some(ref def_sql) = constraint.definition
                && let Some(ir) = ExprVisitor::parse_expression_preserving_partials(def_sql)
            {
                dependent_exprs.push(ir);
            }
        }
        for ir in dependent_exprs.iter().chain(&predicate_exprs) {
            if let Some(conflict) =
                self.validate_dependent_expr_ir_on_set_type(&resolved_table, column, new_ty, ir)
            {
                return Some(conflict);
            }
        }
        let canonical_new_ty =
            crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                new_ty,
                self.builtin_types(),
            )
            .render();
        let base_new_ty = self.unwrap_domain_to_base(canonical_new_ty.clone());
        if base_new_ty != "boolean" && base_new_ty != "bool" {
            for pred_ir in &predicate_exprs {
                let is_direct_col_bool = match pred_ir {
                    crate::_internal::analysis::expr_ir::ExprIr::ColumnRef(c) => c == column,
                    crate::_internal::analysis::expr_ir::ExprIr::UnaryOp { op, expr }
                        if op.eq_ignore_ascii_case("NOT") =>
                    {
                        matches!(
                            expr.as_ref(),
                            crate::_internal::analysis::expr_ir::ExprIr::ColumnRef(c) if c == column
                        )
                    }
                    _ => false,
                };
                if is_direct_col_bool {
                    return Some(MutationResult::conflict(format!(
                        "argument of WHERE must be type boolean, not type {canonical_new_ty}"
                    )));
                }
            }
        }
        if has_unknown_view_dep {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }
        None
    }
}
