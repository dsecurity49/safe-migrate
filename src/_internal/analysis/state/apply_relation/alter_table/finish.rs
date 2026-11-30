use super::*;

impl AnalysisState {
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
                let known = expr.known_referenced_columns();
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

    pub(in crate::_internal::analysis::state) fn check_column_set_type_dependents(
        &mut self,
        table_id: &ObjectId,
        column: &str,
        new_ty: &str,
    ) -> Option<MutationResult> {
        use crate::_internal::analysis::expr_visitor::ExprVisitor;
        use crate::_internal::model::index::IndexKeyKind;
        let resolved_table = self.local.graph.resolve_rename(table_id).clone();
        let mut has_unknown_view_dep = false;
        let mut dependent_exprs = Vec::new();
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
                        dependent_exprs.push(ir.clone());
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
        for ir in &dependent_exprs {
            if let Some(conflict) =
                self.validate_dependent_expr_ir_on_set_type(&resolved_table, column, new_ty, ir)
            {
                return Some(conflict);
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

    fn expr_ir_references_column(
        ir: &crate::_internal::analysis::expr_ir::ExprIr,
        table_name: &str,
        column: &str,
    ) -> bool {
        use crate::_internal::analysis::expr_ir::ExprIr;
        match ir {
            ExprIr::ColumnRef(c) => c == column,
            ExprIr::FunctionCall { name, args } if name == "<field>" => {
                matches!(
                    args.as_slice(),
                    [ExprIr::ColumnRef(tbl), ExprIr::Literal(col)]
                        if tbl == table_name && col == column
                )
            }
            ExprIr::FunctionCall { args, .. } => args
                .iter()
                .any(|arg| Self::expr_ir_references_column(arg, table_name, column)),
            ExprIr::BinaryOp { left, right, .. } => {
                Self::expr_ir_references_column(left, table_name, column)
                    || Self::expr_ir_references_column(right, table_name, column)
            }
            ExprIr::Cast { expr, .. } | ExprIr::UnaryOp { expr, .. } => {
                Self::expr_ir_references_column(expr, table_name, column)
            }
            ExprIr::Literal(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => false,
        }
    }

    fn infer_expr_ir_type_after_set_type(
        &self,
        table_id: &ObjectId,
        altered_column: &str,
        new_ty: &str,
        ir: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> Option<String> {
        use crate::_internal::analysis::expr_ir::ExprIr;
        let col_type = |col_name: &str| -> Option<String> {
            if col_name == altered_column {
                return Some(self.canonical_cast_type(new_ty));
            }
            match self.local.relations.get(table_id)? {
                RelationOverlay::Present(rel) => {
                    Some(self.canonical_cast_type(rel.get_column(col_name)?.data_type.as_deref()?))
                }
                RelationOverlay::Dropped => None,
            }
        };
        match ir {
            ExprIr::ColumnRef(c) => col_type(c),
            ExprIr::FunctionCall { name, args } if name == "<field>" => match args.as_slice() {
                [ExprIr::ColumnRef(tbl), ExprIr::Literal(col)] if tbl == &table_id.name => {
                    col_type(col)
                }
                _ => None,
            },
            ExprIr::FunctionCall { name, args } if name == "<case>" && args.len() >= 4 => {
                let mut result_types = Vec::new();
                for branch in args
                    .iter()
                    .skip(2)
                    .step_by(2)
                    .take((args.len() - 1) / 2)
                    .chain(args.last().filter(|e| !matches!(e, ExprIr::Omitted)))
                {
                    let ty = self.infer_expr_ir_type_after_set_type(
                        table_id,
                        altered_column,
                        new_ty,
                        branch,
                    )?;
                    if ty != "unknown" {
                        result_types.push(ty);
                    }
                }
                let first = result_types.first()?.clone();
                result_types.iter().all(|t| t == &first).then_some(first)
            }
            ExprIr::Cast { target_type, .. } if target_type != "<type>" => {
                Some(self.canonical_cast_type(target_type))
            }
            ExprIr::UnaryOp { op, expr } if matches!(op.as_str(), "+" | "-") => {
                self.infer_expr_ir_type_after_set_type(table_id, altered_column, new_ty, expr)
            }
            ExprIr::Literal(lit) => {
                let trimmed = lit.trim();
                if trimmed.starts_with('\'') || trimmed.eq_ignore_ascii_case("null") {
                    Some("unknown".to_string())
                } else if trimmed.eq_ignore_ascii_case("true")
                    || trimmed.eq_ignore_ascii_case("false")
                {
                    Some("boolean".to_string())
                } else if trimmed.parse::<i32>().is_ok() {
                    Some("integer".to_string())
                } else if trimmed.parse::<i64>().is_ok() {
                    Some("bigint".to_string())
                } else if trimmed.parse::<f64>().is_ok() {
                    Some("numeric".to_string())
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn arg_type_coerces_to_param(&self, call_arg_ty: &str, param_ty: &str) -> bool {
        if call_arg_ty == "unknown" {
            return true;
        }
        let call_canon = self.canonical_cast_type(call_arg_ty);
        let param_canon = self.canonical_cast_type(param_ty);
        if call_canon == param_canon {
            return true;
        }
        if param_canon == "\"any\"" || param_canon.starts_with("any") {
            return true;
        }
        let call_base = self.unwrap_domain_to_base(call_canon.clone());
        let param_base = self.unwrap_domain_to_base(param_canon.clone());
        call_base == param_canon
            || call_base == param_base
            || self
                .local
                .casts
                .coerces_implicitly(&call_canon, &param_canon)
            || self
                .local
                .casts
                .coerces_implicitly(&call_base, &param_canon)
            || self.local.casts.coerces_implicitly(&call_base, &param_base)
    }

    fn routine_overload_accepts_arg_types(
        &self,
        fn_state: &crate::_internal::model::function::FunctionState,
        call_arg_types: &[String],
    ) -> bool {
        let n_inputs = fn_state.arg_types.len();
        let min_args = n_inputs.saturating_sub(fn_state.default_count as usize);
        let has_variadic = fn_state
            .parameters
            .iter()
            .any(|p| p.mode == crate::_internal::model::function::ParameterMode::Variadic);
        if !has_variadic {
            if call_arg_types.len() < min_args || call_arg_types.len() > n_inputs {
                return false;
            }
        } else if call_arg_types.len() < min_args.saturating_sub(1) {
            return false;
        }
        for (idx, call_arg_ty) in call_arg_types.iter().enumerate() {
            if idx < n_inputs {
                let declared_param = &fn_state.arg_types[idx];
                if has_variadic && idx == n_inputs - 1 {
                    let elem_ty = declared_param
                        .strip_suffix("[]")
                        .unwrap_or(declared_param.as_str());
                    if !self.arg_type_coerces_to_param(call_arg_ty, declared_param)
                        && !self.arg_type_coerces_to_param(call_arg_ty, elem_ty)
                    {
                        return false;
                    }
                } else if !self.arg_type_coerces_to_param(call_arg_ty, declared_param) {
                    return false;
                }
            } else {
                let Some(last_param) = fn_state.arg_types.last() else {
                    return false;
                };
                let elem_ty = last_param.strip_suffix("[]").unwrap_or(last_param.as_str());
                if !self.arg_type_coerces_to_param(call_arg_ty, elem_ty) {
                    return false;
                }
            }
        }
        true
    }

    fn validate_dependent_expr_ir_on_set_type(
        &mut self,
        table_id: &ObjectId,
        column: &str,
        new_ty: &str,
        ir: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> Option<MutationResult> {
        use crate::_internal::analysis::expr_ir::ExprIr;
        use crate::_internal::model::function::FunctionOverlay;
        match ir {
            ExprIr::FunctionCall { name, args } => {
                for arg in args {
                    if let Some(conflict) =
                        self.validate_dependent_expr_ir_on_set_type(table_id, column, new_ty, arg)
                    {
                        return Some(conflict);
                    }
                }
                if name.starts_with('<')
                    || !args
                        .iter()
                        .any(|arg| Self::expr_ir_references_column(arg, &table_id.name, column))
                {
                    return None;
                }
                let call_arg_types: Option<Vec<String>> = args
                    .iter()
                    .map(|arg| {
                        self.infer_expr_ir_type_after_set_type(table_id, column, new_ty, arg)
                    })
                    .collect();
                let Some(call_arg_types) = call_arg_types else {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                    return None;
                };
                let trimmed = name.trim();
                let (schema_opt, bare_name) = if let Some((s, f)) = trimmed.split_once('.') {
                    (
                        Some(s.trim().trim_matches('"').to_string()),
                        f.trim().trim_matches('"').to_string(),
                    )
                } else {
                    (None, trimmed.trim_matches('"').to_string())
                };
                let routine_path = self.routine_search_path();
                let has_unresolved_path_entry = schema_opt.is_none()
                    && routine_path
                        .iter()
                        .any(|entry| entry.searched_schema().is_none());
                let candidates: Vec<_> = self
                    .local
                    .functions
                    .values()
                    .filter_map(|overlay| match overlay {
                        FunctionOverlay::Present(fn_state) => Some(fn_state.clone()),
                        FunctionOverlay::Dropped => None,
                    })
                    .filter(|fn_state| {
                        let (_, fn_bare) =
                            crate::_internal::analysis::graph::DependencyGraph::split_routine_signature(
                                &fn_state.id,
                            );
                        if fn_bare != bare_name {
                            return false;
                        }
                        if let Some(ref explicit_schema) = schema_opt {
                            &fn_state.id.schema == explicit_schema
                        } else {
                            routine_path
                                .iter()
                                .filter_map(|entry| entry.searched_schema())
                                .any(|s| s == fn_state.id.schema)
                        }
                    })
                    .collect();
                if has_unresolved_path_entry {
                    self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
                    return None;
                }
                let is_builtin = schema_opt.as_deref().is_none_or(|s| s == "pg_catalog")
                    && crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine_for_version(
                        &bare_name,
                        self.pg_version().num(),
                    );
                if !candidates.is_empty()
                    && !is_builtin
                    && !candidates.iter().any(|fn_state| {
                        self.routine_overload_accepts_arg_types(fn_state, &call_arg_types)
                    })
                {
                    return Some(MutationResult::conflict(format!(
                        "function {}({}) does not exist",
                        trimmed,
                        call_arg_types.join(", ")
                    )));
                }
                None
            }
            ExprIr::BinaryOp { left, right, .. } => self
                .validate_dependent_expr_ir_on_set_type(table_id, column, new_ty, left)
                .or_else(|| {
                    self.validate_dependent_expr_ir_on_set_type(table_id, column, new_ty, right)
                }),
            ExprIr::Cast { expr, .. } | ExprIr::UnaryOp { expr, .. } => {
                self.validate_dependent_expr_ir_on_set_type(table_id, column, new_ty, expr)
            }
            ExprIr::Literal(_) | ExprIr::ColumnRef(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => {
                None
            }
        }
    }

    /// Finish an ALTER TABLE after its action: update graph edges, owned
    /// sequences, and cascade effects.
    pub(super) fn alter_table_finish(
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

        let rel_overlay = self.local.relations.get_mut(&alter.id);
        #[allow(clippy::collapsible_if)]
        if let Some(RelationOverlay::Present(rel)) = rel_overlay {
            let generation = rel.generation;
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
                            return MutationResult::NoOp;
                        }
                        return MutationResult::conflict(format!(
                            "column '{}' already exists with type {}; this statement adds it again with type {}",
                            name,
                            existing_col.data_type.as_deref().unwrap_or("unknown"),
                            ty.as_deref().unwrap_or("unknown")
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
                    if let Some(column) = rel.columns.iter_mut().find(|column| column.name == *name)
                    {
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

                    if let Some((sequence_id, column_name, _, _)) = &implicit_add
                        && column_name == name
                        && let Some(column) =
                            rel.columns.iter_mut().find(|column| column.name == *name)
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
                    name, if_exists, ..
                } => {
                    if !rel.has_column(name) {
                        if *if_exists {
                            // Column doesn't exist and IF EXISTS was specified: no-op
                            return MutationResult::NoOp;
                        }
                        return MutationResult::conflict(format!(
                            "column '{}' does not exist on relation '{}'",
                            name, alter.id
                        ));
                    }
                    rel.apply_column_action(&ColumnAction::Drop { name: name.clone() });
                    if !drop_column_statistics.is_empty() {
                        rel.extended_statistics
                            .retain(|id, _| !drop_column_statistics.contains(id));
                    }
                    for generated_column in &cascade_generated_columns {
                        if rel.has_column(generated_column) {
                            rel.apply_column_action(&ColumnAction::Drop {
                                name: generated_column.clone(),
                            });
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
                    if let Some((sequence_id, column_name, _, _)) = &implicit_add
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
                    if let Some(entry) = rel.columns.iter_mut().find(|entry| entry.name == *column)
                    {
                        entry.generated = Some(false);
                    }
                    rel.generated_columns.remove(column);
                }
                AlterTableActionMutation::AddForeignKey {
                    constraint_name,
                    to_table,
                    from_columns,
                    to_columns,
                    not_valid,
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
                            validated: !not_valid,
                            definition: None,
                            backing_index: None,
                        },
                    );
                    if *not_valid {
                        self.snapshot_pending_validation();
                        self.local
                            .pending_validation
                            .insert((alter.id.clone(), constraint_name.clone()));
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
                            {
                                if let Some(col) = rel.columns.iter_mut().find(|c| c.name == column)
                                {
                                    col.is_nullable = true;
                                }
                            }
                        }
                    }
                    if self
                        .local
                        .pending_validation
                        .contains(&(alter.id.clone(), name.clone()))
                    {
                        self.snapshot_pending_validation();
                        self.local
                            .pending_validation
                            .remove(&(alter.id.clone(), name.clone()));
                    }
                    if self
                        .baseline_foreign_keys
                        .contains(&(alter.id.clone(), name.clone()))
                    {
                        self.snapshot_baseline_foreign_keys();
                        self.baseline_foreign_keys
                            .remove(&(alter.id.clone(), name.clone()));
                    }
                    self.snapshot_graph_full();
                    let resolution_graph = self.local.graph.clone();
                    self.local.graph.retain_edges(|e| {
                        let dependent = resolution_graph.resolve_rename(&e.dependent);
                        match &e.kind {
                            DependencyKind::ForeignKey {
                                constraint_name, ..
                            } => {
                                !(dependent == &alter.id && constraint_name.as_ref() == Some(name))
                            }
                            DependencyKind::ConstraintOnRelation {
                                constraint_name, ..
                            } => !(dependent == &alter.id && constraint_name == name),
                            DependencyKind::ConstraintDependency {
                                constraint_name, ..
                            } => !(dependent == &alter.id && constraint_name == name),
                            _ => true,
                        }
                    });
                }
                AlterTableActionMutation::RenameConstraint { old_name, new_name } => {
                    self.snapshot_constraint(&alter.id, old_name);
                    self.snapshot_constraint(&alter.id, new_name);
                    if let Some(mut constraint) = self
                        .local
                        .constraints
                        .remove(&(alter.id.clone(), old_name.clone()))
                    {
                        constraint.name = new_name.clone();
                        self.local
                            .constraints
                            .insert((alter.id.clone(), new_name.clone()), constraint);
                    }
                    if self
                        .local
                        .pending_validation
                        .contains(&(alter.id.clone(), old_name.clone()))
                    {
                        self.snapshot_pending_validation();
                        self.local
                            .pending_validation
                            .remove(&(alter.id.clone(), old_name.clone()));
                        self.local
                            .pending_validation
                            .insert((alter.id.clone(), new_name.clone()));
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
                    self.snapshot_graph_full();
                    self.local
                        .graph
                        .rename_constraint(&alter.id, old_name, new_name);
                }
                AlterTableActionMutation::AddCheckConstraint {
                    constraint_name,
                    definition,
                    columns,
                    columns_complete,
                    not_valid,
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
                            validated: !not_valid,
                            definition: Some(definition.clone()),
                            backing_index: None,
                        },
                    );
                    if *not_valid {
                        self.snapshot_pending_validation();
                        self.local
                            .pending_validation
                            .insert((alter.id.clone(), constraint_name.clone()));
                    }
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
                                constraint_name,
                                columns: columns.clone(),
                            },
                        ));
                    }
                }
                AlterTableActionMutation::AddUniqueConstraint {
                    constraint_name,
                    columns,
                    using_index,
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
                            Self::constraint_index_dependency(columns.clone(), true),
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
                                constraint_name,
                                columns: columns.clone(),
                                is_primary: false,
                            },
                        ));
                    }
                }
                AlterTableActionMutation::AddPrimaryKeyConstraint {
                    constraint_name,
                    columns,
                    using_index,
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
                            Self::constraint_index_dependency(columns.clone(), true),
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
                                constraint_name,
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
                    }
                }
                AlterTableActionMutation::AddExcludeConstraint {
                    constraint_name,
                    columns,
                    columns_complete,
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
                        return MutationResult::conflict(format!(
                            "relation '{}' already exists",
                            backing_index
                        ));
                    }
                    self.snapshot_constraint(&alter.id, &constraint_name);
                    self.local.constraints.insert(
                        (alter.id.clone(), constraint_name.clone()),
                        ConstraintState {
                            table_id: alter.id.clone(),
                            name: constraint_name.clone(),
                            kind: ConstraintKind::Exclusion,
                            validated: true,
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
                                dependency_columns: columns.clone(),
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
                                columns: columns.clone(),
                            },
                        ));
                    }
                }
                AlterTableActionMutation::ValidateConstraint { constraint_name } => {
                    self.snapshot_constraint(&alter.id, constraint_name);
                    if let Some(constraint) = self
                        .local
                        .constraints
                        .get_mut(&(alter.id.clone(), constraint_name.clone()))
                    {
                        constraint.validated = true;
                    }
                    if self
                        .local
                        .pending_validation
                        .contains(&(alter.id.clone(), constraint_name.clone()))
                    {
                        self.snapshot_pending_validation();
                        self.local
                            .pending_validation
                            .remove(&(alter.id.clone(), constraint_name.clone()));
                    }
                }
                AlterTableActionMutation::AttachPartition { child, .. } => {
                    // Validation above rejects cyclic attachments before state mutation.
                    if self.local.graph.check_partition_cycle(&alter.id, child) {
                        return MutationResult::conflict(format!(
                            "attaching partition '{}' to '{}' would create a partition cycle",
                            child, alter.id
                        ));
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
                            // PostgreSQL retains a CHECK duplicating the
                            // partition predicate on concurrent detach
                            // (DetachAddConstraintIfNeeded). Reproduce its
                            // exact deparse; otherwise stay conservative.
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
                        crate::_internal::analysis::mutations::ReplicaIdentityMutation::Default =>
                            "DEFAULT".to_string(),
                        crate::_internal::analysis::mutations::ReplicaIdentityMutation::Full =>
                            "FULL".to_string(),
                        crate::_internal::analysis::mutations::ReplicaIdentityMutation::Nothing =>
                            "NOTHING".to_string(),
                        crate::_internal::analysis::mutations::ReplicaIdentityMutation::UsingIndex(index) =>
                            format!("USING INDEX {}", index.name),
                    });
                }
                AlterTableActionMutation::SetOfType { type_id } => {
                    rel.of_type = type_id.clone();
                }
                AlterTableActionMutation::SetTableOptions { attributes } => {
                    crate::_internal::analysis::state::apply_view_index::store_relation_options(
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
                AlterTableActionMutation::AlterColumnInheritance
                | AlterTableActionMutation::PartitionReshape => {
                    // These forms have a typed parse but change physical or
                    // inheritance metadata that RelationState cannot yet
                    // represent. Never leave subsequent statements exact.
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                }
                _ => {}
            }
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
                    return result;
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
        if let AlterTableActionMutation::SetDefault { column, default } = &alter.action {
            self.snapshot_graph_full();
            self.local.graph.retain_edges(|edge| {
                !matches!(
                    &edge.kind,
                    DependencyKind::ColumnDefaultOnSequence { column: edge_column }
                        if edge.dependent == alter.id && edge_column == column
                )
            });
            if let Some(default) = default {
                let matching_sequences = self
                    .local
                    .sequences
                    .iter()
                    .filter_map(|(id, overlay)| {
                        matches!(overlay, SequenceOverlay::Present(_)).then_some(id.clone())
                    })
                    .filter(|id| Self::expression_references_sequence(default, id))
                    .collect::<Vec<_>>();
                match matching_sequences.as_slice() {
                    [sequence] => self.local.graph.add_edge(DependencyEdge::new(
                        alter.id.clone(),
                        sequence.clone(),
                        DependencyKind::ColumnDefaultOnSequence {
                            column: column.clone(),
                        },
                    )),
                    [] if Self::expression_contains_nextval(default) => self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    ),
                    _ => self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    ),
                }
            }
        }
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
        if let AlterTableActionMutation::RenameColumn { from, to } = &alter.action {
            let mut all_affected = Vec::with_capacity(recursive_rename_descendants.len() + 1);
            all_affected.push(alter.id.clone());
            all_affected.extend(recursive_rename_descendants);
            self.rename_relations_column_metadata_batch(&all_affected, from, to);

            // Publication column lists are catalog identities, not merely
            // display text. PostgreSQL follows a renamed column in an
            // explicit publication list, so keep the modeled scope aligned.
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
                                    columns: Some(columns),
                                    ..
                                } = object
                                else {
                                    return None;
                                };
                                (self.resolve_relation_id(table_name) == alter.id
                                    && columns.iter().any(|column| column == from))
                                .then_some(index)
                            })
                            .collect::<Vec<_>>(),
                        _ => Vec::new(),
                    };
                    (!indexes.is_empty()).then(|| (name.clone(), indexes))
                })
                .collect();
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
                                columns: Some(columns),
                                ..
                            },
                        ) = objects.get_mut(index)
                        {
                            for column in columns {
                                if column == from {
                                    *column = to.clone();
                                }
                            }
                        }
                    }
                }
            }
        }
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
                    Err(result) => return result,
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
        if matches!(alter.action, AlterTableActionMutation::DropColumn { .. })
            && !drop_column_constraints.is_empty()
        {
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
                                if column == name || cascade_generated_columns.contains(column)
                        ))
                });
            }
        }
        if matches!(alter.action, AlterTableActionMutation::DropColumn { .. })
            && !drop_column_indexes.is_empty()
        {
            self.snapshot_graph_full();
            self.local.graph.retain_edges(|edge| {
                !(matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                    && drop_column_indexes.contains(&edge.dependent))
            });
        }
        match &alter.action {
            AlterTableActionMutation::DropColumn { name, .. } => {
                self.drop_not_null_constraint(&alter.id, name);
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
        MutationResult::Applied
    }
}
