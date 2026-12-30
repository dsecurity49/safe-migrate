//! Shared helper routines for relation state transitions.
//!
//! Includes backing-index adoption for `PRIMARY KEY`/`UNIQUE` constraints, inheritance column
//! merging, and expression type-inference checks when a column's type changes (`SET DATA TYPE`).

use super::*;

impl AnalysisState {
    /// Reject a declared type the server would refuse: a length or precision
    /// outside the server's range, a type no server can resolve, or a feature
    /// that postdates it. An unknown version or baseline taints instead.
    pub(in crate::_internal::analysis::state) fn check_declared_type(
        &mut self,
        declared: &str,
    ) -> Option<MutationResult> {
        let parsed = ParsedDataType::parse(declared, self.builtin_types());
        if !parsed.is_valid_declaration() {
            return Some(MutationResult::conflict(format!(
                "type '{declared}' is not a valid type declaration"
            )));
        }
        if !self.declared_type_resolves(declared) {
            let Some((schema, name, _)) = Self::parse_type_reference(declared) else {
                self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Statement);
                return None;
            };
            let id = ObjectId::new(schema.as_deref().unwrap_or_default(), &name);
            if schema
                .as_deref()
                .is_none_or(|schema| self.schema_absence_is_authoritative(schema))
                && self.baseline_covers_family_object(
                    &id,
                    crate::_internal::db::cache::CatalogFamily::Types,
                )
            {
                return Some(MutationResult::conflict(format!(
                    "type '{declared}' does not exist"
                )));
            }
            self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Statement);
            return None;
        }
        if parsed.needs_widened_numeric_scale() {
            match self.pg_version().num() {
                Some(version) if version < WIDENED_NUMERIC_SCALE_VERSION => {
                    return Some(MutationResult::conflict(format!(
                        "type '{declared}' requires PostgreSQL 15 or later, \
                             but the baseline reports {version}"
                    )));
                }
                Some(_) => {}
                None => {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Statement);
                }
            }
        }
        None
    }

    pub(crate) fn inherited_descendants(&self, root: &ObjectId) -> Vec<ObjectId> {
        let mut pending = vec![root.clone()];
        let mut visited = HashSet::from([root.clone()]);
        let mut descendants = Vec::new();
        while let Some(parent) = pending.pop() {
            for child in self.local.graph.inheritance_children_of(&parent) {
                if visited.insert(child.clone()) {
                    pending.push(child.clone());
                    descendants.push(child.clone());
                }
            }
        }
        descendants
    }

    /// Propagate a column rename through relation metadata, CHECK definitions,
    /// owned sequences, and graph payloads, snapshotting every touched object.
    pub(in crate::_internal::analysis::state) fn rename_relations_column_metadata_batch(
        &mut self,
        tables: &[ObjectId],
        from: &str,
        to: &str,
    ) {
        if tables.is_empty() {
            return;
        }
        let table_set: HashSet<ObjectId> = tables.iter().cloned().collect();

        // 1. Snapshot and mutate local relation metadata, reusing the action.
        let action = ColumnAction::Rename {
            from: from.to_string(),
            to: to.to_string(),
        };
        for table in tables {
            let needs_rename = matches!(
                self.local.relations.get(table),
                Some(RelationOverlay::Present(relation)) if relation.has_column(from)
            );
            self.snapshot_relation(table);
            if let Some(RelationOverlay::Present(relation)) = self.local.relations.get_mut(table) {
                relation.apply_column_action(&action);
            }
            if needs_rename && self.local.records_undo() {
                self.local.push_undo(
                    crate::_internal::analysis::transaction::StateChange::ColumnRename {
                        table_id: table.clone(),
                        old_name: from.to_string(),
                        new_name: to.to_string(),
                    },
                );
            }
        }

        // 2. Scan constraints once across all affected tables.
        let check_constraints_to_update: Vec<(ObjectId, String, String)> = self
            .local
            .constraints
            .iter()
            .filter(|((owner, _), constraint)| {
                table_set.contains(owner) && constraint.kind == ConstraintKind::Check
            })
            .filter_map(|((owner, name), constraint)| {
                constraint
                    .definition
                    .as_deref()
                    .map(|source| (owner.clone(), name.clone(), source.to_string()))
            })
            .collect();

        for (table, name, source) in check_constraints_to_update {
            self.snapshot_constraint(&table, &name);
            if let Some(constraint) = self.local.constraints.get_mut(&(table.clone(), name)) {
                constraint.definition =
                    crate::_internal::analysis::expr_visitor::ExprVisitor::rename_column_source(
                        &source,
                        &table.name,
                        from,
                        to,
                    );
            }
        }

        // 3. Identify owned sequences that belong to any of the tables for this column.
        let sequences: Vec<ObjectId> = self
            .local
            .graph
            .edges()
            .iter()
            .filter(|edge| {
                matches!(&edge.kind, DependencyKind::SequenceOwnedBy { column } if column == from)
                    && table_set.contains(&edge.referenced)
            })
            .map(|edge| edge.dependent.clone())
            .collect();

        for sequence in &sequences {
            self.snapshot_sequence(sequence);
            if let Some(SequenceOverlay::Present(state)) = self.local.sequences.get_mut(sequence)
                && let Some((_, column)) = &mut state.owned_by
            {
                *column = to.to_string();
            }
        }

        // 3b. Update trigger UPDATE OF and WHEN column metadata for renamed columns.
        let affected_triggers: Vec<ObjectId> = self
            .local
            .triggers
            .iter()
            .filter_map(|(trig_id, overlay)| {
                let crate::_internal::model::trigger::TriggerOverlay::Present(trig) = overlay
                else {
                    return None;
                };
                if table_set.contains(&trig.table_id)
                    && (trig.update_of_columns.iter().any(|c| c == from)
                        || trig.when_columns.iter().any(|c| c == from))
                {
                    Some(trig_id.clone())
                } else {
                    None
                }
            })
            .collect();
        for trig_id in &affected_triggers {
            self.snapshot_trigger(trig_id);
            if let Some(crate::_internal::model::trigger::TriggerOverlay::Present(trig)) =
                self.local.triggers.get_mut(trig_id)
            {
                for col in &mut trig.update_of_columns {
                    if col == from {
                        *col = to.to_string();
                    }
                }
                for col in &mut trig.when_columns {
                    if col == from {
                        *col = to.to_string();
                    }
                }
            }
        }

        // 4. Mutate graph payloads in a single pass and record the delta for rollback.
        if let Some(delta) = self
            .local
            .graph
            .rename_columns_for_relations_recorded(&table_set, from, to)
        {
            self.record_graph_delta(delta);
        }
    }

    pub(super) fn default_column_sequence_parameters(
        data_type: Option<&str>,
        persistence: &crate::_internal::model::relation::Persistence,
    ) -> SequenceParameters {
        let data_type = match data_type
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("smallint" | "smallserial" | "serial2") => "smallint",
            Some("integer" | "int" | "int4" | "serial" | "serial4") => "integer",
            _ => "bigint",
        };
        let max_value = match data_type {
            "smallint" => i16::MAX as i64,
            "integer" => i32::MAX as i64,
            _ => i64::MAX,
        };
        SequenceParameters {
            data_type: data_type.to_string(),
            max_value,
            persistence: Self::sequence_persistence(persistence),
            ..SequenceParameters::default()
        }
    }

    /// The backing index of a locally created primary key or unique constraint.
    ///
    /// Constraint syntax admits neither expressions nor predicates, so the
    /// shape is fully determined by the columns. `NULLS NOT DISTINCT` is not
    /// modeled on constraint syntax, so the server default is recorded.
    pub(super) fn constraint_index_dependency(
        columns: Vec<String>,
        is_unique: bool,
        without_overlaps: bool,
        is_deferrable: bool,
    ) -> DependencyKind {
        DependencyKind::IndexOnRelation {
            definition: IndexDefinition {
                method: Some(if without_overlaps { "gist" } else { "btree" }.to_string()),
                keys: index_keys(columns.clone()),
                included: index_keys(Vec::new()),
                expression_keys: 0,
                unique: is_unique,
                nulls_not_distinct: Some(false),
                predicate: IndexPredicate::None,
                unestablished: false,
                valid: true,
                ready: true,
                live: true,
            },
            dependency_columns: columns,
            dependency_columns_known: true,
            is_concurrent: false,
            is_immediate: !is_deferrable,
            eligibility_known: true,
        }
    }

    pub(super) fn sequence_persistence(
        persistence: &crate::_internal::model::relation::Persistence,
    ) -> SequencePersistence {
        match persistence {
            crate::_internal::model::relation::Persistence::Permanent => {
                SequencePersistence::Permanent
            }
            crate::_internal::model::relation::Persistence::Temporary => {
                SequencePersistence::Temporary
            }
            crate::_internal::model::relation::Persistence::Unlogged => {
                SequencePersistence::Unlogged
            }
        }
    }

    /// Parameters for the sequence backing an identity column.
    ///
    /// PostgreSQL folds the column type into the option list as a synthetic
    /// `AS` clause, so the column type drives the bounds and a written `AS`
    /// is a duplicate option.
    pub(super) fn identity_sequence_parameters(
        column_type: Option<&str>,
        persistence: &crate::_internal::model::relation::Persistence,
        options: Option<&crate::_internal::analysis::mutations::IdentitySequenceOptionsMutation>,
    ) -> Result<SequenceParameters, MutationResult> {
        let data_type = match column_type {
            Some(column_type) => {
                match crate::_internal::analysis::state::apply_sequence::sequence_type(column_type)
                {
                    Some((data_type, _, _)) => data_type,
                    None => {
                        return Err(MutationResult::conflict(
                            "identity column type must be smallint, integer, or bigint".to_string(),
                        ));
                    }
                }
            }
            None => "bigint",
        };
        if options.is_some_and(|options| options.data_type.is_some()) {
            return Err(MutationResult::conflict(
                "conflicting or redundant options: \"as\" specified more than once".to_string(),
            ));
        }
        let mut option_set = options.map_or_else(
            crate::_internal::analysis::state::apply_sequence::SequenceOptionSet::default,
            crate::_internal::analysis::state::apply_sequence::SequenceOptionSet::from_identity_options,
        );
        // The column type is the synthetic `AS`; a written one is a duplicate.
        option_set.as_type = None;
        let mut parameters =
            crate::_internal::analysis::state::apply_sequence::init_sequence_parameters(
                &SequenceParameters {
                    data_type: data_type.to_string(),
                    persistence: Self::sequence_persistence(persistence),
                    ..Default::default()
                },
                &option_set,
                true,
            )?;
        if let Some(persistence) = option_set.persistence() {
            parameters.persistence = persistence;
        }
        Ok(parameters)
    }

    pub(super) fn normalized_constraint_expression(definition: &str) -> String {
        let mut offset = 0usize;
        let mut normalized = String::new();
        for token in squawk_lexer::tokenize(definition) {
            let end = offset + token.len as usize;
            let text = &definition[offset..end];
            offset = end;
            if matches!(
                token.kind,
                squawk_lexer::TokenKind::Whitespace
                    | squawk_lexer::TokenKind::LineComment
                    | squawk_lexer::TokenKind::BlockComment { .. }
                    | squawk_lexer::TokenKind::Eof
            ) {
                continue;
            }
            let text = if matches!(token.kind, squawk_lexer::TokenKind::Ident) {
                text.to_ascii_lowercase()
            } else {
                text.to_string()
            };
            use std::fmt::Write;
            let _ = write!(normalized, "{:?}:{}:{};", token.kind, text.len(), text);
        }
        normalized
    }

    pub(super) fn relation_or_index_lookup(&self, id: &ObjectId) -> RelationLookup {
        if self.relation_is_present(id) || self.index_is_present(id) {
            RelationLookup::Present
        } else if matches!(self.local.relations.get(id), Some(RelationOverlay::Dropped)) {
            RelationLookup::Tombstone
        } else if self.baseline_covers_family_object(
            id,
            crate::_internal::db::cache::CatalogFamily::Relations,
        ) || self
            .baseline_covers_family_object(id, crate::_internal::db::cache::CatalogFamily::Indexes)
        {
            RelationLookup::AuthoritativelyAbsent
        } else {
            RelationLookup::Unknown
        }
    }

    pub(in crate::_internal::analysis::state) fn expr_ir_references_column(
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

    pub(in crate::_internal::analysis::state) fn collect_expr_ir_columns(
        ir: &crate::_internal::analysis::expr_ir::ExprIr,
        table_name: &str,
        out: &mut std::collections::BTreeSet<String>,
    ) {
        use crate::_internal::analysis::expr_ir::ExprIr;
        match ir {
            ExprIr::ColumnRef(c) => {
                out.insert(c.clone());
            }
            ExprIr::FunctionCall { name, args } if name == "<field>" => {
                if let [ExprIr::ColumnRef(tbl), ExprIr::Literal(col)] = args.as_slice()
                    && tbl == table_name
                {
                    out.insert(col.clone());
                }
            }
            ExprIr::FunctionCall { args, .. } => {
                for arg in args {
                    Self::collect_expr_ir_columns(arg, table_name, out);
                }
            }
            ExprIr::BinaryOp { left, right, .. } => {
                Self::collect_expr_ir_columns(left, table_name, out);
                Self::collect_expr_ir_columns(right, table_name, out);
            }
            ExprIr::Cast { expr, .. } | ExprIr::UnaryOp { expr, .. } => {
                Self::collect_expr_ir_columns(expr, table_name, out);
            }
            ExprIr::Literal(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => {}
        }
    }

    /// Infers the result type of an `ExprIr` after `altered_column` on `table_id` changes type to `new_ty`,
    /// returning `Err` with a conflict message if an operator or function call becomes invalid.
    pub(in crate::_internal::analysis::state) fn infer_expr_ir_type_after_set_type(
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

    /// Returns `true` if an argument of type `call_arg_ty` can implicitly coerce to a routine parameter of type `param_ty`.
    pub(in crate::_internal::analysis::state) fn arg_type_coerces_to_param(
        &self,
        call_arg_ty: &str,
        param_ty: &str,
    ) -> bool {
        if call_arg_ty == "unknown" {
            return true;
        }
        let call_canon = self.canonical_cast_type(call_arg_ty);
        let param_canon = self.canonical_cast_type(param_ty);
        if call_canon == param_canon {
            return true;
        }
        let call_base = self.unwrap_domain_to_base(call_canon.clone());
        let is_arr = call_base.ends_with("[]");
        let is_builtin_rng = matches!(
            call_base.as_str(),
            "int4range" | "int8range" | "numrange" | "tsrange" | "tstzrange" | "daterange"
        );
        let is_builtin_mrng = matches!(
            call_base.as_str(),
            "int4multirange"
                | "int8multirange"
                | "nummultirange"
                | "tsmultirange"
                | "tstzmultirange"
                | "datemultirange"
        );
        let custom_kind = self.resolve_type_reference(&call_base).and_then(|id| {
            match self.local.types.get(&id) {
                Some(crate::_internal::model::types::TypeOverlay::Present(st)) => Some(&st.kind),
                _ => None,
            }
        });
        match param_canon.as_str() {
            "any" | "\"any\"" | "anyelement" | "anycompatible" => return true,
            "anyarray" | "anycompatiblearray" => return is_arr,
            "anynonarray" | "anycompatiblenonarray" => return !is_arr,
            "anyenum" => {
                return matches!(
                    custom_kind,
                    Some(crate::_internal::model::types::TypeKind::Enum { .. })
                );
            }
            "anyrange" | "anycompatiblerange" => {
                return is_builtin_rng
                    || matches!(
                        custom_kind,
                        Some(crate::_internal::model::types::TypeKind::Range { .. })
                    );
            }
            "anymultirange" | "anycompatiblemultirange" => {
                return is_builtin_mrng
                    || matches!(
                        custom_kind,
                        Some(crate::_internal::model::types::TypeKind::Multirange { .. })
                    );
            }
            _ => {}
        }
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

    /// Returns `Some(true)` if `raw_ty` resolves to a built-in or custom range/multirange type
    /// (unwrapping domains), `Some(false)` if it is definitely another known type, or `None` if
    /// the type cannot be resolved from the current catalog/baseline.
    pub(in crate::_internal::analysis::state) fn type_is_range_or_multirange(
        &self,
        raw_ty: &str,
    ) -> Option<bool> {
        let canon = self.canonical_cast_type(raw_ty);
        let base = self.unwrap_domain_to_base(canon);
        let short = base
            .strip_prefix("pg_catalog.")
            .unwrap_or(&base)
            .split('(')
            .next()
            .unwrap_or(&base)
            .trim();
        if matches!(
            short,
            "int4range"
                | "int8range"
                | "numrange"
                | "tsrange"
                | "tstzrange"
                | "daterange"
                | "int4multirange"
                | "int8multirange"
                | "nummultirange"
                | "tsmultirange"
                | "tstzmultirange"
                | "datemultirange"
        ) {
            return Some(true);
        }
        if let Some(type_id) = self.resolve_type_reference(&base)
            && let Some(crate::_internal::model::types::TypeOverlay::Present(st)) =
                self.local.types.get(&type_id)
        {
            return Some(matches!(
                st.kind,
                crate::_internal::model::types::TypeKind::Range { .. }
                    | crate::_internal::model::types::TypeKind::Multirange { .. }
            ));
        }
        if base.ends_with("[]") || self.builtin_types().resolve(short).is_some() {
            return Some(false);
        }
        None
    }

    /// Returns `true` if `raw_ty` resolves to a modeled domain type in the current state.
    pub(in crate::_internal::analysis::state) fn type_is_domain(&self, raw_ty: &str) -> bool {
        let Some(type_id) = self.resolve_type_reference(raw_ty) else {
            return false;
        };
        matches!(
            self.local.types.get(&type_id),
            Some(crate::_internal::model::types::TypeOverlay::Present(st))
                if matches!(st.kind, crate::_internal::model::types::TypeKind::Domain { .. })
        )
    }

    /// Returns `true` if `fn_state` accepts `call_arg_types` by arity (including default parameters and `VARIADIC`)
    /// and implicit argument-type coercion.
    pub(in crate::_internal::analysis::state) fn routine_overload_accepts_arg_types(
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

    /// Validates that a `CHECK` constraint, generated column, index expression, or statistics expression
    /// referencing `column` remains type-valid after `ALTER COLUMN ... TYPE new_ty`.
    pub(in crate::_internal::analysis::state) fn validate_dependent_expr_ir_on_set_type(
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

    /// of the index to the constraint. PostgreSQL renames the index when an
    /// explicit constraint name differs, so keep the modeled index identity
    /// in sync with the catalog-visible name.
    pub(in crate::_internal::analysis::state) fn adopt_index_for_constraint(
        &mut self,
        index: &ObjectId,
        table: &ObjectId,
        constraint_name: &str,
    ) {
        let adopted = ObjectId::new(index.schema.clone(), constraint_name);
        if adopted == *index {
            return;
        }
        let Some(edge) = self
            .local
            .graph
            .edges()
            .iter()
            .find(|edge| {
                matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                    && edge.dependent == *index
                    && edge.referenced == *table
            })
            .cloned()
        else {
            return;
        };
        let DependencyKind::IndexOnRelation { .. } = edge.kind else {
            return;
        };
        self.snapshot_graph_full();
        self.local.graph.retain_edges(|existing| {
            !(matches!(existing.kind, DependencyKind::IndexOnRelation { .. })
                && existing.dependent == *index)
        });
        self.local.graph.add_edge(DependencyEdge::new(
            adopted.clone(),
            table.clone(),
            edge.kind,
        ));
        self.snapshot_relation(table);
        if let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(table) {
            if rel.replica_identity.as_deref()
                == Some(format!("USING INDEX {}", index.name).as_str())
            {
                rel.replica_identity = Some(format!("USING INDEX {}", adopted.name));
            }
            if rel.cluster_index.as_deref() == Some(index.name.as_str()) {
                rel.cluster_index = Some(adopted.name);
            }
        }
    }
}
