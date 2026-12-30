//! State transitions and catalog validation for DML statements (`INSERT`, `UPDATE`, `DELETE`, `MERGE`).
//!
//! Checks target relation updatability, column existence, generated/identity column write rules,
//! `VALUES`/`SELECT` arity, `ON CONFLICT` arbiter indexes/constraints, and marks tables non-empty
//! after successful inserts.

use super::{AnalysisState, MutationResult, ObjectLookup, RelationOverlay};
use crate::_internal::analysis::evidence::EvidenceCode;
use crate::_internal::analysis::facts::{
    DmlAssignmentFact, DmlConflictActionFact, DmlConflictTargetFact, DmlInsertSourceFact, DmlKind,
    DmlMergeActionFact, DmlOverridingKind, DmlTargetColumnFact, DmlValueExprFact,
    PublicationObjectFact, PublicationScope,
};
use crate::_internal::analysis::graph::DependencyKind;
use crate::_internal::analysis::mutations::DmlMutation;
use crate::_internal::analysis::transaction::StateChange;
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::constraint::ConstraintKind;
use crate::_internal::model::relation::{
    IdentityGeneration, Persistence, RelationKind, RelationState, RuleEnableMode, ViewUpdatability,
};
use crate::_internal::model::replication::PublicationOverlay;
use crate::_internal::model::trigger::TriggerOverlay;
use crate::_internal::model::types::{TypeKind, TypeOverlay};
use std::collections::{HashMap, HashSet};

impl AnalysisState {
    /// Rejects `INSERT` column lists that name the same whole column more than once
    /// (subfield/subscript assignments like `INSERT INTO t (c.a, c.b)` are allowed by PostgreSQL).
    fn check_duplicate_insert_targets(columns: &[DmlTargetColumnFact]) -> Option<MutationResult> {
        let mut seen_whole = HashSet::new();
        let mut seen_any = HashSet::new();
        for col in columns {
            if !col.has_sub_accessor {
                if !seen_any.insert(col.name.as_str()) || !seen_whole.insert(col.name.as_str()) {
                    return Some(MutationResult::conflict(format!(
                        "column \"{}\" specified more than once",
                        col.name
                    )));
                }
            } else if seen_whole.contains(col.name.as_str()) {
                return Some(MutationResult::conflict(format!(
                    "column \"{}\" specified more than once",
                    col.name
                )));
            } else {
                seen_any.insert(col.name.as_str());
            }
        }
        None
    }

    /// Validates `UPDATE SET` clauses for duplicate whole-column targets and multi-column `(a, b) = ROW(...)` arity mismatches.
    fn check_duplicate_and_arity_update_assignments(
        assignments: &[DmlAssignmentFact],
    ) -> Option<MutationResult> {
        let mut seen_whole = HashSet::new();
        let mut seen_any = HashSet::new();
        for assignment in assignments {
            if assignment.columns.len() > 1
                && let Some(arity) = assignment.value_arity
                && arity != assignment.columns.len()
            {
                return Some(MutationResult::conflict(
                    "number of columns does not match number of values".to_string(),
                ));
            }
            for col in &assignment.columns {
                if !col.has_sub_accessor {
                    if !seen_any.insert(col.name.as_str()) || !seen_whole.insert(col.name.as_str())
                    {
                        return Some(MutationResult::conflict(format!(
                            "multiple assignments to same column \"{}\"",
                            col.name
                        )));
                    }
                } else if seen_whole.contains(col.name.as_str()) {
                    return Some(MutationResult::conflict(format!(
                        "multiple assignments to same column \"{}\"",
                        col.name
                    )));
                } else {
                    seen_any.insert(col.name.as_str());
                }
            }
        }
        None
    }

    /// Checks that an `INSERT` with an explicit target column list supplies no more values per row than target columns.
    fn check_explicit_insert_arity(
        explicit_cols: &[DmlTargetColumnFact],
        source: &DmlInsertSourceFact,
    ) -> Option<MutationResult> {
        let expected = explicit_cols.len();
        match source {
            DmlInsertSourceFact::Values {
                row_widths,
                has_star_expansion: false,
                ..
            } => {
                for &w in row_widths {
                    if w > expected {
                        return Some(MutationResult::conflict(
                            "INSERT has more expressions than target columns".to_string(),
                        ));
                    }
                    if w < expected {
                        return Some(MutationResult::conflict(
                            "INSERT has more target columns than expressions".to_string(),
                        ));
                    }
                }
            }
            DmlInsertSourceFact::Select {
                projection_width: Some(w),
                ..
            } => {
                if *w > expected {
                    return Some(MutationResult::conflict(
                        "INSERT has more expressions than target columns".to_string(),
                    ));
                }
                if *w < expected {
                    return Some(MutationResult::conflict(
                        "INSERT has more target columns than expressions".to_string(),
                    ));
                }
            }
            _ => {}
        }
        None
    }

    /// Returns `true` if `table_id` has an enabled `BEFORE` or `INSTEAD OF` row-level trigger for `event_bit`
    /// that could fill in a `NOT NULL` column before PostgreSQL's row check runs.
    fn has_row_modifying_trigger_for(
        &self,
        table_id: &ObjectId,
        rel: &RelationState,
        is_insert: bool,
        is_update: bool,
    ) -> bool {
        if self.local.triggers.values().any(|ov| {
            matches!(
                ov,
                TriggerOverlay::Present(t)
                    if &t.table_id == table_id && t.can_modify_row_for(is_insert, is_update)
            )
        }) {
            return true;
        }
        !rel.triggers.is_empty()
            && !self
                .local
                .triggers
                .values()
                .any(|ov| matches!(ov, TriggerOverlay::Present(t) if &t.table_id == table_id))
    }

    /// Returns `true` if `view_id` has an `INSTEAD OF` trigger or `DO INSTEAD` rewrite rule for `dml_kind`,
    /// making an otherwise non-updatable view accept the DML statement.
    pub(super) fn has_view_dml_trigger(
        &self,
        table_id: &ObjectId,
        rel: &RelationState,
        dml_kind: DmlKind,
    ) -> bool {
        let is_insert = matches!(dml_kind, DmlKind::Insert | DmlKind::Merge);
        let is_update = matches!(dml_kind, DmlKind::Update | DmlKind::Merge);
        let is_delete = matches!(dml_kind, DmlKind::Delete | DmlKind::Merge);
        if self.local.triggers.values().any(|ov| {
            matches!(
                ov,
                TriggerOverlay::Present(t)
                    if &t.table_id == table_id
                        && t.can_intercept_view_dml(is_insert, is_update, is_delete)
            )
        }) {
            return true;
        }
        !rel.triggers.is_empty()
            && !self
                .local
                .triggers
                .values()
                .any(|ov| matches!(ov, TriggerOverlay::Present(t) if &t.table_id == table_id))
    }

    fn relation_exposes_system_column(rel: &RelationState, col_name: &str) -> bool {
        matches!(
            rel.kind,
            RelationKind::Table | RelationKind::MaterializedView | RelationKind::ForeignTable
        ) && matches!(
            col_name,
            "ctid" | "xmin" | "xmax" | "cmin" | "cmax" | "tableoid"
        )
    }

    /// Returns `true` if a column's type is a domain (or chain of domains) that declares a non-null `DEFAULT`.
    fn column_domain_has_default(&self, col: &crate::_internal::model::column::Column) -> bool {
        let type_id = col.type_id.clone().or_else(|| {
            col.data_type
                .as_deref()
                .and_then(|dt| self.resolve_type_reference(dt))
        });
        self.domain_id_has_non_null_default(type_id)
    }

    /// Returns `true` if the given type specification resolves to a domain (or chain of domains)
    /// that declares a non-NULL `DEFAULT`.
    pub(crate) fn domain_type_has_non_null_default(&self, raw_type: Option<&str>) -> bool {
        let type_id = raw_type.and_then(|dt| self.resolve_type_reference(dt));
        self.domain_id_has_non_null_default(type_id)
    }

    /// Returns `true` if the given type specification resolves to a domain (or chain of domains)
    /// carrying any CHECK constraint, which forces a full table rewrite on `ADD COLUMN`.
    pub(crate) fn domain_type_has_check_constraints(&self, raw_type: Option<&str>) -> bool {
        let Some(mut curr_id) = raw_type.and_then(|dt| self.resolve_type_reference(dt)) else {
            return false;
        };
        let mut visited = HashSet::new();
        while visited.insert(curr_id.clone()) {
            let Some(TypeOverlay::Present(ts)) = self.local.types.get(&curr_id) else {
                break;
            };
            let TypeKind::Domain {
                constraints,
                base_type_id,
                ..
            } = &ts.kind
            else {
                break;
            };
            if !constraints.is_empty() {
                return true;
            }
            let Some(next) = base_type_id.clone() else {
                break;
            };
            curr_id = next;
        }
        false
    }

    /// Returns `true` if the given type specification resolves to a domain (or chain of domains)
    /// declared `NOT NULL`.
    pub(crate) fn domain_type_is_not_null(&self, raw_type: Option<&str>) -> bool {
        let Some(mut curr_id) = raw_type.and_then(|dt| self.resolve_type_reference(dt)) else {
            return false;
        };
        let mut visited = HashSet::new();
        while visited.insert(curr_id.clone()) {
            let Some(TypeOverlay::Present(ts)) = self.local.types.get(&curr_id) else {
                break;
            };
            let TypeKind::Domain {
                not_null,
                base_type_id,
                ..
            } = &ts.kind
            else {
                break;
            };
            if *not_null {
                return true;
            }
            let Some(next) = base_type_id.clone() else {
                break;
            };
            curr_id = next;
        }
        false
    }

    fn domain_id_has_non_null_default(&self, type_id: Option<ObjectId>) -> bool {
        let Some(mut curr_id) = type_id else {
            return false;
        };
        let mut visited = HashSet::new();
        while visited.insert(curr_id.clone()) {
            let Some(TypeOverlay::Present(ts)) = self.local.types.get(&curr_id) else {
                break;
            };
            let TypeKind::Domain {
                default,
                base_type_id,
                ..
            } = &ts.kind
            else {
                break;
            };
            if let Some(def_expr) = default {
                fn expr_ir_is_null(e: &crate::_internal::analysis::expr_ir::ExprIr) -> bool {
                    match e {
                        crate::_internal::analysis::expr_ir::ExprIr::Literal(lit) => {
                            lit.trim().eq_ignore_ascii_case("null")
                        }
                        crate::_internal::analysis::expr_ir::ExprIr::Cast { expr, .. } => {
                            expr_ir_is_null(expr)
                        }
                        _ => false,
                    }
                }
                return !expr_ir_is_null(def_expr);
            }
            let Some(next) = base_type_id.clone() else {
                break;
            };
            curr_id = next;
        }
        false
    }

    /// Validates an `INSERT` (or `MERGE ... THEN INSERT`) against a known target table or view:
    /// checks target columns, `GENERATED ALWAYS` identity/stored column restrictions, and row value counts.
    #[allow(clippy::too_many_arguments)]
    fn validate_insert_against_relation(
        &self,
        target_id: &ObjectId,
        rel: &RelationState,
        explicit_target_columns: &Option<Vec<DmlTargetColumnFact>>,
        source: &DmlInsertSourceFact,
        overriding: Option<DmlOverridingKind>,
        has_row_trigger: bool,
    ) -> Option<MutationResult> {
        if !rel.columns_complete {
            return None;
        }
        if let Some(cols) = explicit_target_columns {
            for col in cols {
                if !rel.has_column(&col.name) {
                    return Some(MutationResult::conflict(format!(
                        "column \"{}\" of relation \"{}\" does not exist",
                        col.name, target_id
                    )));
                }
            }
        } else {
            let total_cols = rel.columns.len();
            match source {
                DmlInsertSourceFact::Values {
                    row_widths,
                    has_star_expansion: false,
                    ..
                } => {
                    if let Some(&first_w) = row_widths.first()
                        && row_widths.iter().any(|&w| w != first_w)
                    {
                        return Some(MutationResult::conflict(
                            "VALUES lists must all be the same length".to_string(),
                        ));
                    }
                    for &w in row_widths {
                        if w > total_cols {
                            return Some(MutationResult::conflict(
                                "INSERT has more expressions than target columns".to_string(),
                            ));
                        }
                    }
                }
                DmlInsertSourceFact::Select {
                    projection_width: Some(w),
                    ..
                } if *w > total_cols => {
                    return Some(MutationResult::conflict(
                        "INSERT has more expressions than target columns".to_string(),
                    ));
                }
                _ => {}
            }
        }

        let target_col_names: Vec<String> = match explicit_target_columns {
            Some(cols) => cols.iter().map(|c| c.name.clone()).collect(),
            None => match source {
                DmlInsertSourceFact::DefaultValues => Vec::new(),
                DmlInsertSourceFact::Values {
                    row_widths,
                    has_star_expansion: false,
                    ..
                } => {
                    let max_w = row_widths.iter().copied().max().unwrap_or(0);
                    rel.columns
                        .iter()
                        .take(max_w)
                        .map(|c| c.name.clone())
                        .collect()
                }
                DmlInsertSourceFact::Select {
                    projection_width: Some(w),
                    ..
                } => rel
                    .columns
                    .iter()
                    .take(*w)
                    .map(|c| c.name.clone())
                    .collect(),
                _ => rel.columns.iter().map(|c| c.name.clone()).collect(),
            },
        };

        let value_rows: Vec<&[DmlValueExprFact]> = match source {
            DmlInsertSourceFact::Values {
                rows,
                has_star_expansion: false,
                ..
            } => rows.iter().map(Vec::as_slice).collect(),
            DmlInsertSourceFact::Select {
                first_row_values: Some(row),
                ..
            } => vec![row.as_slice()],
            _ => Vec::new(),
        };

        for (idx, col_name) in target_col_names.iter().enumerate() {
            let is_generated = rel.generated_columns.contains_key(col_name)
                || rel
                    .columns
                    .iter()
                    .find(|c| &c.name == col_name)
                    .is_some_and(|c| c.generated == Some(true));
            if is_generated {
                let any_non_default = if value_rows.is_empty() {
                    !matches!(source, DmlInsertSourceFact::DefaultValues)
                } else {
                    value_rows.iter().any(|row| {
                        row.get(idx)
                            .is_some_and(|v| *v != DmlValueExprFact::Default)
                    })
                };
                if any_non_default {
                    return Some(MutationResult::conflict(format!(
                        "cannot insert a non-DEFAULT value into column \"{col_name}\""
                    )));
                }
            }
            if rel.identity_columns.get(col_name) == Some(&IdentityGeneration::Always)
                && overriding.is_none()
            {
                let any_non_default = if value_rows.is_empty() {
                    !matches!(source, DmlInsertSourceFact::DefaultValues)
                } else {
                    value_rows.iter().any(|row| {
                        row.get(idx)
                            .is_some_and(|v| *v != DmlValueExprFact::Default)
                    })
                };
                if any_non_default {
                    return Some(MutationResult::conflict(format!(
                        "cannot insert a non-DEFAULT value into column \"{col_name}\""
                    )));
                }
            }
            let discarded_by_overriding_user = overriding == Some(DmlOverridingKind::UserValue)
                && rel.identity_columns.contains_key(col_name);
            if !self.local.prepare_validation_only
                && !has_row_trigger
                && !discarded_by_overriding_user
                && rel.kind == RelationKind::Table
                && let Some(col_meta) = rel.columns.iter().find(|c| &c.name == col_name)
                && !col_meta.is_nullable
                && value_rows
                    .iter()
                    .any(|row| row.get(idx) == Some(&DmlValueExprFact::ExplicitNull))
            {
                return Some(MutationResult::conflict(format!(
                    "null value in column \"{col_name}\" of relation \"{target_id}\" violates not-null constraint"
                )));
            }
            if !self.local.tx_added_enum_values.is_empty()
                && let Some(col_meta) = rel.columns.iter().find(|c| &c.name == col_name)
            {
                for row in &value_rows {
                    if let Some(DmlValueExprFact::StringLiteral(lit)) = row.get(idx)
                        && let Some(conflict) = self.check_tx_added_enum_literal(
                            col_meta.type_id.as_ref(),
                            col_meta.data_type.as_deref(),
                            lit,
                        )
                    {
                        return Some(conflict);
                    }
                }
            }
        }

        let source_may_produce_rows = match source {
            DmlInsertSourceFact::DefaultValues | DmlInsertSourceFact::Values { .. } => true,
            DmlInsertSourceFact::Select {
                definitely_empty, ..
            } => !*definitely_empty,
            DmlInsertSourceFact::Other => false,
        };
        if !self.local.prepare_validation_only
            && !has_row_trigger
            && rel.kind == RelationKind::Table
            && source_may_produce_rows
        {
            for col in &rel.columns {
                if !target_col_names.contains(&col.name)
                    && !col.is_nullable
                    && col.default.is_none()
                    && col.default_expr_text.is_none()
                    && !rel.identity_columns.contains_key(&col.name)
                    && !rel.generated_columns.contains_key(&col.name)
                    && col.generated != Some(true)
                    && !self.column_domain_has_default(col)
                {
                    return Some(MutationResult::conflict(format!(
                        "null value in column \"{}\" of relation \"{}\" violates not-null constraint",
                        col.name, target_id
                    )));
                }
            }
        }

        None
    }

    /// Validates `UPDATE SET` (or `DO UPDATE SET` / `MERGE ... THEN UPDATE`) column assignments,
    /// rejecting duplicate target columns, missing columns, and writes to `GENERATED ALWAYS` columns.
    fn validate_update_assignments_against_relation(
        &self,
        target_id: &ObjectId,
        rel: &RelationState,
        assignments: &[DmlAssignmentFact],
        where_is_const_false: bool,
        has_row_trigger: bool,
    ) -> Option<MutationResult> {
        if !rel.columns_complete {
            return None;
        }
        for assignment in assignments {
            for (idx, col) in assignment.columns.iter().enumerate() {
                let Some(col_meta) = rel.columns.iter().find(|c| c.name == col.name) else {
                    return Some(MutationResult::conflict(format!(
                        "column \"{}\" of relation \"{}\" does not exist",
                        col.name, target_id
                    )));
                };
                if col.has_sub_accessor {
                    continue;
                }
                let val = assignment.values.get(idx);
                let is_generated = rel.generated_columns.contains_key(&col.name)
                    || col_meta.generated == Some(true);
                if is_generated && val != Some(&DmlValueExprFact::Default) {
                    return Some(MutationResult::conflict(format!(
                        "column \"{}\" can only be updated to DEFAULT",
                        col.name
                    )));
                }
                if rel.identity_columns.get(&col.name) == Some(&IdentityGeneration::Always)
                    && val != Some(&DmlValueExprFact::Default)
                {
                    return Some(MutationResult::conflict(format!(
                        "column \"{}\" can only be updated to DEFAULT",
                        col.name
                    )));
                }
                if !self.local.prepare_validation_only
                    && !has_row_trigger
                    && !where_is_const_false
                    && rel.kind == RelationKind::Table
                    && !col_meta.is_nullable
                    && val == Some(&DmlValueExprFact::ExplicitNull)
                {
                    return Some(MutationResult::conflict(format!(
                        "null value in column \"{}\" of relation \"{}\" violates not-null constraint",
                        col.name, target_id
                    )));
                }
                if let Some(DmlValueExprFact::StringLiteral(lit)) = val
                    && let Some(conflict) = self.check_tx_added_enum_literal(
                        col_meta.type_id.as_ref(),
                        col_meta.data_type.as_deref(),
                        lit,
                    )
                {
                    return Some(conflict);
                }
            }
        }
        None
    }

    /// Validates an `INSERT ... ON CONFLICT` clause: rejects views and tables with `INSTEAD` rules,
    /// verifies `ON CONSTRAINT` names or unique index inference targets, and checks `DO UPDATE` assignments.
    fn validate_on_conflict_against_relation(
        &mut self,
        target_id: &ObjectId,
        rel: &RelationState,
        on_conflict: &crate::_internal::analysis::facts::DmlOnConflictFact,
        has_row_trigger: bool,
    ) -> Option<MutationResult> {
        let has_enabled_rule = rel
            .rules
            .values()
            .any(|mode| matches!(mode, RuleEnableMode::Origin | RuleEnableMode::Always));
        if has_enabled_rule {
            return Some(MutationResult::conflict(format!(
                "INSERT with ON CONFLICT clause cannot be used with relation \"{target_id}\" that has rules"
            )));
        }
        if rel.kind == RelationKind::View {
            if has_row_trigger || matches!(rel.view_updatability, ViewUpdatability::NotUpdatable(_))
            {
                return Some(MutationResult::conflict(format!(
                    "INSERT with ON CONFLICT clause is not supported on view \"{target_id}\""
                )));
            }
            // Auto-updatable views rewrite ON CONFLICT against their underlying base table.
            self.taint(
                EvidenceCode::UnmodeledState,
                crate::_internal::analysis::state::EvidenceScope::Statement,
            );
            return None;
        }
        match &on_conflict.target {
            DmlConflictTargetFact::None => {
                if matches!(on_conflict.action, DmlConflictActionFact::DoUpdate { .. }) {
                    return Some(MutationResult::conflict(
                        "ON CONFLICT DO UPDATE requires inference specification or constraint name"
                            .to_string(),
                    ));
                }
            }
            DmlConflictTargetFact::OnConstraint(cname) => {
                let Some(constraint) = self
                    .local
                    .constraints
                    .get(&(target_id.clone(), cname.clone()))
                else {
                    if rel.columns_complete {
                        return Some(MutationResult::conflict(format!(
                            "constraint \"{cname}\" for table \"{target_id}\" does not exist"
                        )));
                    }
                    return None;
                };
                match constraint.kind {
                    ConstraintKind::PrimaryKey
                    | ConstraintKind::Unique
                    | ConstraintKind::Exclusion => {}
                    ConstraintKind::Check
                    | ConstraintKind::ForeignKey
                    | ConstraintKind::NotNull => {
                        return Some(MutationResult::conflict(format!(
                            "constraint \"{cname}\" in ON CONFLICT clause has no associated index"
                        )));
                    }
                }
                if constraint.kind == ConstraintKind::Exclusion
                    && matches!(on_conflict.action, DmlConflictActionFact::DoUpdate { .. })
                {
                    return Some(MutationResult::conflict(
                        "ON CONFLICT DO UPDATE not supported with exclusion constraints"
                            .to_string(),
                    ));
                }
                let backing_idx_id = constraint
                    .backing_index
                    .clone()
                    .unwrap_or_else(|| ObjectId::new(&target_id.schema, cname));
                let is_deferrable = self.local.graph.edges().iter().any(|edge| {
                    edge.dependent == backing_idx_id
                        && edge.referenced == *target_id
                        && matches!(
                            edge.kind,
                            DependencyKind::IndexOnRelation {
                                is_immediate: false,
                                ..
                            }
                        )
                });
                if is_deferrable {
                    return Some(MutationResult::conflict(
                        "ON CONFLICT does not support deferrable unique constraints/exclusion constraints as arbiters"
                            .to_string(),
                    ));
                }
            }
            DmlConflictTargetFact::OnIndex {
                columns,
                has_expression_items,
                has_where_predicate,
            } => {
                if rel.columns_complete {
                    for col in columns {
                        if !rel.has_column(col) {
                            return Some(MutationResult::conflict(format!(
                                "column \"{col}\" of relation \"{target_id}\" does not exist"
                            )));
                        }
                    }
                }
                if rel.columns_complete && (*has_expression_items || !columns.is_empty()) {
                    let mut candidate_tables = vec![target_id.clone()];
                    let mut curr = target_id.clone();
                    let mut seen_ancestors = HashSet::from([curr.clone()]);
                    while let Some(parent) = self
                        .local
                        .graph
                        .edges()
                        .iter()
                        .find(|e| {
                            e.dependent == curr && matches!(e.kind, DependencyKind::PartitionOf)
                        })
                        .map(|e| e.referenced.clone())
                    {
                        if !seen_ancestors.insert(parent.clone()) {
                            break;
                        }
                        candidate_tables.push(parent.clone());
                        curr = parent;
                    }

                    if *has_expression_items {
                        let mut has_unestablished = false;
                        let mut has_matching_expr_index = false;
                        for edge in self.local.graph.edges() {
                            if !candidate_tables.contains(&edge.referenced) {
                                continue;
                            }
                            if let DependencyKind::IndexOnRelation { definition, .. } = &edge.kind {
                                if definition.unestablished {
                                    has_unestablished = true;
                                    continue;
                                }
                                if definition.is_usable()
                                    && definition.unique
                                    && definition.has_expression_keys()
                                    && !definition
                                        .method
                                        .as_deref()
                                        .is_some_and(|m| !m.eq_ignore_ascii_case("btree"))
                                    && (!definition.has_predicate() || *has_where_predicate)
                                {
                                    has_matching_expr_index = true;
                                }
                            }
                        }
                        if !has_unestablished && !has_matching_expr_index {
                            return Some(MutationResult::conflict(
                                "there is no unique or exclusion constraint matching the ON CONFLICT specification"
                                    .to_string(),
                            ));
                        }
                        self.taint(
                            EvidenceCode::UnmodeledState,
                            super::EvidenceScope::Statement,
                        );
                    } else {
                        let target_set: HashSet<&str> =
                            columns.iter().map(String::as_str).collect();
                        let mut has_unestablished = false;
                        let mut matching_indexes = Vec::new();
                        for edge in self.local.graph.edges() {
                            if !candidate_tables.contains(&edge.referenced) {
                                continue;
                            }
                            if let DependencyKind::IndexOnRelation {
                                definition,
                                is_immediate,
                                ..
                            } = &edge.kind
                            {
                                if definition.unestablished {
                                    has_unestablished = true;
                                    continue;
                                }
                                if !definition.is_usable()
                                    || !definition.unique
                                    || definition.has_expression_keys()
                                    || definition
                                        .method
                                        .as_deref()
                                        .is_some_and(|m| !m.eq_ignore_ascii_case("btree"))
                                {
                                    continue;
                                }
                                let key_names = definition.key_column_names();
                                let key_set: HashSet<&str> =
                                    key_names.iter().map(String::as_str).collect();
                                if key_set == target_set {
                                    matching_indexes
                                        .push((definition.has_predicate(), *is_immediate));
                                }
                            }
                        }
                        if !has_unestablished {
                            if matching_indexes.is_empty() {
                                return Some(MutationResult::conflict(
                                    "there is no unique or exclusion constraint matching the ON CONFLICT specification"
                                        .to_string(),
                                ));
                            }
                            let predicate_compatible: Vec<(bool, bool)> = matching_indexes
                                .into_iter()
                                .filter(|(is_partial, _)| !*is_partial || *has_where_predicate)
                                .collect();
                            if predicate_compatible.is_empty() {
                                return Some(MutationResult::conflict(
                                    "there is no unique or exclusion constraint matching the ON CONFLICT specification"
                                        .to_string(),
                                ));
                            }
                            if predicate_compatible.iter().all(|(_, imm)| !*imm) {
                                return Some(MutationResult::conflict(
                                    "ON CONFLICT does not support deferrable unique constraints/exclusion constraints as arbiters"
                                        .to_string(),
                                ));
                            }
                            // Partial index predicate implication is not proved statically.
                            if *has_where_predicate
                                && predicate_compatible
                                    .iter()
                                    .all(|(is_partial, _)| *is_partial)
                            {
                                self.taint(
                                    EvidenceCode::UnmodeledState,
                                    super::EvidenceScope::Statement,
                                );
                            }
                        }
                    }
                }
            }
        }

        if let DmlConflictActionFact::DoUpdate {
            assignments,
            where_is_const_false,
            ..
        } = &on_conflict.action
            && let Some(conflict) = self.validate_update_assignments_against_relation(
                target_id,
                rel,
                assignments,
                *where_is_const_false,
                has_row_trigger,
            )
        {
            return Some(conflict);
        }
        None
    }

    /// Returns `true` if `table_id` is included in any active logical replication publication that publishes `op` (`"update"` or `"delete"`).
    fn relation_is_published_for_operation(&self, table_id: &ObjectId, op: &str) -> bool {
        for overlay in self.local.publications.values() {
            let PublicationOverlay::Present(pub_state) = overlay else {
                continue;
            };
            let publishes_op = pub_state
                .params
                .iter()
                .find(|attr| attr.name == "publish")
                .map(|attr| {
                    attr.value
                        .as_deref()
                        .unwrap_or("")
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case(op))
                })
                .unwrap_or(true);
            if !publishes_op {
                continue;
            }
            let current_schema = self.creation_schema().unwrap_or("public");
            let covers_table = match &pub_state.scope {
                PublicationScope::AllTables { except } => !except.iter().any(|e| {
                    crate::_internal::rules::replication::except_entry_matches_table(
                        e,
                        table_id,
                        current_schema,
                    )
                }),
                PublicationScope::Explicit(objects) => objects.iter().any(|obj| match obj {
                    PublicationObjectFact::Table { name, .. } => {
                        &self.resolve_relation_id(name) == table_id
                    }
                    PublicationObjectFact::SchemaTables { schema, .. } => {
                        schema.as_str() == table_id.schema.as_str()
                    }
                    PublicationObjectFact::CurrentSchemaShorthand
                    | PublicationObjectFact::Unknown => false,
                }),
            };
            if covers_table {
                return true;
            }
        }
        false
    }

    /// Returns `true` if `rel` has a valid replica identity (`FULL`, `USING INDEX`, or `DEFAULT` with a primary key) for published `UPDATE`/`DELETE`.
    fn relation_has_valid_replica_identity(
        &self,
        table_id: &ObjectId,
        rel: &RelationState,
    ) -> bool {
        match rel.replica_identity.as_deref() {
            Some("f") | Some("i") | Some("FULL") => true,
            Some(s) if s.starts_with("USING INDEX ") => true,
            Some("n") | Some("NOTHING") => false,
            None | Some("d") | Some("DEFAULT") => self
                .local
                .constraints
                .iter()
                .any(|((tid, _), c)| tid == table_id && c.kind == ConstraintKind::PrimaryKey),
            Some(_) => false,
        }
    }

    /// Verifies that a published table has a valid replica identity before executing an `UPDATE`, `DELETE`, or `MERGE`.
    fn check_replica_identity_for_dml(
        &self,
        target_id: &ObjectId,
        rel: &RelationState,
        performs_update: bool,
        performs_delete: bool,
    ) -> Option<MutationResult> {
        if rel.kind != RelationKind::Table
            || rel.partition_type.is_some()
            || rel.persistence != Persistence::Permanent
        {
            return None;
        }
        if self.relation_has_valid_replica_identity(target_id, rel) {
            return None;
        }
        if performs_update && self.relation_is_published_for_operation(target_id, "update") {
            return Some(MutationResult::conflict(format!(
                "cannot update table \"{target_id}\" because it does not have a replica identity and publishes updates"
            )));
        }
        if performs_delete && self.relation_is_published_for_operation(target_id, "delete") {
            return Some(MutationResult::conflict(format!(
                "cannot delete from table \"{target_id}\" because it does not have a replica identity and publishes deletes"
            )));
        }
        None
    }

    /// Extracts the unqualified column name from a simple column reference or `<field>` access
    /// (`tbl.col`) in an [`ExprIr`].
    fn expr_column_name(expr: &crate::_internal::analysis::expr_ir::ExprIr) -> Option<&str> {
        use crate::_internal::analysis::expr_ir::ExprIr;
        match expr {
            ExprIr::ColumnRef(col) => Some(col.as_str()),
            ExprIr::FunctionCall { name, args } if name == "<field>" => {
                if let [ExprIr::ColumnRef(_), ExprIr::Literal(col)] = args.as_slice() {
                    Some(col.as_str())
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Checks a value expression (literal, cast, `<tuple>`, or `<array>`) against an enum
    /// column for uncommitted enum values added in the current transaction.
    fn check_tx_added_enum_expr_against_column(
        &self,
        col_meta: &crate::_internal::model::column::Column,
        val_expr: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> Option<MutationResult> {
        use crate::_internal::analysis::expr_ir::ExprIr;
        match val_expr {
            ExprIr::Literal(_) | ExprIr::Cast { .. } => self.check_tx_added_enum_default_expr(
                col_meta.type_id.as_ref(),
                col_meta.data_type.as_deref(),
                val_expr,
            ),
            ExprIr::FunctionCall { name, args }
                if matches!(name.as_str(), "<tuple>" | "<array>")
                    || name.eq_ignore_ascii_case("any")
                    || name.eq_ignore_ascii_case("all") =>
            {
                for arg in args {
                    if let Some(conflict) =
                        self.check_tx_added_enum_expr_against_column(col_meta, arg)
                    {
                        return Some(conflict);
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Recursively walks a DML `WHERE` [`ExprIr`] to catch same-transaction uses of newly
    /// added enum values via explicit casts (`'refunded'::core.order_status`) or comparisons
    /// against enum-typed columns of `rel` (`status = 'refunded'`, `status IN ('refunded')`).
    fn check_tx_added_enum_in_expr(
        &self,
        rel: &RelationState,
        expr: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> Option<MutationResult> {
        use crate::_internal::analysis::expr_ir::ExprIr;
        match expr {
            ExprIr::Cast {
                expr: inner,
                target_type,
            } => {
                if let Some(conflict) =
                    self.check_tx_added_enum_default_expr(None, Some(target_type.as_str()), inner)
                {
                    return Some(conflict);
                }
                self.check_tx_added_enum_in_expr(rel, inner)
            }
            ExprIr::BinaryOp { left, right, .. } => {
                if let Some(col_name) = Self::expr_column_name(left)
                    && let Some(col_meta) = rel.get_column(col_name)
                    && let Some(conflict) =
                        self.check_tx_added_enum_expr_against_column(col_meta, right)
                {
                    return Some(conflict);
                }
                if let Some(col_name) = Self::expr_column_name(right)
                    && let Some(col_meta) = rel.get_column(col_name)
                    && let Some(conflict) =
                        self.check_tx_added_enum_expr_against_column(col_meta, left)
                {
                    return Some(conflict);
                }
                self.check_tx_added_enum_in_expr(rel, left)
                    .or_else(|| self.check_tx_added_enum_in_expr(rel, right))
            }
            ExprIr::FunctionCall { name, args } => {
                if matches!(name.as_str(), "<between>" | "<between_symmetric>")
                    && args.len() == 3
                    && let Some(col_name) = Self::expr_column_name(&args[0])
                    && let Some(col_meta) = rel.get_column(col_name)
                {
                    if let Some(conflict) =
                        self.check_tx_added_enum_expr_against_column(col_meta, &args[1])
                    {
                        return Some(conflict);
                    }
                    if let Some(conflict) =
                        self.check_tx_added_enum_expr_against_column(col_meta, &args[2])
                    {
                        return Some(conflict);
                    }
                }
                for arg in args {
                    if let Some(conflict) = self.check_tx_added_enum_in_expr(rel, arg) {
                        return Some(conflict);
                    }
                }
                None
            }
            ExprIr::UnaryOp { expr: inner, .. } => self.check_tx_added_enum_in_expr(rel, inner),
            ExprIr::Literal(_) | ExprIr::ColumnRef(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => {
                None
            }
        }
    }

    /// Validates and applies an `INSERT`, `UPDATE`, `DELETE`, or `MERGE` statement (including
    /// data-modifying CTEs) and updates table row-presence state (`known_empty`).
    pub(super) fn apply_dml(&mut self, dml: &DmlMutation) -> MutationResult {
        if dml.kind == DmlKind::Merge
            && let Some(version) = self.pg_version().num()
            && version < 150_000
        {
            return MutationResult::conflict(format!(
                "MERGE requires PostgreSQL 15 or later, but the baseline reports {version}"
            ));
        }
        if dml.kind == DmlKind::Merge
            && dml.has_returning
            && let Some(version) = self.pg_version().num()
            && version < 170_000
        {
            return MutationResult::conflict(format!(
                "MERGE ... RETURNING requires PostgreSQL 17 or later, but the baseline reports {version}"
            ));
        }
        if dml.kind == DmlKind::Merge
            && dml.has_merge_not_matched_by_source
            && let Some(version) = self.pg_version().num()
            && version < 170_000
        {
            return MutationResult::conflict(format!(
                "MERGE ... WHEN NOT MATCHED BY SOURCE requires PostgreSQL 17 or later, but the baseline reports {version}"
            ));
        }
        if let Some(cols) = &dml.explicit_target_columns
            && let Some(conflict) = Self::check_duplicate_insert_targets(cols)
        {
            return conflict;
        }
        if let Some(cols) = &dml.explicit_target_columns
            && let Some(source) = &dml.insert_source
            && let Some(conflict) = Self::check_explicit_insert_arity(cols, source)
        {
            return conflict;
        }
        if let Some(conflict) = Self::check_duplicate_and_arity_update_assignments(&dml.assignments)
        {
            return conflict;
        }
        if let Some(on_conflict) = &dml.on_conflict {
            if matches!(on_conflict.action, DmlConflictActionFact::DoUpdate { .. })
                && matches!(on_conflict.target, DmlConflictTargetFact::None)
            {
                return MutationResult::conflict(
                    "ON CONFLICT DO UPDATE requires inference specification or constraint name"
                        .to_string(),
                );
            }
            if let DmlConflictActionFact::DoUpdate { assignments, .. } = &on_conflict.action
                && let Some(conflict) =
                    Self::check_duplicate_and_arity_update_assignments(assignments)
            {
                return conflict;
            }
        }
        for action in &dml.merge_actions {
            match action {
                DmlMergeActionFact::Update { assignments } => {
                    if let Some(conflict) =
                        Self::check_duplicate_and_arity_update_assignments(assignments)
                    {
                        return conflict;
                    }
                }
                DmlMergeActionFact::Insert {
                    explicit_target_columns,
                    source,
                    ..
                } => {
                    if let Some(cols) = explicit_target_columns {
                        if let Some(conflict) = Self::check_duplicate_insert_targets(cols) {
                            return conflict;
                        }
                        if let Some(conflict) = Self::check_explicit_insert_arity(cols, source) {
                            return conflict;
                        }
                    }
                }
                DmlMergeActionFact::Delete | DmlMergeActionFact::DoNothing => {}
            }
        }

        match self.relation_lookup(&dml.target_id, |_| true) {
            ObjectLookup::Present => {}
            ObjectLookup::WrongKind => {
                if self.sequence_is_present(&dml.target_id) {
                    return MutationResult::conflict(format!(
                        "cannot change sequence \"{}\"",
                        dml.target_id
                    ));
                }
                return MutationResult::conflict(format!(
                    "object \"{}\" cannot be modified by DML",
                    dml.target_id
                ));
            }
            ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                return MutationResult::conflict(format!(
                    "relation \"{}\" does not exist",
                    dml.target_id
                ));
            }
            ObjectLookup::Unknown => {
                self.record_dml_activity(&dml.target_id, dml.target_id.schema == "pg_temp");
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }

        let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&dml.target_id).cloned()
        else {
            self.record_dml_activity(&dml.target_id, dml.target_id.schema == "pg_temp");
            return self.unresolved(EvidenceCode::UnknownObjectState);
        };

        match rel.kind {
            RelationKind::MaterializedView => {
                return MutationResult::conflict(format!(
                    "cannot change materialized view \"{}\"",
                    dml.target_id
                ));
            }
            RelationKind::View => {
                let has_enabled_rule = rel
                    .rules
                    .values()
                    .any(|mode| matches!(mode, RuleEnableMode::Origin | RuleEnableMode::Always));
                if dml.kind == DmlKind::Merge && has_enabled_rule {
                    return MutationResult::conflict(format!(
                        "cannot execute MERGE on relation \"{}\" because it has rules",
                        dml.target_id
                    ));
                }
                if let ViewUpdatability::NotUpdatable(reason) = &rel.view_updatability {
                    if dml.kind == DmlKind::Merge {
                        for action in &dml.merge_actions {
                            let required_kind = match action {
                                DmlMergeActionFact::Insert { .. } => {
                                    Some((DmlKind::Insert, "insert into"))
                                }
                                DmlMergeActionFact::Update { .. } => {
                                    Some((DmlKind::Update, "update"))
                                }
                                DmlMergeActionFact::Delete => {
                                    Some((DmlKind::Delete, "delete from"))
                                }
                                DmlMergeActionFact::DoNothing => None,
                            };
                            if let Some((action_kind, verb)) = required_kind
                                && !self.has_view_dml_trigger(&dml.target_id, &rel, action_kind)
                            {
                                return MutationResult::conflict(format!(
                                    "cannot {verb} view \"{}\" ({reason:?})",
                                    dml.target_id
                                ));
                            }
                        }
                    } else {
                        let has_trigger = self.has_view_dml_trigger(&dml.target_id, &rel, dml.kind);
                        if !has_trigger && !has_enabled_rule {
                            let verb = match dml.kind {
                                DmlKind::Insert => "insert into",
                                DmlKind::Update => "update",
                                DmlKind::Delete => "delete from",
                                DmlKind::Merge => "merge into",
                            };
                            return MutationResult::conflict(format!(
                                "cannot {verb} view \"{}\" ({reason:?})",
                                dml.target_id
                            ));
                        }
                    }
                }
            }
            RelationKind::Table | RelationKind::ForeignTable => {}
        }

        if dml.only && rel.partition_type.is_some() {
            return MutationResult::conflict(format!(
                "cannot specify ONLY on partitioned table \"{}\"",
                dml.target_id
            ));
        }

        let has_insert_trigger =
            self.has_row_modifying_trigger_for(&dml.target_id, &rel, true, false);
        let has_update_trigger =
            self.has_row_modifying_trigger_for(&dml.target_id, &rel, false, true);

        match dml.kind {
            DmlKind::Insert => {
                if let Some(source) = &dml.insert_source
                    && let Some(conflict) = self.validate_insert_against_relation(
                        &dml.target_id,
                        &rel,
                        &dml.explicit_target_columns,
                        source,
                        dml.overriding,
                        has_insert_trigger,
                    )
                {
                    return conflict;
                }
                if let Some(on_conflict) = &dml.on_conflict
                    && let Some(conflict) = self.validate_on_conflict_against_relation(
                        &dml.target_id,
                        &rel,
                        on_conflict,
                        has_update_trigger,
                    )
                {
                    return conflict;
                }
            }
            DmlKind::Update => {
                if let Some(conflict) = self.validate_update_assignments_against_relation(
                    &dml.target_id,
                    &rel,
                    &dml.assignments,
                    dml.where_is_const_false,
                    has_update_trigger,
                ) {
                    return conflict;
                }
            }
            DmlKind::Delete => {}
            DmlKind::Merge => {
                for action in &dml.merge_actions {
                    match action {
                        DmlMergeActionFact::Update { assignments } => {
                            if let Some(conflict) = self
                                .validate_update_assignments_against_relation(
                                    &dml.target_id,
                                    &rel,
                                    assignments,
                                    false,
                                    has_update_trigger,
                                )
                            {
                                return conflict;
                            }
                        }
                        DmlMergeActionFact::Insert {
                            explicit_target_columns,
                            source,
                            overriding,
                        } => {
                            if let Some(conflict) = self.validate_insert_against_relation(
                                &dml.target_id,
                                &rel,
                                explicit_target_columns,
                                source,
                                *overriding,
                                has_insert_trigger,
                            ) {
                                return conflict;
                            }
                        }
                        DmlMergeActionFact::Delete | DmlMergeActionFact::DoNothing => {}
                    }
                }
            }
        }

        if !self.local.tx_added_enum_values.is_empty() {
            if let Some(where_ir) = &dml.where_expr_ir
                && let Some(conflict) = self.check_tx_added_enum_in_expr(&rel, where_ir)
            {
                return conflict;
            }
            if let Some(DmlInsertSourceFact::Select {
                source_relations,
                where_expr_ir: Some(where_ir),
                ..
            }) = &dml.insert_source
            {
                if source_relations.is_empty() {
                    if let Some(conflict) = self.check_tx_added_enum_in_expr(&rel, where_ir) {
                        return conflict;
                    }
                } else {
                    for src_name in source_relations {
                        let src_id = self.resolve_relation_id(src_name);
                        if let Some(RelationOverlay::Present(src_rel)) =
                            self.local.relations.get(&src_id)
                            && let Some(conflict) =
                                self.check_tx_added_enum_in_expr(src_rel, where_ir)
                        {
                            return conflict;
                        }
                    }
                }
            }
        }

        let mut candidate_groups: HashMap<String, Vec<ObjectId>> = HashMap::new();
        for col_ref in &dml.referenced_columns {
            if let Some(dup_alias) = col_ref.column.strip_prefix("\0dup_alias:") {
                return MutationResult::conflict(format!(
                    "table name \"{dup_alias}\" specified more than once"
                ));
            }
            if col_ref.column.starts_with('\0') {
                continue;
            }
            if col_ref.candidate_group.is_some() {
                candidate_groups
                    .entry(col_ref.column.clone())
                    .or_default()
                    .push(col_ref.relation.clone());
                continue;
            }
            if col_ref.shadowable {
                continue;
            }
            if let Some(RelationOverlay::Present(ref_rel)) =
                self.local.relations.get(&col_ref.relation)
                && ref_rel.columns_complete
                && !ref_rel.has_column(&col_ref.column)
                && !Self::relation_exposes_system_column(ref_rel, &col_ref.column)
            {
                return MutationResult::conflict(format!(
                    "column \"{}\" of relation \"{}\" does not exist",
                    col_ref.column, col_ref.relation
                ));
            }
        }
        for (col_name, rel_ids) in candidate_groups {
            let mut all_known_complete = true;
            let mut match_count = 0usize;
            for rid in &rel_ids {
                if rid.name == "\0alias_matched" {
                    match_count += 1;
                    continue;
                }
                if rid.name == "\0alias_hidden" {
                    continue;
                }
                match self.local.relations.get(rid) {
                    Some(RelationOverlay::Present(r)) if r.columns_complete => {
                        if r.has_column(&col_name)
                            || Self::relation_exposes_system_column(r, &col_name)
                        {
                            match_count += 1;
                        }
                    }
                    _ => {
                        all_known_complete = false;
                    }
                }
            }
            if match_count > 1 {
                return MutationResult::conflict(format!(
                    "column reference \"{col_name}\" is ambiguous"
                ));
            }
            if all_known_complete && match_count == 0 {
                return MutationResult::conflict(format!("column \"{col_name}\" does not exist"));
            }
        }

        let performs_update = dml.kind == DmlKind::Update
            || dml
                .on_conflict
                .as_ref()
                .is_some_and(|oc| matches!(oc.action, DmlConflictActionFact::DoUpdate { .. }))
            || dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Update { .. }));
        let performs_delete = dml.kind == DmlKind::Delete
            || dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Delete));
        if let Some(conflict) = self.check_replica_identity_for_dml(
            &dml.target_id,
            &rel,
            performs_update,
            performs_delete,
        ) {
            return conflict;
        }

        let may_insert_rows = match dml.kind {
            DmlKind::Insert => !matches!(
                dml.insert_source,
                Some(DmlInsertSourceFact::Select {
                    definitely_empty: true,
                    ..
                })
            ),
            DmlKind::Merge => dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Insert { .. })),
            _ => false,
        };
        let may_modify_rows = match dml.kind {
            DmlKind::Insert => may_insert_rows,
            DmlKind::Update | DmlKind::Delete => !dml.where_is_const_false,
            DmlKind::Merge => true,
        };
        let needs_row_update = may_insert_rows && rel.estimated_rows == Some(0);
        let needs_stats_invalidation =
            may_modify_rows && rel.generation == 0 && !rel.column_stats.is_empty();
        if needs_row_update || needs_stats_invalidation {
            self.snapshot_relation(&dml.target_id);
            if let Some(RelationOverlay::Present(target_rel)) =
                self.local.relations.get_mut(&dml.target_id)
            {
                if needs_row_update {
                    target_rel.estimated_rows = if target_rel.generation > 0 {
                        Some(1)
                    } else {
                        None
                    };
                }
                if needs_stats_invalidation {
                    if dml.kind == DmlKind::Update && !dml.assignments.is_empty() {
                        for assign in &dml.assignments {
                            for col in &assign.columns {
                                target_rel.column_stats.remove(&col.name);
                            }
                        }
                    } else {
                        target_rel.column_stats.clear();
                    }
                }
            }
        }

        let is_temp_or_new = dml.target_id.schema == "pg_temp"
            || rel.persistence == Persistence::Temporary
            || rel.generation > 0;
        self.record_dml_activity(&dml.target_id, is_temp_or_new);

        MutationResult::Applied
    }

    pub(super) fn record_dml_activity(&mut self, target_id: &ObjectId, is_temp_or_new: bool) {
        if self.in_transaction() {
            self.local.push_undo(StateChange::TransactionTableActivity {
                id: target_id.clone(),
                is_dml: true,
                lock_mode: None,
                is_temp_or_new,
            });
        } else if !is_temp_or_new {
            if !self.local.statement_dml_targets.contains(target_id) {
                self.local.statement_dml_targets.push(target_id.clone());
            }
            if !self.local.script_dml_targets.contains(target_id) {
                let locked_len = self.local.script_locked_tables.len();
                let dml_len = self.local.script_dml_targets.len();
                if self.local.statement_undo_log.is_some() {
                    self.local.push_undo(StateChange::ScriptActivityTruncate {
                        locked_len,
                        dml_len,
                    });
                }
                self.local.script_dml_targets.push(target_id.clone());
            }
        }
    }
}
