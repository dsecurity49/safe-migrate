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
use crate::_internal::model::trigger::{TriggerEnableMode, TriggerOverlay};
use crate::_internal::model::types::{TypeKind, TypeOverlay};
use std::collections::{HashMap, HashSet};

impl AnalysisState {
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

    fn has_active_row_trigger(&self, table_id: &ObjectId, rel: &RelationState) -> bool {
        if self.local.triggers.values().any(|ov| {
            matches!(
                ov,
                TriggerOverlay::Present(t)
                    if &t.table_id == table_id
                        && t.row_level
                        && t.enabled_mode != TriggerEnableMode::Disabled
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

    fn column_domain_has_default(&self, col: &crate::_internal::model::column::Column) -> bool {
        let type_id = col.type_id.clone().or_else(|| {
            col.data_type
                .as_deref()
                .and_then(|dt| self.resolve_type_reference(dt))
        });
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
            if default.is_some() {
                return true;
            }
            let Some(next) = base_type_id.clone() else {
                break;
            };
            curr_id = next;
        }
        false
    }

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
            if !has_row_trigger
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
        }

        if !has_row_trigger
            && rel.kind == RelationKind::Table
            && matches!(
                source,
                DmlInsertSourceFact::DefaultValues
                    | DmlInsertSourceFact::Values { .. }
                    | DmlInsertSourceFact::Select { .. }
            )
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
                let val = assignment.values.get(idx).copied();
                let is_generated = rel.generated_columns.contains_key(&col.name)
                    || col_meta.generated == Some(true);
                if is_generated && val != Some(DmlValueExprFact::Default) {
                    return Some(MutationResult::conflict(format!(
                        "column \"{}\" can only be updated to DEFAULT",
                        col.name
                    )));
                }
                if rel.identity_columns.get(&col.name) == Some(&IdentityGeneration::Always)
                    && val != Some(DmlValueExprFact::Default)
                {
                    return Some(MutationResult::conflict(format!(
                        "column \"{}\" can only be updated to DEFAULT",
                        col.name
                    )));
                }
                if !has_row_trigger
                    && !where_is_const_false
                    && rel.kind == RelationKind::Table
                    && !col_meta.is_nullable
                    && val == Some(DmlValueExprFact::ExplicitNull)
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

    fn validate_on_conflict_against_relation(
        &self,
        target_id: &ObjectId,
        rel: &RelationState,
        on_conflict: &crate::_internal::analysis::facts::DmlOnConflictFact,
        has_row_trigger: bool,
    ) -> Option<MutationResult> {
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
                if !has_expression_items && !columns.is_empty() && rel.columns_complete {
                    let target_set: HashSet<&str> = columns.iter().map(String::as_str).collect();
                    let mut candidate_tables = vec![target_id.clone()];
                    let mut curr = target_id.clone();
                    let mut seen_ancestors = HashSet::from([curr.clone()]);
                    while let Some(parent) = self
                        .local
                        .graph
                        .edges()
                        .iter()
                        .find(|e| {
                            e.dependent == curr
                                && matches!(
                                    e.kind,
                                    DependencyKind::PartitionOf | DependencyKind::InheritanceOf
                                )
                        })
                        .map(|e| e.referenced.clone())
                    {
                        if !seen_ancestors.insert(parent.clone()) {
                            break;
                        }
                        candidate_tables.push(parent.clone());
                        curr = parent;
                    }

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
                            {
                                continue;
                            }
                            let key_names = definition.key_column_names();
                            let key_set: HashSet<&str> =
                                key_names.iter().map(String::as_str).collect();
                            if key_set == target_set {
                                matching_indexes.push((definition.has_predicate(), *is_immediate));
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
                        let predicate_compatible: Vec<bool> = matching_indexes
                            .into_iter()
                            .filter(|(is_partial, _)| !*is_partial || *has_where_predicate)
                            .map(|(_, is_immediate)| is_immediate)
                            .collect();
                        if predicate_compatible.is_empty() {
                            return Some(MutationResult::conflict(
                                "there is no unique or exclusion constraint matching the ON CONFLICT specification"
                                    .to_string(),
                            ));
                        }
                        if predicate_compatible.iter().all(|imm| !*imm) {
                            return Some(MutationResult::conflict(
                                "ON CONFLICT does not support deferrable unique constraints/exclusion constraints as arbiters"
                                    .to_string(),
                            ));
                        }
                    }
                }
            }
        }

        if let DmlConflictActionFact::DoUpdate { assignments, .. } = &on_conflict.action
            && let Some(conflict) = self.validate_update_assignments_against_relation(
                target_id,
                rel,
                assignments,
                false,
                has_row_trigger,
            )
        {
            return Some(conflict);
        }
        None
    }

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
            let covers_table = match &pub_state.scope {
                PublicationScope::AllTables { except } => !except
                    .iter()
                    .any(|e| e == &table_id.name || e == &table_id.to_string()),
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

    fn relation_has_valid_replica_identity(
        &self,
        table_id: &ObjectId,
        rel: &RelationState,
    ) -> bool {
        match rel.replica_identity.as_deref() {
            Some("f") | Some("i") => true,
            Some("n") => false,
            _ => self
                .local
                .constraints
                .iter()
                .any(|((tid, _), c)| tid == table_id && c.kind == ConstraintKind::PrimaryKey),
        }
    }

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

    pub(super) fn apply_dml(&mut self, dml: &DmlMutation) -> MutationResult {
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
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }

        let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&dml.target_id).cloned()
        else {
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
                let has_trigger = self.has_active_row_trigger(&dml.target_id, &rel);
                let has_enabled_rule = rel
                    .rules
                    .values()
                    .any(|mode| *mode != RuleEnableMode::Disabled);
                if dml.kind == DmlKind::Merge && has_enabled_rule {
                    return MutationResult::conflict(format!(
                        "cannot execute MERGE on relation \"{}\" because it has rules",
                        dml.target_id
                    ));
                }
                if let ViewUpdatability::NotUpdatable(reason) = &rel.view_updatability {
                    let allowed_by_rewrite = dml.kind != DmlKind::Merge && has_enabled_rule;
                    if !has_trigger && !allowed_by_rewrite {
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
            RelationKind::Table | RelationKind::ForeignTable => {}
        }

        if dml.only && rel.partition_type.is_some() {
            return MutationResult::conflict(format!(
                "cannot specify ONLY on partitioned table \"{}\"",
                dml.target_id
            ));
        }

        let has_row_trigger = self.has_active_row_trigger(&dml.target_id, &rel);

        match dml.kind {
            DmlKind::Insert => {
                if let Some(source) = &dml.insert_source
                    && let Some(conflict) = self.validate_insert_against_relation(
                        &dml.target_id,
                        &rel,
                        &dml.explicit_target_columns,
                        source,
                        dml.overriding,
                        has_row_trigger,
                    )
                {
                    return conflict;
                }
                if let Some(on_conflict) = &dml.on_conflict
                    && let Some(conflict) = self.validate_on_conflict_against_relation(
                        &dml.target_id,
                        &rel,
                        on_conflict,
                        has_row_trigger,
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
                    has_row_trigger,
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
                                    has_row_trigger,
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
                                has_row_trigger,
                            ) {
                                return conflict;
                            }
                        }
                        DmlMergeActionFact::Delete | DmlMergeActionFact::DoNothing => {}
                    }
                }
            }
        }

        let mut candidate_groups: HashMap<String, Vec<ObjectId>> = HashMap::new();
        for col_ref in &dml.referenced_columns {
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
            {
                return MutationResult::conflict(format!(
                    "column \"{}\" of relation \"{}\" does not exist",
                    col_ref.column, col_ref.relation
                ));
            }
        }
        for (col_name, rel_ids) in candidate_groups {
            let mut all_known_complete = true;
            let mut any_has_col = false;
            for rid in &rel_ids {
                match self.local.relations.get(rid) {
                    Some(RelationOverlay::Present(r)) if r.columns_complete => {
                        if r.has_column(&col_name) {
                            any_has_col = true;
                            break;
                        }
                    }
                    _ => {
                        all_known_complete = false;
                        break;
                    }
                }
            }
            if all_known_complete && !any_has_col {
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

        if self.in_transaction() {
            self.local.push_undo(StateChange::TransactionTableActivity {
                id: dml.target_id.clone(),
                is_dml: true,
            });
        }

        MutationResult::Applied
    }
}
