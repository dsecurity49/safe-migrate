//! Rename propagation and reverse-dependency query helpers on [`DependencyGraph`].
//!
//! Updates dependency edge payloads when tables, columns, constraints, sequences, triggers,
//! routines, or publications are renamed, and queries dependent views, routines, triggers,
//! and extended statistics objects before drops or type changes.

use super::*;

impl DependencyGraph {
    #[cfg(test)]
    pub(crate) fn propagate_relation_rename(&mut self, old_id: &ObjectId, new_id: &ObjectId) {
        let mut plan = GraphRenamePlan::default();
        plan.relations.insert(old_id.clone(), new_id.clone());
        self.apply_rename_plan(&plan);
    }

    /// Propagate a sequence rename through every typed sequence endpoint.
    /// Ownership uses the sequence as a dependent; a column default uses it
    /// as a referenced object. Both must follow the canonical identity.
    pub(crate) fn propagate_sequence_rename(&mut self, old_id: &ObjectId, new_id: &ObjectId) {
        let mut plan = GraphRenamePlan::default();
        plan.sequences.insert(old_id.clone(), new_id.clone());
        self.apply_rename_plan(&plan);
    }

    /// Propagate a trigger rename through its trigger edge and payload.
    pub(crate) fn propagate_trigger_rename(&mut self, old_id: &ObjectId, new_id: &ObjectId) {
        let mut plan = GraphRenamePlan::default();
        plan.triggers.insert(old_id.clone(), new_id.clone());
        self.apply_rename_plan(&plan);
    }

    /// Propagate a routine rename through its typed endpoints: trigger
    /// dependencies and resolved view references. A name-only view reference
    /// is the caller's decision, because only it can see the remaining
    /// overloads of the written name.
    pub(crate) fn propagate_function_rename(&mut self, old_id: &ObjectId, new_id: &ObjectId) {
        let mut plan = GraphRenamePlan::default();
        plan.routines.insert(old_id.clone(), new_id.clone());
        self.apply_rename_plan(&plan);
    }

    /// Whether any view references `name` without a resolved signature.
    pub(crate) fn has_view_reference_to_name(&self, name: &ObjectId) -> bool {
        self.edges.iter().any(|edge| {
            matches!(
                &edge.kind,
                DependencyKind::ViewUsesRoutine {
                    unresolved_name: Some(reference),
                }
                | DependencyKind::RoutineUsesRoutine {
                    unresolved_name: Some(reference),
                }
                | DependencyKind::StatisticsUsesRoutine {
                    unresolved_name: Some(reference),
                    ..
                }
                | DependencyKind::ColumnDefaultOnRoutine {
                    unresolved_name: Some(reference),
                    ..
                } if reference == name
            )
        })
    }

    /// Follow a name-only view reference to a moved name; the caller has
    /// established that every overload of the old name moved with it.
    pub(crate) fn propagate_view_reference_rename(
        &mut self,
        old_name: &ObjectId,
        new_name: &ObjectId,
    ) {
        for edge in &mut self.edges {
            match &mut edge.kind {
                DependencyKind::ViewUsesRoutine {
                    unresolved_name: Some(reference),
                }
                | DependencyKind::RoutineUsesRoutine {
                    unresolved_name: Some(reference),
                }
                | DependencyKind::StatisticsUsesRoutine {
                    unresolved_name: Some(reference),
                    ..
                }
                | DependencyKind::ColumnDefaultOnRoutine {
                    unresolved_name: Some(reference),
                    ..
                } if reference == old_name => {
                    *reference = new_name.clone();
                    edge.referenced = new_name.clone();
                }
                _ => {}
            }
        }
        self.deduplicate_edges();
        self.invalidate_indexes();
    }

    /// Rename a foreign-key constraint payload owned by a relation.
    pub(crate) fn rename_constraint(
        &mut self,
        table_id: &ObjectId,
        old_name: &str,
        new_name: &str,
    ) {
        let _ = self.rename_constraint_recorded(table_id, old_name, new_name);
    }

    /// Renames a constraint owned by `table_id` across all matching graph edges and returns an undo delta.
    pub(crate) fn rename_constraint_recorded(
        &mut self,
        table_id: &ObjectId,
        old_name: &str,
        new_name: &str,
    ) -> Option<GraphEdgeDelta> {
        let original_len = self.edges.len();
        let mut changed = Vec::new();
        for (index, edge) in self.edges.iter_mut().enumerate() {
            if edge.dependent != *table_id {
                continue;
            }
            let matches = match &edge.kind {
                DependencyKind::ForeignKey {
                    constraint_name: Some(name),
                    ..
                }
                | DependencyKind::ConstraintOnRelation {
                    constraint_name: name,
                    ..
                }
                | DependencyKind::ConstraintDependency {
                    constraint_name: name,
                    ..
                } => name == old_name,
                _ => false,
            };
            if !matches {
                continue;
            }
            let original = edge.clone();
            let name = match &mut edge.kind {
                DependencyKind::ForeignKey {
                    constraint_name: Some(name),
                    ..
                }
                | DependencyKind::ConstraintOnRelation {
                    constraint_name: name,
                    ..
                }
                | DependencyKind::ConstraintDependency {
                    constraint_name: name,
                    ..
                } => name,
                _ => unreachable!("constraint edge kind changed during rename"),
            };
            *name = new_name.to_string();
            changed.push((index, original));
        }
        if changed.is_empty() {
            return None;
        }
        let removed = self.deduplicate_edges_recording(&changed);
        self.invalidate_indexes();
        Some(GraphEdgeDelta {
            original_len,
            changed,
            removed,
        })
    }

    /// Rename table columns across multiple relations in a single recorded pass.
    pub(crate) fn rename_columns_for_relations_recorded(
        &mut self,
        table_ids: &HashSet<ObjectId>,
        old_name: &str,
        new_name: &str,
    ) -> Option<GraphEdgeDelta> {
        let original_len = self.edges.len();
        let mut changed = Vec::new();

        for index in 0..self.edges.len() {
            let edge = &self.edges[index];
            let needs_mutation = match &edge.kind {
                DependencyKind::ForeignKey {
                    from_columns,
                    to_columns,
                    ..
                } => {
                    (table_ids.contains(&edge.dependent)
                        && from_columns.iter().any(|c| c == old_name))
                        || (table_ids.contains(&edge.referenced)
                            && to_columns.iter().any(|c| c == old_name))
                }
                DependencyKind::ConstraintOnRelation { columns, .. }
                | DependencyKind::ConstraintDependency { columns, .. } => {
                    table_ids.contains(&edge.dependent) && columns.iter().any(|c| c == old_name)
                }
                DependencyKind::ColumnGeneratedFrom {
                    column,
                    depends_on_column,
                } => {
                    (table_ids.contains(&edge.dependent) && column == old_name)
                        || (table_ids.contains(&edge.referenced) && depends_on_column == old_name)
                }
                DependencyKind::ColumnDefaultOnSequence { column }
                | DependencyKind::ColumnDefaultOnRoutine { column, .. } => {
                    table_ids.contains(&edge.dependent) && column == old_name
                }
                DependencyKind::IndexOnRelation {
                    definition,
                    dependency_columns,
                    ..
                } => {
                    if !table_ids.contains(&edge.referenced) {
                        false
                    } else {
                        let in_keys = definition
                            .keys
                            .iter()
                            .chain(definition.included.iter())
                            .any(|key| match &key.kind {
                                crate::_internal::model::index::IndexKeyKind::Column(name) => {
                                    name == old_name
                                }
                                crate::_internal::model::index::IndexKeyKind::CatalogExpression(
                                    expr,
                                )
                                | crate::_internal::model::index::IndexKeyKind::Expression(Some(
                                    expr,
                                )) => expr
                                    .known_referenced_columns_for_table(None)
                                    .contains(old_name),
                                crate::_internal::model::index::IndexKeyKind::Expression(None) => {
                                    false
                                }
                            });
                        let in_pred = match &definition.predicate {
                            crate::_internal::model::index::IndexPredicate::Parsed(expr)
                            | crate::_internal::model::index::IndexPredicate::Catalog(expr) => expr
                                .known_referenced_columns_for_table(None)
                                .contains(old_name),
                            _ => false,
                        };
                        in_keys || in_pred || dependency_columns.iter().any(|c| c == old_name)
                    }
                }
                DependencyKind::SequenceOwnedBy { column } => {
                    table_ids.contains(&edge.referenced) && column == old_name
                }
                DependencyKind::ViewDependency {
                    referenced_column: Some(column),
                    ..
                }
                | DependencyKind::RoutineUsesRelation {
                    referenced_column: Some(column),
                } => table_ids.contains(&edge.referenced) && column == old_name,
                _ => false,
            };

            if !needs_mutation {
                continue;
            }

            let original = self.edges[index].clone();
            let edge = &mut self.edges[index];

            match &mut edge.kind {
                DependencyKind::ForeignKey {
                    from_columns,
                    to_columns,
                    ..
                } => {
                    if table_ids.contains(&edge.dependent) {
                        for column in from_columns {
                            if column == old_name {
                                *column = new_name.to_string();
                            }
                        }
                    }
                    if table_ids.contains(&edge.referenced) {
                        for column in to_columns {
                            if column == old_name {
                                *column = new_name.to_string();
                            }
                        }
                    }
                }
                DependencyKind::ConstraintOnRelation { columns, .. }
                | DependencyKind::ConstraintDependency { columns, .. } => {
                    for column in columns {
                        if column == old_name {
                            *column = new_name.to_string();
                        }
                    }
                }
                DependencyKind::ColumnGeneratedFrom {
                    column,
                    depends_on_column,
                } => {
                    if table_ids.contains(&edge.dependent) && column == old_name {
                        *column = new_name.to_string();
                    }
                    if table_ids.contains(&edge.referenced) && depends_on_column == old_name {
                        *depends_on_column = new_name.to_string();
                    }
                }
                DependencyKind::ColumnDefaultOnSequence { column }
                | DependencyKind::ColumnDefaultOnRoutine { column, .. } => {
                    *column = new_name.to_string();
                }
                DependencyKind::IndexOnRelation {
                    definition,
                    dependency_columns,
                    ..
                } => {
                    for key in definition.keys.iter_mut().chain(&mut definition.included) {
                        match &mut key.kind {
                            crate::_internal::model::index::IndexKeyKind::Column(name) => {
                                if name == old_name {
                                    *name = new_name.to_string();
                                }
                            }
                            crate::_internal::model::index::IndexKeyKind::CatalogExpression(
                                expr,
                            )
                            | crate::_internal::model::index::IndexKeyKind::Expression(Some(
                                expr,
                            )) => {
                                expr.rename_column_for_table(
                                    Some(&edge.referenced.name),
                                    old_name,
                                    new_name,
                                );
                            }
                            crate::_internal::model::index::IndexKeyKind::Expression(None) => {}
                        }
                    }
                    if let crate::_internal::model::index::IndexPredicate::Parsed(expr)
                    | crate::_internal::model::index::IndexPredicate::Catalog(expr) =
                        &mut definition.predicate
                    {
                        expr.rename_column_for_table(
                            Some(&edge.referenced.name),
                            old_name,
                            new_name,
                        );
                    }
                    for column in dependency_columns.iter_mut() {
                        if column == old_name {
                            *column = new_name.to_string();
                        }
                    }
                }
                DependencyKind::SequenceOwnedBy { column } => {
                    *column = new_name.to_string();
                }
                DependencyKind::ViewDependency {
                    referenced_column: Some(column),
                    ..
                }
                | DependencyKind::RoutineUsesRelation {
                    referenced_column: Some(column),
                } => {
                    *column = new_name.to_string();
                }
                _ => {}
            }

            changed.push((index, original));
        }

        if changed.is_empty() {
            return None;
        }

        let removed = self.deduplicate_edges_recording(&changed);
        self.invalidate_indexes();
        Some(GraphEdgeDelta {
            original_len,
            changed,
            removed,
        })
    }

    /// Rename a table column in all typed dependency payloads that can carry
    /// column identity. The endpoint direction determines whether the column
    /// is source-side or referenced-side for foreign keys.
    #[cfg(test)]
    pub(crate) fn rename_column_dependencies(
        &mut self,
        table_id: &ObjectId,
        old_name: &str,
        new_name: &str,
    ) {
        self.mutate_edges(|edges| {
            for edge in edges {
                match &mut edge.kind {
                    DependencyKind::ForeignKey {
                        from_columns,
                        to_columns,
                        ..
                    } => {
                        if edge.dependent == *table_id {
                            for column in from_columns {
                                if column == old_name {
                                    *column = new_name.to_string();
                                }
                            }
                        }
                        if edge.referenced == *table_id {
                            for column in to_columns {
                                if column == old_name {
                                    *column = new_name.to_string();
                                }
                            }
                        }
                    }
                    DependencyKind::ConstraintOnRelation { columns, .. }
                        if edge.dependent == *table_id =>
                    {
                        for column in columns {
                            if column == old_name {
                                *column = new_name.to_string();
                            }
                        }
                    }
                    DependencyKind::ConstraintDependency { columns, .. }
                        if edge.dependent == *table_id =>
                    {
                        for column in columns {
                            if column == old_name {
                                *column = new_name.to_string();
                            }
                        }
                    }
                    DependencyKind::ColumnGeneratedFrom {
                        column,
                        depends_on_column,
                    } => {
                        if edge.dependent == *table_id && column == old_name {
                            *column = new_name.to_string();
                        }
                        if edge.referenced == *table_id && depends_on_column == old_name {
                            *depends_on_column = new_name.to_string();
                        }
                    }
                    DependencyKind::ColumnDefaultOnSequence { column }
                    | DependencyKind::ColumnDefaultOnRoutine { column, .. }
                        if edge.dependent == *table_id && column == old_name =>
                    {
                        *column = new_name.to_string();
                    }
                    _ => {}
                }
            }
        });
    }

    /// Rename a column in an index definition attached to a relation.
    pub(crate) fn rename_index_column(
        &mut self,
        table_id: &ObjectId,
        old_name: &str,
        new_name: &str,
    ) {
        self.mutate_edges(|edges| {
            for edge in edges {
                if edge.referenced != *table_id {
                    continue;
                }
                let DependencyKind::IndexOnRelation {
                    definition,
                    dependency_columns,
                    ..
                } = &mut edge.kind
                else {
                    continue;
                };
                let mut index_keys = Vec::new();
                for key in definition.keys.iter_mut().chain(&mut definition.included) {
                    match &mut key.kind {
                        crate::_internal::model::index::IndexKeyKind::Column(name) => {
                            index_keys.push(name);
                        }
                        crate::_internal::model::index::IndexKeyKind::CatalogExpression(expr) => {
                            expr.rename_column_for_table(Some(&table_id.name), old_name, new_name);
                        }
                        crate::_internal::model::index::IndexKeyKind::Expression(Some(expr)) => {
                            expr.rename_column_for_table(Some(&table_id.name), old_name, new_name);
                        }
                        crate::_internal::model::index::IndexKeyKind::Expression(None) => {}
                    }
                }
                match &mut definition.predicate {
                    crate::_internal::model::index::IndexPredicate::Parsed(expr)
                    | crate::_internal::model::index::IndexPredicate::Catalog(expr) => {
                        expr.rename_column_for_table(Some(&table_id.name), old_name, new_name);
                    }
                    crate::_internal::model::index::IndexPredicate::None
                    | crate::_internal::model::index::IndexPredicate::Opaque => {}
                }
                for column in index_keys.into_iter().chain(dependency_columns.iter_mut()) {
                    if column == old_name {
                        *column = new_name.to_string();
                    }
                }
            }
        });
    }

    /// Rename the owned column recorded on a sequence edge.
    pub(crate) fn rename_owned_sequence_column(
        &mut self,
        sequence_id: &ObjectId,
        old_name: &str,
        new_name: &str,
    ) {
        self.mutate_edges(|edges| {
            for edge in edges {
                if edge.dependent == *sequence_id
                    && let DependencyKind::SequenceOwnedBy { column } = &mut edge.kind
                    && column == old_name
                {
                    *column = new_name.to_string();
                }
            }
        });
    }

    /// Rename a publication node and its membership payloads.
    pub(crate) fn rename_publication(&mut self, old_name: &str, new_name: &str) {
        self.mutate_edges(|edges| {
            for edge in edges {
                if let DependencyKind::PublicationIncludes { publication_name } = &mut edge.kind
                    && publication_name == old_name
                {
                    *publication_name = new_name.to_string();
                    edge.referenced = ObjectId::new("public", new_name);
                }
            }
        });
    }

    /// Views that depend on a routine.
    ///
    /// A reference that resolved to an exact signature matches only that
    /// routine. One that could not be resolved matches every routine of that
    /// name, because the call may be any of its overloads.
    pub(crate) fn views_for_function(&self, function_id: &ObjectId) -> Vec<&DependencyEdge> {
        let (schema, signature) = Self::split_routine_signature(function_id);
        self.edges
            .iter()
            .filter(|edge| match &edge.kind {
                DependencyKind::ViewUsesRoutine { unresolved_name } => match unresolved_name {
                    None => &edge.referenced == function_id,
                    Some(name) => name.schema == schema && name.name == signature,
                },
                _ => false,
            })
            .collect()
    }

    /// The schema and bare name of a routine whose identity is `name(arguments)`.
    pub(crate) fn split_routine_signature(routine: &ObjectId) -> (&str, &str) {
        let name = if routine.name.ends_with(')') {
            let bytes = routine.name.as_bytes();
            let mut depth = 0i32;
            let mut split_idx = None;
            for (idx, &b) in bytes.iter().enumerate().rev() {
                if b == b')' {
                    depth += 1;
                } else if b == b'(' {
                    depth -= 1;
                    if depth == 0 {
                        split_idx = Some(idx);
                        break;
                    }
                }
            }
            match split_idx {
                Some(idx) => &routine.name[..idx],
                None => routine.name.as_str(),
            }
        } else {
            match routine.name.split_once('(') {
                Some((name, _)) => name,
                None => routine.name.as_str(),
            }
        };
        (routine.schema.as_str(), name)
    }

    /// Views whose body casts to a type.
    pub(crate) fn views_for_type(&self, ty: &ObjectId) -> Vec<&DependencyEdge> {
        let target = self.resolve_rename(ty);
        if self.edges.len() >= Self::CASCADE_INDEX_MIN_EDGES {
            return self
                .resolved_referenced_edges(ty)
                .filter(|edge| matches!(edge.kind, DependencyKind::ViewUsesType))
                .collect();
        }
        self.edges
            .iter()
            .filter(|edge| {
                matches!(edge.kind, DependencyKind::ViewUsesType)
                    && (self.resolve_rename(&edge.referenced) == target || &edge.referenced == ty)
            })
            .collect()
    }

    /// Returns all `RoutineUsesRoutine` edges where another routine depends on `function_id`.
    pub(crate) fn routines_for_function(&self, function_id: &ObjectId) -> Vec<&DependencyEdge> {
        let (schema, signature) = Self::split_routine_signature(function_id);
        self.edges
            .iter()
            .filter(|edge| match &edge.kind {
                DependencyKind::RoutineUsesRoutine { unresolved_name } => match unresolved_name {
                    None => &edge.referenced == function_id,
                    Some(name) => name.schema == schema && name.name == signature,
                },
                _ => false,
            })
            .collect()
    }

    /// Returns all `RoutineUsesType` edges where a routine body casts to or depends on `ty`.
    pub(crate) fn routines_for_type(&self, ty: &ObjectId) -> Vec<&DependencyEdge> {
        let target = self.resolve_rename(ty);
        self.edges
            .iter()
            .filter(|edge| {
                matches!(edge.kind, DependencyKind::RoutineUsesType)
                    && (self.resolve_rename(&edge.referenced) == target || &edge.referenced == ty)
            })
            .collect()
    }

    /// Returns all `StatisticsUsesType` edges where an extended statistics expression casts to `ty`.
    pub(crate) fn statistics_for_type(&self, ty: &ObjectId) -> Vec<&DependencyEdge> {
        let target = self.resolve_rename(ty);
        self.edges
            .iter()
            .filter(|edge| {
                matches!(edge.kind, DependencyKind::StatisticsUsesType { .. })
                    && (self.resolve_rename(&edge.referenced) == target || &edge.referenced == ty)
            })
            .collect()
    }

    /// Returns all `StatisticsUsesRoutine` edges where an extended statistics expression calls `function_id`.
    pub(crate) fn statistics_for_function(&self, function_id: &ObjectId) -> Vec<&DependencyEdge> {
        let (schema, signature) = Self::split_routine_signature(function_id);
        self.edges
            .iter()
            .filter(|edge| match &edge.kind {
                DependencyKind::StatisticsUsesRoutine {
                    unresolved_name, ..
                } => match unresolved_name {
                    None => &edge.referenced == function_id,
                    Some(name) => name.schema == schema && name.name == signature,
                },
                _ => false,
            })
            .collect()
    }

    /// Returns all `ColumnDefaultOnRoutine` edges whose column default calls `function_id`.
    pub(crate) fn column_defaults_for_function(
        &self,
        function_id: &ObjectId,
    ) -> Vec<&DependencyEdge> {
        let (schema, signature) = Self::split_routine_signature(function_id);
        self.edges
            .iter()
            .filter(|edge| match &edge.kind {
                DependencyKind::ColumnDefaultOnRoutine {
                    unresolved_name, ..
                } => match unresolved_name {
                    None => &edge.referenced == function_id,
                    Some(name) => name.schema == schema && name.name == signature,
                },
                _ => false,
            })
            .collect()
    }

    /// Returns all `TriggerOnTable` edges that execute `function_id`.
    pub(crate) fn triggers_for_function(&self, function_id: &ObjectId) -> Vec<&DependencyEdge> {
        self.edges
            .iter()
            .filter(|e| {
                if let DependencyKind::TriggerOnTable {
                    function_id: fid, ..
                } = &e.kind
                {
                    fid == function_id
                } else {
                    false
                }
            })
            .collect()
    }
}
