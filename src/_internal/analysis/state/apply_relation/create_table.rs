//! State transitions and validation for `CREATE TABLE`, `CREATE TABLE AS`, and `SELECT INTO`.
//!
//! Handles `LIKE` source expansion, `INHERITS` and `PARTITION OF` column merging, `OF type` typed tables,
//! serial/identity sequence creation, generated columns, inline/table constraints, and partition keys.

use super::*;

type LikeIndexEntry = (DependencyKind, Option<(ConstraintKind, Vec<String>)>);
type InlineConstraintReservation = (
    ConstraintKind,
    String,
    Option<String>,
    Vec<String>,
    Vec<String>,
    bool,
    Option<ObjectId>,
    bool,
);
type LikeIndexPlan = (
    ObjectId,
    DependencyKind,
    Option<(ConstraintKind, Vec<String>)>,
);

struct CreateTableSources {
    inherited_columns: Vec<crate::_internal::model::column::Column>,
    sources_complete: bool,
    inherited_names: HashSet<String>,
    inherited_generated_columns:
        std::collections::HashMap<String, crate::_internal::model::relation::GeneratedColumnState>,
    inherited_check_constraints: std::collections::HashMap<String, (Vec<String>, String)>,
    like_dependency_edges: Vec<DependencyEdge>,
    like_identity_columns: Vec<(
        String,
        crate::_internal::model::relation::IdentityGeneration,
        crate::_internal::model::sequence::SequenceParameters,
    )>,
    like_generated_columns: Vec<(
        String,
        crate::_internal::model::relation::GeneratedColumnState,
    )>,
    like_check_constraints: Vec<(String, Vec<String>, String)>,
    like_indexes: Vec<LikeIndexEntry>,
    like_extended_statistics: Vec<crate::_internal::model::relation::ExtendedStatisticsState>,
    partition_foreign_keys: Vec<(String, DependencyEdge)>,
}

struct CreateTableReservations {
    resolved_persistence: crate::_internal::model::relation::Persistence,
    implicit_sequences: Vec<(
        ObjectId,
        String,
        SequenceKind,
        crate::_internal::model::sequence::SequenceParameters,
    )>,
    primary_key_constraint_name: Option<String>,
    unique_constraint_names: Vec<(String, Vec<String>, bool, bool)>,
    foreign_key_constraint_names: Vec<String>,
    inline_constraint_names: Vec<InlineConstraintReservation>,
    like_index_plans: Vec<LikeIndexPlan>,
}

impl AnalysisState {
    /// Apply CREATE TABLE, expanding inheritance, LIKE, and partition sources.
    pub(in crate::_internal::analysis::state) fn apply_create_table(
        &mut self,
        create: &CreateTable,
    ) -> MutationResult {
        let mut sources = match self.collect_create_table_inherited_sources(create) {
            Ok(sources) => sources,
            Err(early) => return early,
        };
        if let Err(early) =
            self.expand_create_table_like_and_partition_sources(create, &mut sources)
        {
            return early;
        }
        let effective_fk_target_columns =
            match self.validate_create_table_columns_and_fks(create, &sources) {
                Ok(columns) => columns,
                Err(early) => return early,
            };
        let reservations =
            match self.reserve_create_table_sequences_and_constraint_names(create, &mut sources) {
                Ok(reservations) => reservations,
                Err(early) => return early,
            };
        let (generation, not_null_columns) =
            match self.materialize_create_table_relation(create, &mut sources, &reservations) {
                Ok(pair) => pair,
                Err(early) => return early,
            };
        self.commit_create_table_constraints_indexes_and_edges(
            create,
            sources,
            reservations,
            effective_fk_target_columns,
            not_null_columns,
            generation,
        )
    }

    /// Phase 1: Validates target relation, `OF type` composite layout, and `INHERITS` parent columns/constraints.
    fn collect_create_table_inherited_sources(
        &mut self,
        create: &CreateTable,
    ) -> Result<CreateTableSources, MutationResult> {
        if let Some(strategy) = &create.partition_strategy
            && !["range", "list", "hash"]
                .iter()
                .any(|valid| strategy.eq_ignore_ascii_case(valid))
        {
            return Err(MutationResult::conflict(format!(
                "unrecognized partitioning strategy '{strategy}'"
            )));
        }
        if matches!(create.persistence, PersistenceMutation::Temporary)
            && !is_session_temp_schema(&create.id.schema)
        {
            return Err(MutationResult::conflict(
                "cannot create temporary relation in non-temporary schema".to_string(),
            ));
        }
        if let Some(parent_id) = &create.partition_of
            && let Some(RelationOverlay::Present(parent_rel)) = self.local.relations.get(parent_id)
        {
            let child_temp = matches!(create.persistence, PersistenceMutation::Temporary);
            let parent_temp =
                parent_rel.persistence == crate::_internal::model::relation::Persistence::Temporary;
            if child_temp && !parent_temp {
                return Err(MutationResult::conflict(format!(
                    "cannot create a temporary relation as partition of permanent relation \"{parent_id}\""
                )));
            }
            if !child_temp && parent_temp {
                return Err(MutationResult::conflict(format!(
                    "cannot create a permanent relation as partition of temporary relation \"{parent_id}\""
                )));
            }
        }
        if matches!(create.persistence, PersistenceMutation::Unlogged)
            && create.partition_by.is_some()
            && let Some(version) = self.pg_version().num()
            && version >= 180_000
        {
            return Err(MutationResult::conflict(format!(
                "cannot create unlogged partitioned table on PostgreSQL 18 or later (baseline reports {version})"
            )));
        }
        if create.columns.iter().any(|col| {
            matches!(
                col.generation,
                crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
            )
        }) && let Some(version) = self.pg_version().num()
            && version < 180_000
        {
            return Err(MutationResult::conflict(format!(
                "GENERATED ... VIRTUAL columns require PostgreSQL 18 or later, but the baseline reports {version}"
            )));
        }
        if create.table_constraints.iter().any(|tc| {
            matches!(
                tc,
                TableConstraintFact::PrimaryKey {
                    without_overlaps: true,
                    ..
                } | TableConstraintFact::Unique {
                    without_overlaps: true,
                    ..
                }
            )
        }) && let Some(version) = self.pg_version().num()
            && version < 180_000
        {
            return Err(MutationResult::conflict(format!(
                "WITHOUT OVERLAPS temporal constraints require PostgreSQL 18 or later, but the baseline reports {version}"
            )));
        }
        if (create.foreign_keys.iter().any(|fk| fk.has_enforced_clause)
            || create.table_constraints.iter().any(|tc| {
                matches!(
                    tc,
                    TableConstraintFact::Check {
                        has_enforced_clause: true,
                        ..
                    }
                )
            }))
            && let Some(version) = self.pg_version().num()
            && version < 180_000
        {
            return Err(MutationResult::conflict(format!(
                "ENFORCED / NOT ENFORCED constraints require PostgreSQL 18 or later, but the baseline reports {version}"
            )));
        }
        if create
            .table_constraints
            .iter()
            .any(|tc| matches!(tc, TableConstraintFact::NotNull { .. }))
            && let Some(version) = self.pg_version().num()
            && version < 180_000
        {
            return Err(MutationResult::conflict(format!(
                "table-level NOT NULL constraints require PostgreSQL 18 or later, but the baseline reports {version}"
            )));
        }
        if (create.table_constraints.iter().any(|tc| {
            matches!(
                tc,
                TableConstraintFact::Unique {
                    nulls_not_distinct: true,
                    ..
                }
            )
        }) || create.columns.iter().any(|c| c.unique_nulls_not_distinct))
            && let Some(version) = self.pg_version().num()
            && version < 150_000
        {
            return Err(MutationResult::conflict(format!(
                "UNIQUE NULLS NOT DISTINCT requires PostgreSQL 15 or later, but the baseline reports {version}"
            )));
        }
        // Cluster 7: LIST partitioning only supports a single partition key column/expression.
        if create
            .partition_strategy
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("LIST"))
            && create.partition_keys.len() > 1
        {
            return Err(MutationResult::conflict(
                "cannot use \"list\" partition strategy with more than one column".to_string(),
            ));
        }
        // Cluster 10: PostgreSQL forbids both DEFAULT and IDENTITY on the same column.
        if let Some(col) = create.columns.iter().find(|c| {
            c.default.is_some()
                && matches!(
                    c.generation,
                    crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                        | crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault
                )
        }) {
            return Err(MutationResult::conflict(format!(
                "both default and identity specified for column '{}' of table '{}'",
                col.name, create.id
            )));
        }
        // ERR-20: Conflicting NULL and NOT NULL declarations
        if let Some(col) = create.columns.iter().find(|c| c.conflicting_nullability) {
            return Err(MutationResult::conflict(format!(
                "conflicting NULL/NOT NULL declarations for column '{}' of table '{}'",
                col.name, create.id
            )));
        }
        // ERR-12: Unknown collation when baseline catalog collations are loaded
        if self.baseline_is_available() {
            for col in &create.columns {
                if let Some(coll) = &col.collation {
                    let builtin_name = coll.strip_prefix("pg_catalog.").unwrap_or(coll.as_str());
                    let is_builtin = matches!(
                        builtin_name,
                        "default" | "C" | "POSIX" | "C.UTF-8" | "ucs_basic" | "unicode"
                    );
                    if !is_builtin {
                        let written_unqualified = crate::_internal::model::index::WrittenName {
                            schema: None,
                            name: coll.clone(),
                        };
                        let resolved = self
                            .local
                            .collations
                            .resolve(&written_unqualified, &self.local.search_path)
                            .is_some()
                            || coll.split_once('.').is_some_and(|(sch, name)| {
                                let written_qualified =
                                    crate::_internal::model::index::WrittenName {
                                        schema: Some(sch.to_string()),
                                        name: name.to_string(),
                                    };
                                self.local
                                    .collations
                                    .resolve(&written_qualified, &self.local.search_path)
                                    .is_some()
                            });
                        if !resolved {
                            return Err(MutationResult::conflict(format!(
                                "collation '{}' does not exist",
                                coll
                            )));
                        }
                    }
                }
            }
        }
        if !create.options.is_empty() {
            let target = if create.partition_by.is_some() {
                crate::_internal::analysis::mutations::ReloptionTarget::PartitionedTable
            } else {
                crate::_internal::analysis::mutations::ReloptionTarget::Table
            };
            self.validate_reloptions(
                &create.options,
                target,
                crate::_internal::model::reloption::ToastOptions::Unknown,
            )?;
        }
        // ERR-13: Unknown tablespace
        if let Some(ts) = &create.tablespace {
            self.validate_tablespace(ts, false)?;
        }
        // ERR-16: Using newly added enum value in same transaction via DEFAULT
        if !self.local.tx_added_enum_values.is_empty() {
            for col in &create.columns {
                if let (Some(ty_raw), Some(default_expr)) = (&col.ty, &col.default)
                    && let Some(conflict) =
                        self.check_tx_added_enum_default_expr(None, Some(ty_raw), default_expr)
                {
                    return Err(conflict);
                }
            }
        }
        self.ensure_creation_target(&create.id)?;
        if create.if_not_exists && self.relation_namespace_is_taken(&create.id) {
            return Err(MutationResult::NoOp);
        }
        if self.relation_namespace_is_taken(&create.id) {
            return Err(MutationResult::conflict(format!(
                "relation '{}' already exists",
                create.id
            )));
        }
        if let Some(am) = &create.access_method {
            self.validate_access_method(am, crate::_internal::db::cache::AccessMethodKind::Table)?;
        }
        if let Some(type_id) = &create.of_type {
            match self.local.types.get(type_id) {
                Some(crate::_internal::model::types::TypeOverlay::Present(
                    crate::_internal::model::types::TypeState {
                        kind: crate::_internal::model::types::TypeKind::Composite { .. },
                        ..
                    },
                )) => {}
                Some(crate::_internal::model::types::TypeOverlay::Present(_)) => {
                    return Err(MutationResult::conflict(format!(
                        "type '{}' is not composite",
                        type_id
                    )));
                }
                Some(crate::_internal::model::types::TypeOverlay::Dropped) => {
                    return Err(MutationResult::conflict(format!(
                        "composite type '{}' does not exist",
                        type_id
                    )));
                }
                None => {
                    return Err(self.unresolved(EvidenceCode::UnknownObjectState));
                }
            }
        }

        let mut inherited_columns = Vec::new();
        // Every column source must be complete for the result to be.
        let mut sources_complete = true;
        let mut inherited_names = HashSet::new();
        if let Some(type_id) = &create.of_type
            && let Some(crate::_internal::model::types::TypeOverlay::Present(
                crate::_internal::model::types::TypeState {
                    kind: crate::_internal::model::types::TypeKind::Composite { fields },
                    ..
                },
            )) = self.local.types.get(type_id)
        {
            for field in fields {
                inherited_names.insert(field.name.clone());
                let mut column = crate::_internal::model::column::Column::migration_created(
                    field.name.clone(),
                    Some(field.data_type.clone()),
                    true,
                    None,
                );
                column.type_id = field
                    .data_type_id
                    .clone()
                    .or_else(|| self.resolve_type_reference(&field.data_type));
                inherited_columns.push(column);
            }
        }
        let mut inherited_generated_columns = std::collections::HashMap::new();
        let mut inherited_check_constraints: std::collections::HashMap<
            String,
            (Vec<String>, String),
        > = std::collections::HashMap::new();
        let like_dependency_edges = Vec::new();
        let like_identity_columns = Vec::new();
        let like_generated_columns = Vec::new();
        let mut like_check_constraints = Vec::new();
        let like_indexes = Vec::new();
        let like_extended_statistics = Vec::new();
        let partition_foreign_keys = Vec::new();
        for parent_id in &create.inherits {
            self.ensure_relation_target(
                parent_id,
                |kind| kind.is_table_like(),
                format!("inheritance parent relation '{}' does not exist", parent_id),
                format!("inheritance parent '{}' is not a table", parent_id),
            )?;
            if self
                .local
                .graph
                .check_inheritance_cycle(parent_id, &create.id)
            {
                return Err(MutationResult::conflict(format!(
                    "inheriting '{}' into '{}' would create an inheritance cycle",
                    parent_id, create.id
                )));
            }
            let Some(RelationOverlay::Present(parent)) = self.local.relations.get(parent_id) else {
                return Err(self.unresolved(EvidenceCode::UnknownObjectState));
            };
            if create.partition_strategy.is_some() {
                return Err(MutationResult::conflict(format!(
                    "cannot create partitioned table \"{}\" as inheritance child of \"{}\"",
                    create.id, parent_id
                )));
            }
            if parent.partition_type.is_some() || self.is_partition_child(parent_id) {
                return Err(MutationResult::conflict(format!(
                    "cannot inherit from partitioned table or partition \"{}\"",
                    parent_id
                )));
            }
            sources_complete &= parent.columns_complete;
            for column in &parent.columns {
                // Two parents may contribute the same column; PostgreSQL keeps
                // it only when the types and defaults agree, and NOT NULL is the
                // stricter of the two.
                if !inherited_names.insert(column.name.clone()) {
                    let existing = inherited_columns
                        .iter_mut()
                        .find(|candidate: &&mut crate::_internal::model::column::Column| {
                            candidate.name == column.name
                        })
                        .expect("an inherited name always has a column");
                    let compatible_type = match (
                        existing.type_id.as_ref(),
                        column.type_id.as_ref(),
                        existing.data_type.as_deref(),
                        column.data_type.as_deref(),
                    ) {
                        (Some(left), Some(right), _, _) => {
                            left == right && existing.type_modifier == column.type_modifier
                        }
                        (_, _, Some(left), Some(right)) => {
                            let l = crate::_internal::model::data_type::TypeIdentity::from_syntax(
                                &ParsedDataType::parse(left, self.builtin_types()),
                            );
                            let r = crate::_internal::model::data_type::TypeIdentity::from_syntax(
                                &ParsedDataType::parse(right, self.builtin_types()),
                            );
                            let same_base = if !l.is_unknown() && !r.is_unknown() {
                                l == r
                            } else {
                                left.trim().eq_ignore_ascii_case(right.trim())
                            };
                            same_base && existing.type_modifier == column.type_modifier
                        }
                        _ => false,
                    };
                    if !compatible_type
                        || (existing.default.is_some()
                            && column.default.is_some()
                            && existing.default != column.default)
                    {
                        return Err(MutationResult::conflict(format!(
                            "inherited column '{}' has incompatible parent definitions",
                            column.name
                        )));
                    }
                    existing.is_nullable &= column.is_nullable;
                    if existing.default.is_none() {
                        existing.default = column.default.clone();
                        existing.default_expr_text = column.default_expr_text.clone();
                    }
                    continue;
                }
                inherited_columns.push(column.clone());
            }
            for (column, generated) in &parent.generated_columns {
                if let Some(existing) = inherited_generated_columns.get(column)
                    && existing != generated
                {
                    return Err(MutationResult::conflict(format!(
                        "inherited generated column '{}' has incompatible parent definitions",
                        column
                    )));
                }
                inherited_generated_columns.insert(column.clone(), generated.clone());
            }
            for constraint in self.local.constraints.values().filter(|constraint| {
                constraint.table_id == *parent_id
                    && matches!(constraint.kind, ConstraintKind::Check)
            }) {
                let Some(definition) = constraint.definition.as_deref() else {
                    return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                };
                let Some(columns) =
                    self.local
                        .graph
                        .edges()
                        .iter()
                        .find_map(|edge| match &edge.kind {
                            DependencyKind::ConstraintDependency {
                                constraint_name,
                                columns,
                            } if edge.dependent == *parent_id
                                && edge.referenced == *parent_id
                                && constraint_name == &constraint.name =>
                            {
                                Some(columns.clone())
                            }
                            _ => None,
                        })
                else {
                    return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                };
                if let Some((_, existing)) = inherited_check_constraints.get(&constraint.name)
                    && Self::normalized_constraint_expression(existing)
                        != Self::normalized_constraint_expression(definition)
                {
                    return Err(MutationResult::conflict(format!(
                        "inherited CHECK constraint '{}' has incompatible parent definitions",
                        constraint.name
                    )));
                }
                inherited_check_constraints
                    .insert(constraint.name.clone(), (columns, definition.to_string()));
            }
        }
        like_check_constraints.extend(inherited_check_constraints.iter().map(
            |(name, (columns, definition))| (name.clone(), columns.clone(), definition.clone()),
        ));
        Ok(CreateTableSources {
            inherited_columns,
            sources_complete,
            inherited_names,
            inherited_generated_columns,
            inherited_check_constraints,
            like_dependency_edges,
            like_identity_columns,
            like_generated_columns,
            like_check_constraints,
            like_indexes,
            like_extended_statistics,
            partition_foreign_keys,
        })
    }

    /// Phase 2: Expands `LIKE` clauses and `PARTITION OF` parent columns, constraints, indexes, and foreign keys.
    fn expand_create_table_like_and_partition_sources(
        &mut self,
        create: &CreateTable,
        sources: &mut CreateTableSources,
    ) -> Result<(), MutationResult> {
        let CreateTableSources {
            inherited_columns,
            sources_complete,
            inherited_names,
            inherited_generated_columns,
            like_dependency_edges,
            like_identity_columns,
            like_generated_columns,
            like_check_constraints,
            like_indexes,
            like_extended_statistics,
            partition_foreign_keys,
            ..
        } = sources;
        let mut reserved_statistics_ids = HashSet::new();
        // An unadorned LIKE copies only names, types, and NOT NULL markers.
        // Each selected property is copied independently, matching PostgreSQL's
        // `INCLUDING` contract without inventing unrelated catalog objects.
        for like_source in &create.like_sources {
            let source_id = &like_source.relation;
            // A composite type is also a valid row type, so LIKE can copy its
            // fields even though it is not a relation.
            if !self.relation_is_present(source_id)
                && let Some(crate::_internal::model::types::TypeOverlay::Present(
                    crate::_internal::model::types::TypeState {
                        kind: crate::_internal::model::types::TypeKind::Composite { fields },
                        ..
                    },
                )) = self.local.types.get(source_id)
            {
                for field in fields {
                    if !inherited_names.insert(field.name.clone()) {
                        return Err(MutationResult::conflict(format!(
                            "column '{}' is copied from more than one source",
                            field.name
                        )));
                    }
                    inherited_columns.push(
                        crate::_internal::model::column::Column::migration_created(
                            field.name.clone(),
                            Some(field.data_type.clone()),
                            true,
                            None,
                        ),
                    );
                }
                continue;
            }
            self.ensure_relation_target(
                source_id,
                |kind| {
                    matches!(
                        kind,
                        RelationKind::Table | RelationKind::View | RelationKind::MaterializedView
                    )
                },
                format!("LIKE source relation '{}' does not exist", source_id),
                format!(
                    "LIKE source '{}' cannot provide a table row type",
                    source_id
                ),
            )?;
            let Some(RelationOverlay::Present(source)) = self.local.relations.get(source_id) else {
                return Err(self.unresolved(EvidenceCode::UnknownObjectState));
            };
            let source = source.clone();
            *sources_complete &= source.columns_complete;
            if like_source.properties.statistics {
                for statistics in source.extended_statistics.values() {
                    let id = self.next_generated_statistics_name_avoiding(
                        &create.id.schema,
                        &create.id.name,
                        &statistics.columns,
                        &reserved_statistics_ids,
                    );
                    reserved_statistics_ids.insert(id.clone());
                    let mut cloned = statistics.clone();
                    cloned.id = id;
                    // LIKE copies the statistics definition, while PostgreSQL
                    // initializes the new object's target independently.
                    cloned.target = None;
                    cloned.owner = self
                        .local
                        .current_role_known
                        .then(|| ObjectId::new("", &self.local.current_role));
                    like_extended_statistics.push(cloned);
                }
            }
            if like_source.properties.generated || like_source.properties.defaults {
                like_dependency_edges.extend(self.local.graph.edges().iter().filter_map(|edge| {
                    if edge.dependent != *source_id {
                        return None;
                    }
                    match &edge.kind {
                        DependencyKind::ColumnGeneratedFrom { .. }
                            if like_source.properties.generated =>
                        {
                            Some(DependencyEdge::new(
                                create.id.clone(),
                                create.id.clone(),
                                edge.kind.clone(),
                            ))
                        }
                        DependencyKind::ColumnDefaultOnSequence { .. }
                        | DependencyKind::ColumnDefaultOnRoutine { .. }
                            if like_source.properties.defaults =>
                        {
                            Some(DependencyEdge::new(
                                create.id.clone(),
                                edge.referenced.clone(),
                                edge.kind.clone(),
                            ))
                        }
                        _ => None,
                    }
                }));
            }
            if like_source.properties.identity {
                for (column, generation) in &source.identity_columns {
                    let Some(parameters) = self.local.sequences.values().find_map(|overlay| {
                        let SequenceOverlay::Present(sequence) = overlay else {
                            return None;
                        };
                        (sequence.kind == SequenceKind::Identity
                            && sequence.owned_by.as_ref()
                                == Some(&(source_id.clone(), column.clone())))
                        .then(|| sequence.parameters.clone())
                    }) else {
                        return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                    };
                    like_identity_columns.push((column.clone(), *generation, parameters));
                }
            }
            if like_source.properties.generated {
                like_generated_columns.extend(
                    source
                        .generated_columns
                        .iter()
                        .map(|(column, state)| (column.clone(), state.clone())),
                );
            }
            if like_source.properties.constraints {
                let source_checks: Vec<ConstraintState> = self
                    .local
                    .constraints
                    .values()
                    .filter(|constraint| {
                        constraint.table_id == *source_id
                            && matches!(constraint.kind, ConstraintKind::Check)
                    })
                    .cloned()
                    .collect();
                for constraint in source_checks {
                    let Some(columns) = self.local.graph.edges().iter().find_map(|edge| {
                        if edge.dependent != *source_id || edge.referenced != *source_id {
                            return None;
                        }
                        match &edge.kind {
                            DependencyKind::ConstraintDependency {
                                constraint_name,
                                columns,
                            } if constraint_name == &constraint.name => Some(columns.clone()),
                            _ => None,
                        }
                    }) else {
                        return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                    };
                    let Some(definition) = constraint.definition.clone() else {
                        return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                    };
                    like_check_constraints.push((constraint.name.clone(), columns, definition));
                }
            }
            if like_source.properties.indexes {
                let source_constraints: Vec<ConstraintState> = self
                    .local
                    .constraints
                    .values()
                    .filter(|constraint| constraint.table_id == *source_id)
                    .cloned()
                    .collect();
                let mut copied_constraints = HashSet::new();
                for edge in self.local.graph.edges().iter().filter(|edge| {
                    edge.referenced == *source_id
                        && matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                }) {
                    let constraint = source_constraints
                        .iter()
                        .find(|constraint| {
                            constraint.backing_index.as_ref() == Some(&edge.dependent)
                        })
                        .and_then(|constraint| {
                            let columns = self.local.graph.edges().iter().find_map(|key_edge| {
                                if key_edge.dependent != *source_id
                                    || key_edge.referenced != *source_id
                                {
                                    return None;
                                }
                                match &key_edge.kind {
                                    DependencyKind::ConstraintOnRelation {
                                        constraint_name,
                                        columns,
                                        ..
                                    }
                                    | DependencyKind::ConstraintDependency {
                                        constraint_name,
                                        columns,
                                    } if constraint_name == &constraint.name => {
                                        Some(columns.clone())
                                    }
                                    _ => None,
                                }
                            })?;
                            copied_constraints.insert(constraint.name.clone());
                            Some((constraint.kind, columns))
                        });
                    like_indexes.push((edge.kind.clone(), constraint));
                }
                for constraint in source_constraints.into_iter().filter(|constraint| {
                    matches!(
                        constraint.kind,
                        ConstraintKind::PrimaryKey
                            | ConstraintKind::Unique
                            | ConstraintKind::Exclusion
                    ) && !copied_constraints.contains(&constraint.name)
                }) {
                    let Some((columns, is_key)) =
                        self.local.graph.edges().iter().find_map(|edge| {
                            if edge.dependent != *source_id || edge.referenced != *source_id {
                                return None;
                            }
                            match &edge.kind {
                                DependencyKind::ConstraintOnRelation {
                                    constraint_name,
                                    columns,
                                    ..
                                } if constraint_name == &constraint.name => {
                                    Some((columns.clone(), true))
                                }
                                DependencyKind::ConstraintDependency {
                                    constraint_name,
                                    columns,
                                } if constraint_name == &constraint.name => {
                                    Some((columns.clone(), false))
                                }
                                _ => None,
                            }
                        })
                    else {
                        return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                    };
                    let is_unique = matches!(
                        constraint.kind,
                        ConstraintKind::PrimaryKey | ConstraintKind::Unique
                    );
                    like_indexes.push((
                        DependencyKind::IndexOnRelation {
                            definition: IndexDefinition {
                                method: is_key.then(|| "btree".to_string()),
                                keys: index_keys(columns.clone()),
                                included: index_keys(Vec::new()),
                                expression_keys: 0,
                                unique: is_unique,
                                nulls_not_distinct: Some(false),
                                predicate: IndexPredicate::None,
                                // An exclusion constraint's backing index carries
                                // operators, procedures and possibly expressions
                                // the constraint columns do not record.
                                unestablished: !is_key,
                                valid: true,
                                ready: true,
                                live: true,
                            },
                            dependency_columns: columns.clone(),
                            dependency_columns_known: true,
                            is_concurrent: false,
                            is_immediate: true,
                            eligibility_known: true,
                        },
                        Some((constraint.kind, columns)),
                    ));
                }
            }
            for source_column in &source.columns {
                if !inherited_names.insert(source_column.name.clone()) {
                    return Err(MutationResult::conflict(format!(
                        "column '{}' is copied from more than one source relation",
                        source_column.name
                    )));
                }
                let mut column = source_column.clone();
                if !like_source.properties.defaults {
                    column.default = None;
                    column.default_expr_text = None;
                }
                if !like_source.properties.storage {
                    column.storage = None;
                }
                if !like_source.properties.compression {
                    column.compression = None;
                }
                column.statistics_target = None;
                column.options.clear();
                if !like_source.properties.generated {
                    column.generated = Some(false);
                }
                inherited_columns.push(column);
            }
        }

        if let Some(parent_id) = &create.partition_of {
            self.ensure_relation_target(
                parent_id,
                |kind| *kind == RelationKind::Table,
                format!("partition parent relation '{}' does not exist", parent_id),
                format!("partition parent '{}' is not a table", parent_id),
            )?;
            let Some(RelationOverlay::Present(parent)) = self.local.relations.get(parent_id) else {
                unreachable!("partition parent presence was checked above")
            };
            *sources_complete &= parent.columns_complete;
            if parent.partition_type.is_none() {
                return Err(MutationResult::conflict(format!(
                    "partition parent '{}' is not partitioned",
                    parent_id
                )));
            }
            // A partition takes the parent's columns and CHECK constraints;
            // parent indexes become templates for the child's attached indexes.
            for column in &parent.columns {
                if !inherited_names.insert(column.name.clone()) {
                    return Err(MutationResult::conflict(format!(
                        "partition column '{}' conflicts with another table source",
                        column.name
                    )));
                }
                inherited_columns.push(column.clone());
            }
            inherited_generated_columns.extend(parent.generated_columns.clone());

            let parent_constraints: Vec<ConstraintState> = self
                .local
                .constraints
                .values()
                .filter(|constraint| constraint.table_id == *parent_id)
                .cloned()
                .collect();
            for constraint in parent_constraints
                .iter()
                .filter(|constraint| matches!(constraint.kind, ConstraintKind::Check))
            {
                let Some(definition) = constraint.definition.clone() else {
                    return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                };
                let Some(columns) =
                    self.local
                        .graph
                        .edges()
                        .iter()
                        .find_map(|edge| match &edge.kind {
                            DependencyKind::ConstraintDependency {
                                constraint_name,
                                columns,
                            } if edge.dependent == *parent_id
                                && edge.referenced == *parent_id
                                && constraint_name == &constraint.name =>
                            {
                                Some(columns.clone())
                            }
                            _ => None,
                        })
                else {
                    return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                };
                like_check_constraints.push((constraint.name.clone(), columns, definition));
            }

            for edge in self.local.graph.edges().iter().filter(|edge| {
                edge.referenced == *parent_id
                    && matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
            }) {
                let constraint = parent_constraints
                    .iter()
                    .find(|constraint| constraint.backing_index.as_ref() == Some(&edge.dependent))
                    .and_then(|constraint| {
                        let columns =
                            self.local
                                .graph
                                .edges()
                                .iter()
                                .find_map(|key_edge| match &key_edge.kind {
                                    DependencyKind::ConstraintOnRelation {
                                        constraint_name,
                                        columns,
                                        ..
                                    }
                                    | DependencyKind::ConstraintDependency {
                                        constraint_name,
                                        columns,
                                    } if key_edge.dependent == *parent_id
                                        && key_edge.referenced == *parent_id
                                        && constraint_name == &constraint.name =>
                                    {
                                        Some(columns.clone())
                                    }
                                    _ => None,
                                })?;
                        Some((constraint.kind, columns))
                    });
                like_indexes.push((edge.kind.clone(), constraint));
            }

            partition_foreign_keys.extend(self.local.graph.edges().iter().filter_map(|edge| {
                let DependencyKind::ForeignKey {
                    constraint_name: Some(name),
                    ..
                } = &edge.kind
                else {
                    return None;
                };
                (edge.dependent == *parent_id).then(|| (name.clone(), edge.clone()))
            }));
        }
        Ok(())
    }

    /// Phase 3: Validates declared columns, generated expressions, table key constraints, and foreign-key targets.
    fn validate_create_table_columns_and_fks(
        &mut self,
        create: &CreateTable,
        sources: &CreateTableSources,
    ) -> Result<Vec<Vec<String>>, MutationResult> {
        let inherited_columns = &sources.inherited_columns;
        let inherited_generated_columns = &sources.inherited_generated_columns;
        let mut column_names = sources.inherited_names.clone();
        let mut explicit_names = HashSet::new();
        for column in &create.columns {
            if !explicit_names.insert(column.name.clone()) {
                return Err(MutationResult::conflict(format!(
                    "column \"{}\" specified more than once",
                    column.name
                )));
            }
            if create.of_type.is_some() {
                if matches!(
                    column.generation,
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                        | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                ) {
                    return Err(MutationResult::conflict(
                        "generated columns are not supported on typed tables".to_string(),
                    ));
                }
                if matches!(
                    column.generation,
                    crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                        | crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault
                ) {
                    return Err(MutationResult::conflict(
                        "identity columns are not supported on typed tables".to_string(),
                    ));
                }
            }
            if (create.of_type.is_some() || create.partition_of.is_some() || column.ty.is_none())
                && !inherited_columns
                    .iter()
                    .any(|candidate| candidate.name == column.name)
            {
                return Err(MutationResult::conflict(format!(
                    "column \"{}\" does not exist",
                    column.name
                )));
            }
            if !column_names.insert(column.name.clone()) {
                let Some(inherited) = inherited_columns
                    .iter()
                    .find(|candidate| candidate.name == column.name)
                else {
                    return Err(MutationResult::conflict(format!(
                        "column \"{}\" specified more than once",
                        column.name
                    )));
                };
                let compatible = match (inherited.data_type.as_deref(), column.ty.as_deref()) {
                    (_, None) => create.of_type.is_some() || create.partition_of.is_some(),
                    (Some(left), Some(right)) => {
                        let parsed_left = ParsedDataType::parse(left, self.builtin_types());
                        let parsed_right = ParsedDataType::parse(right, self.builtin_types());
                        let l = crate::_internal::model::data_type::TypeIdentity::from_syntax(
                            &parsed_left,
                        );
                        let r = crate::_internal::model::data_type::TypeIdentity::from_syntax(
                            &parsed_right,
                        );
                        let same_base = if !l.is_unknown() && !r.is_unknown() {
                            l == r
                        } else {
                            left.trim().eq_ignore_ascii_case(right.trim())
                        };
                        let right_mod = parsed_right.atttypmod();
                        let left_mod = inherited.type_modifier.or_else(|| parsed_left.atttypmod());
                        let same_mod = if left_mod.is_some() || right_mod.is_some() {
                            left_mod == right_mod
                        } else {
                            parsed_left.raw_typmods() == parsed_right.raw_typmods()
                        };
                        same_base && same_mod
                    }
                    _ => false,
                };
                if !compatible {
                    return Err(MutationResult::conflict(format!(
                        "column '{}' conflicts with an inherited column type",
                        column.name
                    )));
                }
                let parent_generated = inherited_generated_columns.get(&column.name);
                let child_generated = match column.generation {
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored => {
                        Some(crate::_internal::model::relation::GeneratedColumnKind::Stored)
                    }
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual => {
                        Some(crate::_internal::model::relation::GeneratedColumnKind::Virtual)
                    }
                    _ => None,
                };
                if let Some(parent_gen) = parent_generated {
                    if column.default.is_some() && child_generated.is_none() {
                        return Err(MutationResult::conflict(format!(
                            "column \"{}\" inherits from generated column but specifies default",
                            column.name
                        )));
                    }
                    if matches!(
                        column.generation,
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                            | crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault
                    ) {
                        return Err(MutationResult::conflict(format!(
                            "column \"{}\" inherits from generated column but specifies identity",
                            column.name
                        )));
                    }
                    if let Some(child_kind) = child_generated
                        && child_kind != parent_gen.kind
                    {
                        return Err(MutationResult::conflict(format!(
                            "column \"{}\" inherits from generated column of different kind",
                            column.name
                        )));
                    }
                } else if child_generated.is_some() {
                    return Err(MutationResult::conflict(format!(
                        "child column \"{}\" specifies generation expression",
                        column.name
                    )));
                }
            }
        }
        if column_names.len() > 1600 {
            return Err(MutationResult::conflict(
                "tables can have at most 1600 columns".to_string(),
            ));
        }
        let declared_generated_names: HashSet<&str> = create
            .columns
            .iter()
            .filter(|c| {
                matches!(
                    c.generation,
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                        | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                )
            })
            .map(|c| c.name.as_str())
            .collect();
        let mut virtual_generated_names: HashSet<&str> = create
            .columns
            .iter()
            .filter(|c| {
                matches!(
                    c.generation,
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                )
            })
            .map(|c| c.name.as_str())
            .collect();
        for (col_name, gen_col) in inherited_generated_columns {
            if gen_col.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual {
                virtual_generated_names.insert(col_name.as_str());
            }
        }
        for (col_name, gen_col) in &sources.like_generated_columns {
            if gen_col.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual {
                virtual_generated_names.insert(col_name.as_str());
            }
        }
        for column in &create.columns {
            if matches!(
                column.generation,
                crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
            ) {
                if column
                    .ty
                    .as_deref()
                    .is_some_and(|ty| self.type_is_domain(ty))
                {
                    return Err(MutationResult::conflict(format!(
                        "virtual generated column \"{}\" cannot have a domain type",
                        column.name
                    )));
                }
                if column.is_primary_key {
                    return Err(MutationResult::conflict(format!(
                        "primary key constraints on virtual generated columns are not supported (column \"{}\")",
                        column.name
                    )));
                }
                if column.is_unique {
                    return Err(MutationResult::conflict(format!(
                        "unique constraints on virtual generated columns are not supported (column \"{}\")",
                        column.name
                    )));
                }
            }
            if column.default.is_some()
                && matches!(
                    column.generation,
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                        | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                )
            {
                return Err(MutationResult::conflict(format!(
                    "both default and generation expression specified for column \"{}\" of table \"{}\"",
                    column.name, create.id
                )));
            }
            let Some(expr) = &column.generated_expr else {
                continue;
            };
            if self.expr_calls_non_immutable_function(expr) {
                return Err(MutationResult::conflict(format!(
                    "generation expression for column \"{}\" is not immutable",
                    column.name
                )));
            }
            let Some(references) = expr.referenced_columns() else {
                return Err(self.unresolved_statement(EvidenceCode::UnsupportedSemantics));
            };
            if let Some(reference) = references.iter().find(|reference| {
                *reference == &column.name
                    || !column_names.contains(*reference)
                    || declared_generated_names.contains(reference.as_str())
                    || inherited_generated_columns.contains_key(*reference)
                    || sources
                        .like_generated_columns
                        .iter()
                        .any(|(gcol, _)| gcol == *reference)
            }) {
                return Err(MutationResult::conflict(format!(
                    "generated expression for '{}.{}' references invalid column '{}'",
                    create.id, column.name, reference
                )));
            }
        }
        let primary_declarations = create
            .columns
            .iter()
            .filter(|column| column.is_primary_key)
            .count()
            + create
                .table_constraints
                .iter()
                .filter(|constraint| matches!(constraint, TableConstraintFact::PrimaryKey { .. }))
                .count();
        if primary_declarations > 1 {
            return Err(MutationResult::conflict(
                "multiple primary keys for table are not allowed".to_string(),
            ));
        }
        if create.partition_strategy.is_some() {
            for column in &create.columns {
                if column.is_primary_key
                    && let Some(conflict) = Self::validate_partitioned_unique_key(
                        &create.id,
                        create.partition_by.as_deref(),
                        &create.partition_keys,
                        std::slice::from_ref(&column.name),
                        "PRIMARY KEY",
                    )
                {
                    return Err(conflict);
                }
                if column.is_unique
                    && let Some(conflict) = Self::validate_partitioned_unique_key(
                        &create.id,
                        create.partition_by.as_deref(),
                        &create.partition_keys,
                        std::slice::from_ref(&column.name),
                        "UNIQUE",
                    )
                {
                    return Err(conflict);
                }
            }
        }
        for constraint in &create.table_constraints {
            match constraint {
                TableConstraintFact::Check {
                    columns,
                    columns_complete,
                    no_inherit,
                    ..
                } => {
                    if *no_inherit && create.partition_strategy.is_some() {
                        return Err(MutationResult::conflict(format!(
                            "cannot define CHECK constraint with NO INHERIT on partitioned table \"{}\"",
                            create.id
                        )));
                    }
                    if *columns_complete
                        && sources.sources_complete
                        && !create.as_select
                        && let Some(missing) = columns
                            .iter()
                            .find(|c| *c != &create.id.name && !column_names.contains(*c))
                    {
                        return Err(MutationResult::conflict(format!(
                            "column \"{missing}\" referenced in CHECK constraint does not exist on relation \"{}\"",
                            create.id
                        )));
                    }
                    continue;
                }
                TableConstraintFact::NotNull {
                    column, no_inherit, ..
                } => {
                    if *no_inherit && create.partition_strategy.is_some() {
                        return Err(MutationResult::conflict(format!(
                            "cannot define NOT NULL constraint with NO INHERIT on partitioned table \"{}\"",
                            create.id
                        )));
                    }
                    if sources.sources_complete
                        && !create.as_select
                        && !column_names.contains(column)
                    {
                        return Err(MutationResult::conflict(format!(
                            "column \"{column}\" referenced in NOT NULL constraint does not exist on relation \"{}\"",
                            create.id
                        )));
                    }
                    continue;
                }
                TableConstraintFact::Exclude {
                    columns,
                    referenced_columns,
                    columns_complete,
                    not_enforced,
                    ..
                } => {
                    if *not_enforced {
                        return Err(MutationResult::conflict(
                            "exclusion constraints cannot be marked NOT ENFORCED".to_string(),
                        ));
                    }
                    if create.partition_strategy.is_some() {
                        return Err(MutationResult::conflict(format!(
                            "exclusion constraints are not supported on partitioned tables (\"{}\")",
                            create.id
                        )));
                    }
                    if *columns_complete
                        && sources.sources_complete
                        && !create.as_select
                        && let Some(missing) = columns
                            .iter()
                            .chain(referenced_columns.iter())
                            .find(|c| *c != &create.id.name && !column_names.contains(*c))
                    {
                        return Err(MutationResult::conflict(format!(
                            "column \"{missing}\" referenced in EXCLUDE constraint does not exist on relation \"{}\"",
                            create.id
                        )));
                    }
                    continue;
                }
                TableConstraintFact::PrimaryKey { .. } | TableConstraintFact::Unique { .. } => {}
            }
            let (columns, without_overlaps, kind_label) = match constraint {
                TableConstraintFact::PrimaryKey {
                    columns,
                    without_overlaps,
                    ..
                } => (columns, *without_overlaps, "PRIMARY KEY"),
                TableConstraintFact::Unique {
                    columns,
                    without_overlaps,
                    ..
                } => (columns, *without_overlaps, "UNIQUE"),
                _ => unreachable!(),
            };
            if columns.is_empty() {
                return Err(MutationResult::conflict(
                    "key constraint must name at least one column".to_string(),
                ));
            }
            let mut key_columns = HashSet::new();
            for column in columns {
                if !key_columns.insert(column) {
                    return Err(MutationResult::conflict(format!(
                        "column '{}' appears more than once in a key constraint",
                        column
                    )));
                }
                if !column_names.contains(column) {
                    return Err(MutationResult::conflict(format!(
                        "constraint references column '{}' which does not exist on relation '{}'",
                        column, create.id
                    )));
                }
                if virtual_generated_names.contains(column.as_str()) {
                    return Err(MutationResult::conflict(format!(
                        "{kind_label} constraints on virtual generated columns are not supported (column \"{column}\")"
                    )));
                }
            }
            if without_overlaps && let Some(last_col) = columns.last() {
                let col_ty = create
                    .columns
                    .iter()
                    .find(|c| c.name == *last_col && c.ty.is_some())
                    .and_then(|c| c.ty.as_deref())
                    .or_else(|| {
                        inherited_columns
                            .iter()
                            .find(|c| c.name == *last_col)
                            .and_then(|c| c.data_type.as_deref())
                    });
                if let Some(ty) = col_ty
                    && self.type_is_range_or_multirange(ty) == Some(false)
                {
                    return Err(MutationResult::conflict(format!(
                        "column \"{last_col}\" in WITHOUT OVERLAPS constraint must be a range or multirange type (got {ty})"
                    )));
                }
            }
            if create.partition_strategy.is_some()
                && let Some(conflict) = Self::validate_partitioned_unique_key(
                    &create.id,
                    create.partition_by.as_deref(),
                    &create.partition_keys,
                    columns,
                    kind_label,
                )
            {
                return Err(conflict);
            }
        }

        let mut effective_fk_target_columns = Vec::with_capacity(create.foreign_keys.len());
        for fk in &create.foreign_keys {
            if fk.from_columns.is_empty() {
                return Err(MutationResult::conflict(format!(
                    "foreign key on relation '{}' has no source columns",
                    create.id
                )));
            }
            if !fk.to_columns.is_empty() && fk.from_columns.len() != fk.to_columns.len() {
                return Err(MutationResult::conflict(format!(
                    "foreign key on '{}' has {} source columns but {} referenced columns",
                    create.id,
                    fk.from_columns.len(),
                    fk.to_columns.len()
                )));
            }
            let mut source_columns = HashSet::new();
            if let Some(column) = fk
                .from_columns
                .iter()
                .find(|column| !source_columns.insert(column.as_str()))
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key on '{}' repeats source column '{}'",
                    create.id, column
                )));
            }
            let mut target_columns = HashSet::new();
            if let Some(column) = fk
                .to_columns
                .iter()
                .find(|column| !target_columns.insert(column.as_str()))
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key on '{}' repeats referenced column '{}'",
                    create.id, column
                )));
            }
            if let Some(column) = fk
                .from_columns
                .iter()
                .find(|name| !column_names.contains(*name))
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key column '{}' does not exist on relation '{}'",
                    column, create.id
                )));
            }
            let target_columns: HashSet<String> = if fk.to_table == create.id {
                column_names.iter().cloned().collect()
            } else {
                self.ensure_relation_target(
                    &fk.to_table,
                    |kind| *kind == RelationKind::Table,
                    format!(
                        "foreign key references relation '{}' which does not exist",
                        fk.to_table
                    ),
                    format!(
                        "foreign key references '{}' which is not a table",
                        fk.to_table
                    ),
                )?;
                let Some(RelationOverlay::Present(parent)) = self.local.relations.get(&fk.to_table)
                else {
                    return Err(self.unresolved(EvidenceCode::UnknownObjectState));
                };
                parent
                    .columns
                    .iter()
                    .map(|column| column.name.clone())
                    .collect()
            };
            // A scoped/programmatic legacy baseline may omit column facts while
            // retaining the relation identity.  Do not turn that absence into
            // a false column conflict; key/index eligibility is checked
            // separately and remains conservative.
            if let Some(action) = &fk.unsupported_period_action {
                return Err(MutationResult::conflict(format!(
                    "unsupported {action} action for foreign key constraint using PERIOD"
                )));
            }
            let target_columns_known =
                !self.baseline_relation_is_known(&fk.to_table) || !target_columns.is_empty();
            if target_columns_known
                && let Some(column) = fk
                    .to_columns
                    .iter()
                    .find(|name| !target_columns.contains(*name))
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key references column '{}.{}' which does not exist",
                    fk.to_table, column
                )));
            }
            let target_keys = if fk.to_table == create.id {
                let mut keys = Vec::new();
                if primary_declarations == 1 {
                    let columns = create
                        .table_constraints
                        .iter()
                        .find_map(|constraint| match constraint {
                            TableConstraintFact::PrimaryKey { columns, .. } => {
                                Some(columns.clone())
                            }
                            _ => None,
                        })
                        .unwrap_or_else(|| {
                            create
                                .columns
                                .iter()
                                .filter(|column| column.is_primary_key)
                                .map(|column| column.name.clone())
                                .collect()
                        });
                    keys.push((columns, true));
                }
                keys.extend(create.table_constraints.iter().filter_map(
                    |constraint| match constraint {
                        TableConstraintFact::Unique { columns, .. } => {
                            Some((columns.clone(), false))
                        }
                        _ => None,
                    },
                ));
                keys.extend(
                    create
                        .columns
                        .iter()
                        .filter(|column| column.is_unique)
                        .map(|column| (vec![column.name.clone()], false)),
                );
                Some(keys)
            } else {
                self.unique_keys_for_relation(&fk.to_table)
            };
            let referenced_columns = if fk.to_columns.is_empty() {
                let primary_keys: Vec<&Vec<String>> = target_keys
                    .as_ref()
                    .map(|keys| {
                        keys.iter()
                            .filter_map(|(columns, primary)| primary.then_some(columns))
                            .collect()
                    })
                    .unwrap_or_default();
                if target_keys.is_some() && primary_keys.len() != 1 {
                    return Err(MutationResult::conflict(format!(
                        "foreign key on '{}' omits referenced columns but target '{}' has no single primary key",
                        create.id, fk.to_table
                    )));
                }
                primary_keys.first().cloned().cloned().unwrap_or_default()
            } else {
                fk.to_columns.clone()
            };
            if let Some(col) = fk
                .from_columns
                .iter()
                .find(|col| virtual_generated_names.contains(col.as_str()))
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key constraints on virtual generated columns are not supported (column \"{col}\")"
                )));
            }
            if fk.to_table == create.id {
                if let Some(col) = referenced_columns
                    .iter()
                    .find(|col| virtual_generated_names.contains(col.as_str()))
                {
                    return Err(MutationResult::conflict(format!(
                        "foreign key constraints referencing virtual generated columns are not supported (column \"{col}\")"
                    )));
                }
            } else if let Some(RelationOverlay::Present(parent)) =
                self.local.relations.get(&fk.to_table)
                && let Some(col) = referenced_columns.iter().find(|col| {
                    parent.generated_columns.get(*col).is_some_and(|g| {
                        g.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual
                    })
                })
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key constraints referencing virtual generated columns are not supported (column \"{col}\")"
                )));
            }
            effective_fk_target_columns.push(referenced_columns.clone());
            if let Some(keys) = target_keys.as_ref()
                && !keys
                    .iter()
                    .any(|(columns, _)| columns == &referenced_columns)
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key on '{}' references columns on '{}' that are not backed by a primary key or unique key",
                    create.id, fk.to_table
                )));
            } else if target_keys.is_none() {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
            let source_types: Vec<Option<(Option<ObjectId>, Option<String>)>> = fk
                .from_columns
                .iter()
                .map(|column| {
                    create
                        .columns
                        .iter()
                        .find(|candidate| candidate.name == *column && candidate.ty.is_some())
                        .map(|state| {
                            (
                                state
                                    .ty
                                    .as_deref()
                                    .and_then(|raw| self.resolve_type_reference(raw)),
                                state.ty.clone(),
                            )
                        })
                        .or_else(|| {
                            inherited_columns
                                .iter()
                                .find(|candidate| candidate.name == *column)
                                .map(|state| (state.type_id.clone(), state.data_type.clone()))
                        })
                })
                .collect();
            let target_types: Vec<Option<(Option<ObjectId>, Option<String>)>> = if fk.to_table
                == create.id
            {
                referenced_columns
                    .iter()
                    .map(|column| {
                        create
                            .columns
                            .iter()
                            .find(|candidate| candidate.name == *column && candidate.ty.is_some())
                            .map(|state| {
                                (
                                    state
                                        .ty
                                        .as_deref()
                                        .and_then(|raw| self.resolve_type_reference(raw)),
                                    state.ty.clone(),
                                )
                            })
                            .or_else(|| {
                                inherited_columns
                                    .iter()
                                    .find(|candidate| candidate.name == *column)
                                    .map(|state| (state.type_id.clone(), state.data_type.clone()))
                            })
                    })
                    .collect()
            } else {
                self.local
                    .relations
                    .get(&fk.to_table)
                    .and_then(|overlay| match overlay {
                        RelationOverlay::Present(parent) => Some(
                            referenced_columns
                                .iter()
                                .map(|column| {
                                    parent.get_column(column).map(|state| {
                                        (state.type_id.clone(), state.data_type.clone())
                                    })
                                })
                                .collect(),
                        ),
                        RelationOverlay::Dropped => None,
                    })
                    .unwrap_or_default()
            };
            // Missing type evidence is not a mismatch: taint instead of
            // rejecting a statement PostgreSQL may accept.
            let mut type_evidence_unknown = false;
            let type_mismatch =
                source_types
                    .iter()
                    .zip(&target_types)
                    .any(|(source, target)| match (source, target) {
                        (Some((Some(source_id), _)), Some((Some(target_id), _))) => {
                            source_id != target_id
                        }
                        (Some((_, Some(source_ty))), Some((_, Some(target_ty)))) => {
                            !source_ty.trim().eq_ignore_ascii_case(target_ty.trim())
                        }
                        _ => {
                            type_evidence_unknown = true;
                            false
                        }
                    });
            if type_mismatch {
                let incompatible = source_types.iter().zip(&target_types).any(|(s, t)| {
                    if let (Some((_, Some(st))), Some((_, Some(tt)))) = (s, t) {
                        let sf = self.fk_comparable_type_family(st);
                        let tf = self.fk_comparable_type_family(tt);
                        !sf.is_empty() && !tf.is_empty() && sf != tf
                    } else {
                        false
                    }
                });
                if incompatible {
                    return Err(MutationResult::conflict(format!(
                        "foreign key constraint on '{}' cannot be implemented: incompatible column types",
                        create.id
                    )));
                }
                return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
            }
            if type_evidence_unknown {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
        }
        Ok(effective_fk_target_columns)
    }

    /// Phase 4: Reserves implicit sequence names, constraint names, and `LIKE` index identifiers before mutating state.
    fn reserve_create_table_sequences_and_constraint_names(
        &mut self,
        create: &CreateTable,
        sources: &mut CreateTableSources,
    ) -> Result<CreateTableReservations, MutationResult> {
        let like_identity_columns = &sources.like_identity_columns;
        let like_check_constraints = &sources.like_check_constraints;
        let partition_foreign_keys = &sources.partition_foreign_keys;
        let inherited_check_constraints = &sources.inherited_check_constraints;
        let like_indexes = std::mem::take(&mut sources.like_indexes);
        let resolved_persistence = match create.persistence {
            PersistenceMutation::Permanent => {
                crate::_internal::model::relation::Persistence::Permanent
            }
            PersistenceMutation::Temporary => {
                crate::_internal::model::relation::Persistence::Temporary
            }
            PersistenceMutation::Unlogged => {
                crate::_internal::model::relation::Persistence::Unlogged
            }
        };

        // PostgreSQL chooses all implicit sequence names before the
        // table becomes visible. Reserve them up front so a collision
        // or malformed statement cannot leave partial local state.
        let mut reserved_sequences = HashSet::new();
        let mut implicit_sequences = Vec::new();
        for column in &create.columns {
            let kind = match column.generation {
                crate::_internal::analysis::facts::ColumnGeneration::Serial => {
                    Some(SequenceKind::SerialLike)
                }
                crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                | crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault => {
                    Some(SequenceKind::Identity)
                }
                crate::_internal::analysis::facts::ColumnGeneration::Ordinary
                | crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual => None,
            };
            if let Some(kind) = kind {
                let sequence_id = column
                    .identity_sequence
                    .as_ref()
                    .and_then(|options| options.sequence_name.clone())
                    .unwrap_or_else(|| {
                        self.next_implicit_sequence_id(
                            &create.id,
                            &column.name,
                            &reserved_sequences,
                        )
                    });
                if self.relation_namespace_is_taken(&sequence_id)
                    || reserved_sequences.contains(&sequence_id)
                {
                    return Err(MutationResult::conflict(format!(
                        "relation '{}' already exists",
                        sequence_id
                    )));
                }
                let parameters = if kind == SequenceKind::SerialLike {
                    Self::default_column_sequence_parameters(
                        column.ty.as_deref(),
                        &resolved_persistence,
                    )
                } else {
                    Self::identity_sequence_parameters(
                        column.ty.as_deref(),
                        &resolved_persistence,
                        column.identity_sequence.as_ref(),
                    )?
                };
                reserved_sequences.insert(sequence_id.clone());
                implicit_sequences.push((sequence_id, column.name.clone(), kind, parameters));
            }
        }
        for (column, _, parameters) in like_identity_columns {
            let sequence_id =
                self.next_implicit_sequence_id(&create.id, column, &reserved_sequences);
            reserved_sequences.insert(sequence_id.clone());
            implicit_sequences.push((
                sequence_id,
                column.clone(),
                SequenceKind::Identity,
                parameters.clone(),
            ));
        }

        // Resolve every constraint name before mutating the relation. PostgreSQL
        // rejects duplicate names atomically, while a state map would otherwise
        // silently overwrite the earlier inline constraint.
        let mut reserved_constraint_names = HashSet::new();
        let mut reserved_index_ids = HashSet::new();
        for (name, _, _) in like_check_constraints {
            if !reserved_constraint_names.insert(name.clone()) {
                return Err(MutationResult::conflict(format!(
                    "constraint '{}' is copied more than once",
                    name
                )));
            }
        }
        for (name, _) in partition_foreign_keys {
            if !reserved_constraint_names.insert(name.clone()) {
                return Err(MutationResult::conflict(format!(
                    "constraint '{}' is inherited more than once",
                    name
                )));
            }
        }
        let primary_key_name = create
            .columns
            .iter()
            .find(|column| column.is_primary_key)
            .map(|column| column.primary_key_constraint_name.clone())
            .or_else(|| {
                create.table_constraints.iter().find_map(|constraint| {
                    if let TableConstraintFact::PrimaryKey {
                        constraint_name, ..
                    } = constraint
                    {
                        Some(constraint_name.clone())
                    } else {
                        None
                    }
                })
            });
        let primary_key_constraint_name = primary_key_name.map(|explicit_name| {
            explicit_name.unwrap_or_else(|| {
                self.next_generated_relation_name_avoiding(
                    &create.id.schema,
                    &create.id.name,
                    None,
                    "pkey",
                    &reserved_index_ids,
                )
                .name
            })
        });
        if let Some(name) = &primary_key_constraint_name
            && !reserved_constraint_names.insert(name.clone())
        {
            return Err(MutationResult::conflict(format!(
                "constraint '{}' is specified more than once",
                name
            )));
        }
        if let Some(name) = &primary_key_constraint_name {
            let index_id = ObjectId::new(&create.id.schema, name);
            if self.relation_namespace_is_taken(&index_id) {
                return Err(MutationResult::conflict(format!(
                    "relation '{}' already exists",
                    index_id
                )));
            }
            reserved_index_ids.insert(index_id);
        }

        let unique_constraints = create
            .columns
            .iter()
            .filter(|column| column.is_unique)
            .map(|column| {
                (
                    column.unique_constraint_name.clone(),
                    vec![column.name.clone()],
                    false,
                    column.unique_is_deferrable,
                )
            })
            .chain(create.table_constraints.iter().filter_map(|constraint| {
                if let TableConstraintFact::Unique {
                    constraint_name,
                    columns,
                    without_overlaps,
                    is_deferrable,
                    ..
                } = constraint
                {
                    Some((
                        constraint_name.clone(),
                        columns.clone(),
                        *without_overlaps,
                        *is_deferrable,
                    ))
                } else {
                    None
                }
            }))
            .collect::<Vec<_>>();
        let mut unique_constraint_names = Vec::with_capacity(unique_constraints.len());
        for (explicit_name, columns, without_overlaps, is_deferrable) in &unique_constraints {
            let name = explicit_name.clone().unwrap_or_else(|| {
                self.next_generated_relation_name_avoiding(
                    &create.id.schema,
                    &create.id.name,
                    Some(&columns.join("_")),
                    "key",
                    &reserved_index_ids,
                )
                .name
            });
            if !reserved_constraint_names.insert(name.clone()) {
                return Err(MutationResult::conflict(format!(
                    "constraint '{}' is specified more than once",
                    name
                )));
            }
            let index_id = ObjectId::new(&create.id.schema, &name);
            if self.relation_namespace_is_taken(&index_id) {
                return Err(MutationResult::conflict(format!(
                    "relation '{}' already exists",
                    index_id
                )));
            }
            reserved_index_ids.insert(index_id);
            unique_constraint_names.push((
                name,
                columns.clone(),
                *without_overlaps,
                *is_deferrable,
            ));
        }

        let mut foreign_key_constraint_names = Vec::with_capacity(create.foreign_keys.len());
        for fk in &create.foreign_keys {
            let name = fk.constraint_name.clone().unwrap_or_else(|| {
                self.next_generated_constraint_name_avoiding(
                    &create.id,
                    &create.id.name,
                    Some(&fk.from_columns.join("_")),
                    "fkey",
                    &reserved_constraint_names,
                )
            });
            if !reserved_constraint_names.insert(name.clone()) {
                return Err(MutationResult::conflict(format!(
                    "constraint '{}' is specified more than once",
                    name
                )));
            }
            foreign_key_constraint_names.push(name);
        }

        let mut inline_constraint_names = Vec::new();
        for constraint in &create.table_constraints {
            let (
                kind,
                explicit_name,
                name_hint,
                label,
                definition,
                columns,
                referenced_columns,
                columns_complete,
                not_enforced,
            ) = match constraint {
                TableConstraintFact::Check {
                    constraint_name,
                    name_hint,
                    definition,
                    columns,
                    columns_complete,
                    not_enforced,
                    ..
                } => (
                    ConstraintKind::Check,
                    constraint_name,
                    name_hint.clone(),
                    "check",
                    Some(definition.clone()),
                    columns.clone(),
                    Vec::new(),
                    *columns_complete,
                    *not_enforced,
                ),
                TableConstraintFact::NotNull {
                    constraint_name,
                    column,
                    ..
                } => (
                    ConstraintKind::NotNull,
                    constraint_name,
                    Some(column.clone()),
                    "not_null",
                    Some(format!("NOT NULL {column}")),
                    vec![column.clone()],
                    Vec::new(),
                    true,
                    false,
                ),
                TableConstraintFact::Exclude {
                    constraint_name,
                    columns,
                    referenced_columns,
                    columns_complete,
                    ..
                } => (
                    ConstraintKind::Exclusion,
                    constraint_name,
                    (*columns_complete).then(|| columns.join("_")),
                    "excl",
                    None,
                    columns.clone(),
                    referenced_columns.clone(),
                    *columns_complete,
                    false,
                ),
                _ => continue,
            };
            let name = explicit_name.clone().unwrap_or_else(|| {
                if matches!(&kind, ConstraintKind::Exclusion) {
                    self.next_generated_relation_name_avoiding(
                        &create.id.schema,
                        &create.id.name,
                        name_hint.as_deref(),
                        label,
                        &reserved_index_ids,
                    )
                    .name
                } else {
                    self.next_generated_constraint_name_avoiding(
                        &create.id,
                        &create.id.name,
                        name_hint.as_deref(),
                        label,
                        &reserved_constraint_names,
                    )
                }
            });
            if !reserved_constraint_names.insert(name.clone()) {
                if matches!(&kind, ConstraintKind::Check)
                    && inherited_check_constraints.get(&name).is_some_and(
                        |(_, inherited_definition)| {
                            definition.as_deref().is_some_and(|definition| {
                                Self::normalized_constraint_expression(definition)
                                    == Self::normalized_constraint_expression(inherited_definition)
                            })
                        },
                    )
                {
                    continue;
                }
                return Err(MutationResult::conflict(format!(
                    "constraint '{}' is specified more than once",
                    name
                )));
            }
            let backing_index = if matches!(&kind, ConstraintKind::Exclusion) {
                let index_id = ObjectId::new(&create.id.schema, &name);
                if self.relation_namespace_is_taken(&index_id) {
                    return Err(MutationResult::conflict(format!(
                        "relation '{}' already exists",
                        index_id
                    )));
                }
                reserved_index_ids.insert(index_id.clone());
                Some(index_id)
            } else {
                None
            };
            inline_constraint_names.push((
                kind,
                name,
                definition,
                columns,
                referenced_columns,
                columns_complete,
                backing_index,
                not_enforced,
            ));
        }

        let mut like_index_plans = Vec::new();
        for (index_kind, constraint) in like_indexes {
            if create.partition_by.is_some()
                && let DependencyKind::IndexOnRelation { definition, .. } = &index_kind
                && definition.unique
            {
                let constraint_label = match &constraint {
                    Some((ConstraintKind::PrimaryKey, _)) => "PRIMARY KEY",
                    _ => "UNIQUE",
                };
                if let Some(conflict) = Self::validate_partitioned_unique_key(
                    &create.id,
                    create.partition_by.as_deref(),
                    &create.partition_keys,
                    &definition.key_column_names(),
                    constraint_label,
                ) {
                    return Err(conflict);
                }
            }
            let (name2, label) = match &constraint {
                Some((ConstraintKind::PrimaryKey, _)) => (None, "pkey"),
                Some((ConstraintKind::Unique, columns)) => (Some(columns.join("_")), "key"),
                Some((ConstraintKind::Exclusion, columns)) => (Some(columns.join("_")), "excl"),
                Some(_) => unreachable!("LIKE INDEXES clones only index-backed constraints"),
                None => {
                    let columns = match &index_kind {
                        DependencyKind::IndexOnRelation { definition, .. } => {
                            definition.key_column_names().join("_")
                        }
                        _ => unreachable!("LIKE index plan must contain an index edge"),
                    };
                    ((!columns.is_empty()).then_some(columns), "idx")
                }
            };
            let index_id = loop {
                let candidate = self.next_generated_relation_name_avoiding(
                    &create.id.schema,
                    &create.id.name,
                    name2.as_deref(),
                    label,
                    &reserved_index_ids,
                );
                if constraint.is_none() || !reserved_constraint_names.contains(&candidate.name) {
                    break candidate;
                }
                reserved_index_ids.insert(candidate);
            };
            reserved_index_ids.insert(index_id.clone());
            if constraint.is_some() {
                reserved_constraint_names.insert(index_id.name.clone());
            }
            like_index_plans.push((index_id, index_kind, constraint));
        }
        Ok(CreateTableReservations {
            resolved_persistence,
            implicit_sequences,
            primary_key_constraint_name,
            unique_constraint_names,
            foreign_key_constraint_names,
            inline_constraint_names,
            like_index_plans,
        })
    }

    /// Phase 5: Materializes and inserts the new `RelationState` into the local relation overlay.
    fn materialize_create_table_relation(
        &mut self,
        create: &CreateTable,
        sources: &mut CreateTableSources,
        reservations: &CreateTableReservations,
    ) -> Result<(u64, Vec<String>), MutationResult> {
        let inherited_columns = std::mem::take(&mut sources.inherited_columns);
        let sources_complete = sources.sources_complete;
        let like_identity_columns = &sources.like_identity_columns;
        let inherited_generated_columns = std::mem::take(&mut sources.inherited_generated_columns);
        let like_generated_columns = std::mem::take(&mut sources.like_generated_columns);
        let like_extended_statistics = std::mem::take(&mut sources.like_extended_statistics);
        let resolved_persistence = reservations.resolved_persistence.clone();
        let implicit_sequences = &reservations.implicit_sequences;
        self.snapshot_relation(&create.id);

        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        let generation = self.local.generation_counter;

        if let (Some(parent_id), Some(bound_str)) = (&create.partition_of, &create.partition_bound)
            && self.validate_partition_bound_for_parent(parent_id, &create.id, bound_str)?
        {
            self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Statement);
        }
        // Without authoritative absence, CREATE TABLE IF NOT EXISTS may be a no-op on a
        // populated pre-existing table, so do not assume 0 rows or current-tx creation.
        let locally_dropped = matches!(
            self.local.relations.get(&create.id),
            Some(RelationOverlay::Dropped)
        );
        let may_already_exist = create.if_not_exists
            && !matches!(create.persistence, PersistenceMutation::Temporary)
            && !locally_dropped
            && !self.relation_absence_is_authoritative(&create.id);
        let initial_estimated_rows = if create.as_select || may_already_exist {
            None
        } else {
            Some(0)
        };
        let created_tx_depth = if may_already_exist {
            0
        } else {
            self.local.transactions.len()
        };
        let mut rel_state = RelationState::new(
            create.id.clone(),
            ObjectId::new("", &self.local.current_role),
            generation,
            initial_estimated_rows,
            RelationKind::Table,
            resolved_persistence,
            created_tx_depth,
        );
        if matches!(create.persistence, PersistenceMutation::Temporary) {
            self.note_temp_object_created();
        }
        rel_state.on_commit = create.on_commit.map(|action| match action {
            crate::_internal::analysis::mutations::OnCommitMutation::PreserveRows => {
                crate::_internal::model::relation::OnCommitAction::PreserveRows
            }
            crate::_internal::analysis::mutations::OnCommitMutation::DeleteRows => {
                crate::_internal::model::relation::OnCommitAction::DeleteRows
            }
            crate::_internal::analysis::mutations::OnCommitMutation::Drop => {
                crate::_internal::model::relation::OnCommitAction::Drop
            }
        });
        rel_state.of_type = create.of_type.clone();
        rel_state.access_method = create.access_method.clone();
        rel_state.tablespace = create.tablespace.clone();
        rel_state.columns = inherited_columns;
        rel_state.columns_complete =
            sources_complete && (!create.as_select || create.as_select_columns_known);
        rel_state.identity_columns.extend(
            like_identity_columns
                .iter()
                .map(|(column, generation, _)| (column.clone(), *generation)),
        );
        if let Some(parent_id) = &create.partition_of
            && let Some(RelationOverlay::Present(parent)) = self.local.relations.get(parent_id)
        {
            rel_state.identity_columns.extend(
                parent
                    .identity_columns
                    .iter()
                    .map(|(column, generation)| (column.clone(), *generation)),
            );
            rel_state.column_collations.extend(
                parent
                    .column_collations
                    .iter()
                    .map(|(column, collation)| (column.clone(), collation.clone())),
            );
        }
        for parent_id in &create.inherits {
            if let Some(RelationOverlay::Present(parent)) = self.local.relations.get(parent_id) {
                for (column, collation) in &parent.column_collations {
                    rel_state
                        .column_collations
                        .entry(column.clone())
                        .or_insert_with(|| collation.clone());
                }
            }
        }
        for col in &create.columns {
            if let Some(coll) = &col.collation {
                rel_state
                    .column_collations
                    .insert(col.name.clone(), coll.clone());
            }
        }
        rel_state.generated_columns = inherited_generated_columns;
        rel_state.generated_columns.extend(like_generated_columns);
        rel_state.extended_statistics.extend(
            like_extended_statistics
                .into_iter()
                .map(|statistics| (statistics.id.clone(), statistics)),
        );

        if create.as_select && !create.as_select_columns_known {
            // CTAS derives its columns from a query that is intentionally not
            // represented in the current fact model. Keep the relation
            // identity for the destructive-operation rule, but make later
            // column-targeting transitions conservative.
            self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
        }

        rel_state.partition_type = create.partition_strategy.as_deref().map(str::to_uppercase);
        rel_state.partition_by = create.partition_by.clone();
        rel_state.partition_keys = create.partition_keys.clone();
        rel_state.partition_bound = create
            .partition_bound
            .as_deref()
            .map(canonical_partition_bound);

        let pk_columns: HashSet<&str> = create
            .table_constraints
            .iter()
            .filter_map(|tc| {
                if let TableConstraintFact::PrimaryKey { columns, .. } = tc {
                    Some(columns.iter().map(|s| s.as_str()))
                } else {
                    None
                }
            })
            .flatten()
            .collect();
        let table_not_null_columns: HashSet<&str> = create
            .table_constraints
            .iter()
            .filter_map(|tc| {
                if let TableConstraintFact::NotNull { column, .. } = tc {
                    Some(column.as_str())
                } else {
                    None
                }
            })
            .collect();

        for column in &mut rel_state.columns {
            if pk_columns.contains(column.name.as_str())
                || table_not_null_columns.contains(column.name.as_str())
            {
                column.is_nullable = false;
            }
        }
        let mut not_null_columns: Vec<String> = rel_state
            .columns
            .iter()
            .filter(|column| !column.is_nullable)
            .map(|column| column.name.clone())
            .collect();
        for col in &create.columns {
            if let Some(ty) = &col.ty
                && let Some(conflict) = self.check_declared_type(ty)
            {
                return Err(conflict);
            }
            if let Some(default_expr) = &col.default {
                self.validate_default_expr_calls(default_expr)?;
            }
            let is_pk = col.is_primary_key || pk_columns.contains(col.name.as_str());
            let is_table_nn = table_not_null_columns.contains(col.name.as_str());
            if (col.not_null || is_pk || is_table_nn) && !not_null_columns.contains(&col.name) {
                not_null_columns.push(col.name.clone());
            }
            rel_state.apply_column_action(&ColumnAction::Add {
                name: col.name.clone(),
                data_type: col.ty.clone(),
                not_null: col.not_null || is_pk || is_table_nn,
                default: col.default.clone(),
            });
            if let Some(column) = rel_state
                .columns
                .iter_mut()
                .find(|column| column.name == col.name)
            {
                column.is_nullable &= !(col.not_null || is_pk || is_table_nn);
                if col.default.is_some() {
                    column.default = RelationState::normalize_column_default(&col.default);
                    column.default_expr_text = None;
                }
            }
            if let Some(column) = rel_state
                .columns
                .iter_mut()
                .find(|column| column.name == col.name)
            {
                column.type_id = column
                    .data_type
                    .as_deref()
                    .and_then(|raw| self.resolve_type_reference(raw));
                if col.type_modifier.is_some() {
                    column.type_modifier = col.type_modifier;
                }
                if matches!(
                    col.generation,
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                        | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                ) {
                    column.generated = Some(true);
                }
            }
            if matches!(
                col.generation,
                crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                    | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
            ) {
                rel_state.generated_columns.insert(
                    col.name.clone(),
                    crate::_internal::model::relation::GeneratedColumnState {
                        kind: match col.generation {
                            crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored => {
                                crate::_internal::model::relation::GeneratedColumnKind::Stored
                            }
                            crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual => {
                                crate::_internal::model::relation::GeneratedColumnKind::Virtual
                            }
                            _ => unreachable!("generated kind checked above"),
                        },
                        expression: col.generated_expr_sql.clone(),
                    },
                );
            }
            if matches!(
                col.generation,
                crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                    | crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault
            ) {
                rel_state.identity_columns.insert(
                    col.name.clone(),
                    match col.generation {
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways => {
                            crate::_internal::model::relation::IdentityGeneration::Always
                        }
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault => {
                            crate::_internal::model::relation::IdentityGeneration::ByDefault
                        }
                        _ => unreachable!("identity generation checked above"),
                    },
                );
            }
        }

        for column in &rel_state.columns {
            let parent_count = create
                .inherits
                .iter()
                .chain(create.partition_of.iter())
                .filter(|parent| {
                    matches!(self.local.relations.get(*parent),
                    Some(RelationOverlay::Present(relation)) if relation.has_column(&column.name))
                })
                .count() as u32;
            let is_local = create.partition_of.is_none()
                && create.of_type.is_none()
                && (parent_count == 0
                    || create
                        .columns
                        .iter()
                        .any(|declared| declared.name == column.name));
            rel_state.column_inheritance.insert(
                column.name.clone(),
                crate::_internal::model::relation::ColumnInheritance {
                    parent_count,
                    is_local,
                },
            );
        }

        for (sequence_id, column_name, _, _) in implicit_sequences {
            if let Some(column) = rel_state
                .columns
                .iter_mut()
                .find(|column| column.name == *column_name)
            {
                column.default = Some(Self::sequence_nextval_default(sequence_id));
                column.default_expr_text = Some(format!(
                    "nextval('{}.{}'::regclass)",
                    sequence_id.schema, sequence_id.name
                ));
                column.is_nullable = false;
            }
        }

        self.local
            .relations
            .insert(create.id.clone(), RelationOverlay::Present(rel_state));
        Ok((generation, not_null_columns))
    }

    /// Phase 6: Commits `LIKE` edges/constraints/indexes, implicit sequences, table constraints, and partition clones.
    fn commit_create_table_constraints_indexes_and_edges(
        &mut self,
        create: &CreateTable,
        sources: CreateTableSources,
        reservations: CreateTableReservations,
        effective_fk_target_columns: Vec<Vec<String>>,
        not_null_columns: Vec<String>,
        generation: u64,
    ) -> MutationResult {
        let CreateTableSources {
            like_dependency_edges,
            like_check_constraints,
            partition_foreign_keys,
            ..
        } = sources;
        let CreateTableReservations {
            implicit_sequences,
            primary_key_constraint_name,
            unique_constraint_names,
            foreign_key_constraint_names,
            inline_constraint_names,
            like_index_plans,
            ..
        } = reservations;
        if !like_dependency_edges.is_empty() {
            self.snapshot_graph();
            for edge in like_dependency_edges {
                self.local.graph.add_edge(edge);
            }
        }

        for column in &create.columns {
            let Some(expr) = &column.generated_expr else {
                continue;
            };
            let Some(references) = expr.referenced_columns() else {
                self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Statement);
                continue;
            };
            self.snapshot_graph();
            for depends_on_column in references {
                self.local.graph.add_edge(DependencyEdge::new(
                    create.id.clone(),
                    create.id.clone(),
                    DependencyKind::ColumnGeneratedFrom {
                        column: column.name.clone(),
                        depends_on_column,
                    },
                ));
            }
        }

        for column in &not_null_columns {
            self.register_not_null_constraint(&create.id, column);
        }

        for (name, columns, definition) in like_check_constraints {
            self.snapshot_constraint(&create.id, &name);
            self.local.constraints.insert(
                (create.id.clone(), name.clone()),
                ConstraintState {
                    table_id: create.id.clone(),
                    name: name.clone(),
                    kind: ConstraintKind::Check,
                    validated: true,
                    enforced: true,
                    definition: Some(definition),
                    backing_index: None,
                },
            );
            self.snapshot_graph();
            self.local.graph.add_edge(DependencyEdge::new(
                create.id.clone(),
                create.id.clone(),
                DependencyKind::ConstraintDependency {
                    constraint_name: name,
                    columns,
                },
            ));
        }

        for (index_id, index_kind, constraint) in like_index_plans {
            self.snapshot_graph();
            self.local.graph.add_edge(DependencyEdge::new(
                index_id.clone(),
                create.id.clone(),
                index_kind,
            ));
            if let Some((kind, columns)) = constraint {
                let constraint_name = index_id.name.clone();
                self.snapshot_constraint(&create.id, &constraint_name);
                self.local.constraints.insert(
                    (create.id.clone(), constraint_name.clone()),
                    ConstraintState {
                        table_id: create.id.clone(),
                        name: constraint_name.clone(),
                        kind,
                        validated: true,
                        enforced: true,
                        definition: None,
                        backing_index: Some(index_id),
                    },
                );
                self.snapshot_graph();
                self.local.graph.add_edge(DependencyEdge::new(
                    create.id.clone(),
                    create.id.clone(),
                    match kind {
                        ConstraintKind::PrimaryKey | ConstraintKind::Unique => {
                            DependencyKind::ConstraintOnRelation {
                                constraint_name,
                                columns,
                                is_primary: matches!(kind, ConstraintKind::PrimaryKey),
                            }
                        }
                        ConstraintKind::Exclusion => DependencyKind::ConstraintDependency {
                            constraint_name,
                            columns,
                        },
                        _ => unreachable!("LIKE INDEXES clones only index-backed constraints"),
                    },
                ));
            }
        }

        for (sequence_id, column_name, kind, parameters) in implicit_sequences {
            self.snapshot_sequence(&sequence_id);
            self.snapshot_generation_counter();
            self.local.generation_counter += 1;
            let runtime =
                crate::_internal::model::sequence::SequenceRuntime::fresh(parameters.start_value);
            self.local.sequences.insert(
                sequence_id.clone(),
                SequenceOverlay::Present(SequenceState {
                    id: sequence_id.clone(),
                    owner: ObjectId::new("", &self.local.current_role),
                    owned_by: Some((create.id.clone(), column_name.clone())),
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
                create.id.clone(),
                DependencyKind::SequenceOwnedBy {
                    column: column_name,
                },
            ));
        }

        if let Some(name) = primary_key_constraint_name.clone() {
            let index_id = ObjectId::new(&create.id.schema, &name);
            self.snapshot_constraint(&create.id, &name);
            self.local.constraints.insert(
                (create.id.clone(), name.clone()),
                ConstraintState {
                    table_id: create.id.clone(),
                    name: name.clone(),
                    kind: ConstraintKind::PrimaryKey,
                    validated: true,
                    enforced: true,
                    definition: None,
                    backing_index: Some(index_id.clone()),
                },
            );
            let (columns, pk_without_overlaps, pk_is_deferrable) = create
                .table_constraints
                .iter()
                .find_map(|constraint| match constraint {
                    TableConstraintFact::PrimaryKey {
                        columns,
                        without_overlaps,
                        is_deferrable,
                        ..
                    } => Some((columns.clone(), *without_overlaps, *is_deferrable)),
                    _ => None,
                })
                .unwrap_or_else(|| {
                    let is_deferrable = create
                        .columns
                        .iter()
                        .any(|column| column.is_primary_key && column.primary_key_is_deferrable);
                    (
                        create
                            .columns
                            .iter()
                            .filter(|column| column.is_primary_key)
                            .map(|column| column.name.clone())
                            .collect(),
                        false,
                        is_deferrable,
                    )
                });
            self.snapshot_graph();
            self.local.graph.add_edge(DependencyEdge::new(
                index_id,
                create.id.clone(),
                Self::constraint_index_dependency(
                    columns,
                    true,
                    pk_without_overlaps,
                    pk_is_deferrable,
                ),
            ));
        }

        for (name, columns, without_overlaps, is_deferrable) in unique_constraint_names {
            let index_id = ObjectId::new(&create.id.schema, &name);
            self.snapshot_constraint(&create.id, &name);
            self.local.constraints.insert(
                (create.id.clone(), name.clone()),
                ConstraintState {
                    table_id: create.id.clone(),
                    name: name.clone(),
                    kind: ConstraintKind::Unique,
                    validated: true,
                    enforced: true,
                    definition: None,
                    backing_index: Some(index_id.clone()),
                },
            );
            self.snapshot_graph();
            self.local.graph.add_edge(DependencyEdge::new(
                index_id,
                create.id.clone(),
                Self::constraint_index_dependency(
                    columns.clone(),
                    true,
                    without_overlaps,
                    is_deferrable,
                ),
            ));
            self.local.graph.add_edge(DependencyEdge::new(
                create.id.clone(),
                create.id.clone(),
                DependencyKind::ConstraintOnRelation {
                    constraint_name: name,
                    columns,
                    is_primary: false,
                },
            ));
        }

        if let Some(parent_id) = &create.partition_of {
            self.snapshot_graph();
            self.local.graph.add_edge(DependencyEdge::new(
                create.id.clone(),
                parent_id.clone(),
                DependencyKind::PartitionOf,
            ));
            self.refresh_default_partition_constraints(parent_id);
        }
        for parent_id in &create.inherits {
            self.snapshot_graph();
            self.local.graph.add_edge(DependencyEdge::new(
                create.id.clone(),
                parent_id.clone(),
                DependencyKind::InheritanceOf,
            ));
        }

        if !create.foreign_keys.is_empty() {
            self.snapshot_graph();
        }

        for ((fk, constraint_name), referenced_columns) in create
            .foreign_keys
            .iter()
            .zip(foreign_key_constraint_names)
            .zip(effective_fk_target_columns)
        {
            self.snapshot_constraint(&create.id, &constraint_name);
            self.local.constraints.insert(
                (create.id.clone(), constraint_name.clone()),
                ConstraintState {
                    table_id: create.id.clone(),
                    name: constraint_name.clone(),
                    kind: ConstraintKind::ForeignKey,
                    validated: !fk.not_enforced,
                    enforced: !fk.not_enforced,
                    definition: None,
                    backing_index: None,
                },
            );
            if (fk.on_delete_cascade || fk.on_update_cascade)
                && let Some(RelationOverlay::Present(rel)) =
                    self.local.relations.get_mut(&create.id)
            {
                if fk.on_delete_cascade {
                    rel.on_delete_cascade_fks.insert(constraint_name.clone());
                }
                if fk.on_update_cascade {
                    rel.on_update_cascade_fks.insert(constraint_name.clone());
                }
            }
            self.local.graph.add_edge(DependencyEdge::new(
                create.id.clone(),
                fk.to_table.clone(),
                DependencyKind::ForeignKey {
                    constraint_name: Some(constraint_name),
                    from_columns: fk.from_columns.clone(),
                    to_columns: referenced_columns,
                    operator_evidence: None,
                    from_generation: generation,
                },
            ));
        }
        for (constraint_name, edge) in partition_foreign_keys {
            let (parent_is_cascade, parent_is_update_cascade, parent_validated, parent_enforced) =
                match &edge.kind {
                    DependencyKind::ForeignKey {
                        constraint_name: Some(parent_name),
                        ..
                    } => {
                        let (del_casc, upd_casc) = match self.local.relations.get(&edge.dependent) {
                            Some(RelationOverlay::Present(parent_rel)) => (
                                parent_rel.on_delete_cascade_fks.contains(parent_name),
                                parent_rel.on_update_cascade_fks.contains(parent_name),
                            ),
                            _ => (false, false),
                        };
                        let (val, enf) = self
                            .local
                            .constraints
                            .get(&(edge.dependent.clone(), parent_name.clone()))
                            .map_or((true, true), |c| (c.validated, c.enforced));
                        (del_casc, upd_casc, val, enf)
                    }
                    _ => (false, false, true, true),
                };
            let DependencyKind::ForeignKey {
                from_columns,
                to_columns,
                operator_evidence,
                ..
            } = edge.kind
            else {
                unreachable!("partition foreign-key plans contain only foreign keys")
            };
            self.snapshot_constraint(&create.id, &constraint_name);
            self.local.constraints.insert(
                (create.id.clone(), constraint_name.clone()),
                ConstraintState {
                    table_id: create.id.clone(),
                    name: constraint_name.clone(),
                    kind: ConstraintKind::ForeignKey,
                    validated: parent_validated,
                    enforced: parent_enforced,
                    definition: None,
                    backing_index: None,
                },
            );
            if (parent_is_cascade || parent_is_update_cascade)
                && let Some(RelationOverlay::Present(rel)) =
                    self.local.relations.get_mut(&create.id)
            {
                if parent_is_cascade {
                    rel.on_delete_cascade_fks.insert(constraint_name.clone());
                }
                if parent_is_update_cascade {
                    rel.on_update_cascade_fks.insert(constraint_name.clone());
                }
            }
            self.snapshot_graph();
            self.local.graph.add_edge(DependencyEdge::new(
                create.id.clone(),
                edge.referenced,
                DependencyKind::ForeignKey {
                    constraint_name: Some(constraint_name),
                    from_columns,
                    to_columns,
                    operator_evidence,
                    from_generation: generation,
                },
            ));
        }
        for (
            kind,
            name,
            definition,
            columns,
            referenced_columns,
            columns_complete,
            backing_index,
            not_enforced,
        ) in inline_constraint_names
        {
            let is_not_null = matches!(kind, ConstraintKind::NotNull);
            self.snapshot_constraint(&create.id, &name);
            self.local.constraints.insert(
                (create.id.clone(), name.clone()),
                ConstraintState {
                    table_id: create.id.clone(),
                    name: name.clone(),
                    kind,
                    validated: !not_enforced,
                    enforced: !not_enforced,
                    definition,
                    backing_index: backing_index.clone(),
                },
            );
            if let Some(index_id) = backing_index {
                self.snapshot_graph();
                self.local.graph.add_edge(DependencyEdge::new(
                    index_id,
                    create.id.clone(),
                    DependencyKind::IndexOnRelation {
                        definition: IndexDefinition {
                            method: None,
                            keys: index_keys(columns.clone()),
                            included: index_keys(Vec::new()),
                            expression_keys: 0,
                            unique: false,
                            nulls_not_distinct: Some(false),
                            predicate: IndexPredicate::None,
                            // An exclusion constraint's backing index shape is
                            // not established from the constraint columns alone.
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
                        dependency_columns_known: columns_complete,
                        is_concurrent: false,
                        is_immediate: true,
                        eligibility_known: false,
                    },
                ));
            }
            if is_not_null {
                self.snapshot_graph();
                self.local.graph.add_edge(DependencyEdge::new(
                    create.id.clone(),
                    create.id.clone(),
                    DependencyKind::ConstraintOnRelation {
                        constraint_name: name,
                        columns,
                        is_primary: false,
                    },
                ));
            } else if columns_complete {
                self.snapshot_graph();
                self.local.graph.add_edge(DependencyEdge::new(
                    create.id.clone(),
                    create.id.clone(),
                    DependencyKind::ConstraintDependency {
                        constraint_name: name,
                        columns: columns.into_iter().chain(referenced_columns).collect(),
                    },
                ));
            } else {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
        }
        if let Some(name) = primary_key_constraint_name {
            let columns = create
                .table_constraints
                .iter()
                .find_map(|constraint| match constraint {
                    TableConstraintFact::PrimaryKey { columns, .. } => Some(columns.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| {
                    create
                        .columns
                        .iter()
                        .filter(|column| column.is_primary_key)
                        .map(|column| column.name.clone())
                        .collect()
                });
            self.snapshot_graph();
            self.local.graph.add_edge(DependencyEdge::new(
                create.id.clone(),
                create.id.clone(),
                DependencyKind::ConstraintOnRelation {
                    constraint_name: name,
                    columns,
                    is_primary: true,
                },
            ));
        }
        if let Some(parent) = &create.partition_of {
            let generated_partition_constraint =
                self.local
                    .relations
                    .get(&create.id)
                    .and_then(|overlay| match overlay {
                        RelationOverlay::Present(relation) => Some(relation),
                        RelationOverlay::Dropped => None,
                    })
                    .and_then(|relation| {
                        let bound = relation.partition_bound.as_deref()?;
                        if bound.eq_ignore_ascii_case("DEFAULT") {
                            self.synthesize_default_partition_constraint(parent)
                        } else {
                            let strategy = self.local.relations.get(parent).and_then(
                                |overlay| match overlay {
                                    RelationOverlay::Present(parent) => {
                                        parent.partition_type.as_deref()
                                    }
                                    RelationOverlay::Dropped => None,
                                },
                            )?;
                            let keys = self.partition_key_columns(parent)?;
                            self.synthesize_partition_check(strategy, bound, &keys, relation)
                        }
                    });
            if generated_partition_constraint.is_some()
                && let Some(RelationOverlay::Present(relation)) =
                    self.local.relations.get_mut(&create.id)
            {
                relation.partition_constraint = generated_partition_constraint;
            }
            let result = self.clone_row_triggers_to_partition(parent, &create.id);
            debug_assert!(matches!(result, MutationResult::Applied));
            if !matches!(result, MutationResult::Applied) {
                return result;
            }
            // PostgreSQL creates and attaches the partition's indexes as part
            // of creating the partition, not as a separate step.
            self.ensure_partition_indexes_and_constraints(parent, &create.id);
        }
        for column in &create.columns {
            if let Some(ref default_expr) = column.default {
                let raw_routines = default_expr.extract_routine_refs();
                let has_nextval = Self::expression_contains_nextval(default_expr);
                if !raw_routines.is_empty() || has_nextval {
                    self.snapshot_graph_full();
                    if !raw_routines.is_empty() {
                        self.record_column_default_routine_deps(
                            &create.id,
                            &column.name,
                            &raw_routines,
                        );
                    }
                    if has_nextval {
                        self.record_column_default_sequence_deps(
                            &create.id,
                            &column.name,
                            default_expr,
                        );
                    }
                }
            }
        }
        MutationResult::Applied
    }
}
