//! State transitions for `CREATE INDEX`, `ALTER INDEX`, `DROP INDEX`, and `REINDEX`.
//!
//! Validates index access methods, key columns/expressions, collations, operator classes,
//! partial-index predicates, `CONCURRENTLY` transaction restrictions, and partitioned index attachments.

use super::index_topology::AttachRefusal;
use super::{AnalysisState, ConflictKind, MutationResult, ObjectLookup, RelationOverlay};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::facts::{IndexStatisticsColumn, StatisticsTarget};
use crate::_internal::analysis::graph::{DependencyEdge, DependencyKind};
use crate::_internal::analysis::mutations::{
    AlterIndexActionMutation, AlterIndexAllInTablespaceMutation, AlterIndexMutation, CreateIndex,
    DropIndex, ReindexTargetMutation, Rename,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::index::{IndexDefinition, index_keys};
use crate::_internal::model::relation::RelationKind;

type IndexLookup = ObjectLookup;

/// Smallest statistics target PostgreSQL accepts; -1 means the server default.
const SET_STATISTICS_MIN: i32 = -1;
/// Largest statistics target PostgreSQL stores without clamping.
const SET_STATISTICS_MAX: i32 = 10_000;

/// The database a `REINDEX` form names, or `None` when it names none.
///
/// Both `DATABASE` and `SYSTEM` carry an optional name that PostgreSQL
/// resolves against the session's database, so an omitted name is always the
/// current database and needs no check.
fn reindex_target_database_name(target: &ReindexTargetMutation) -> Option<&str> {
    match target {
        ReindexTargetMutation::Database(name) | ReindexTargetMutation::System(Some(name)) => {
            (!name.is_empty()).then_some(name.as_str())
        }
        _ => None,
    }
}

impl AnalysisState {
    pub(super) fn index_lookup(&self, id: &ObjectId) -> IndexLookup {
        if self.lookup_shadowed(id) {
            return IndexLookup::Unknown;
        }
        if self.local.graph.edges().iter().any(|edge| {
            matches!(edge.kind, DependencyKind::IndexOnRelation { .. }) && edge.dependent == *id
        }) {
            IndexLookup::Present
        } else if self
            .baseline_covers_family_object(id, crate::_internal::db::cache::CatalogFamily::Indexes)
        {
            IndexLookup::AuthoritativelyAbsent
        } else {
            IndexLookup::Unknown
        }
    }

    /// Create or replace a view and rebuild its dependency edges.
    pub(super) fn apply_create_index(&mut self, create: &CreateIndex) -> MutationResult {
        if create.concurrently && self.in_transaction() {
            return MutationResult::Conflict(ConflictKind::ConcurrentInTransaction);
        }
        if create.nulls_not_distinct
            && let Some(version) = self.pg_version().num()
            && version < 150_000
        {
            return MutationResult::conflict(format!(
                "NULLS NOT DISTINCT requires PostgreSQL 15 or later, but the baseline reports {version}"
            ));
        }
        if let Err(result) = self.ensure_creation_target(&create.id) {
            return result;
        }
        // `IF NOT EXISTS` guards the whole name, not just an index: PostgreSQL emits
        // a notice and skips whatever relation already holds the name.
        if create.if_not_exists && self.relation_namespace_is_taken(&create.id) {
            return MutationResult::NoOp;
        }
        if self.relation_namespace_is_taken(&create.id) {
            return MutationResult::conflict(format!("relation '{}' already exists", create.id));
        }
        if let Err(result) = self.ensure_relation_target(
            &create.table,
            |kind| matches!(kind, RelationKind::Table | RelationKind::MaterializedView),
            format!("index target relation '{}' does not exist", create.table),
            format!("index target '{}' cannot be indexed", create.table),
        ) {
            return result;
        }
        if let Some(ts) = &create.tablespace
            && let Err(result) = self.validate_tablespace(ts, false)
        {
            return result;
        }
        if let Some(am) = &create.using_method
            && let Err(result) = self
                .validate_access_method(am, crate::_internal::db::cache::AccessMethodKind::Index)
        {
            return result;
        }
        if self.local.collations_authoritative {
            for coll in create.key_collations.iter().flatten() {
                if !matches!(coll.name.as_str(), "default" | "C" | "POSIX" | "ucs_basic")
                    && self
                        .local
                        .collations
                        .resolve(coll, &self.local.search_path)
                        .is_none()
                {
                    return MutationResult::conflict(format!(
                        "collation \"{}\" does not exist",
                        coll.name
                    ));
                }
            }
        }
        if !create.options.is_empty() {
            let method_name = create.using_method.as_deref().unwrap_or("btree");
            if let Some(method) =
                crate::_internal::model::reloption::IndexMethod::from_name(method_name)
                && let Err(result) = self.validate_reloptions(
                    &create.options,
                    crate::_internal::analysis::mutations::ReloptionTarget::Index(method),
                    crate::_internal::model::reloption::ToastOptions::Ignored,
                )
            {
                return result;
            }
        }
        // PostgreSQL looks every named key and INCLUDE column up by name and
        // rejects an unknown one. An expression key is typed, not looked up,
        // and an incomplete column list cannot prove absence.
        let target_columns: Option<std::collections::HashSet<String>> =
            match self.local.relations.get(&create.table) {
                Some(RelationOverlay::Present(relation))
                    if relation.columns_complete
                        && (!self.baseline_relation_is_known(&create.table)
                            || !relation.columns.is_empty()) =>
                {
                    Some(
                        relation
                            .columns
                            .iter()
                            .map(|column| column.name.clone())
                            .collect(),
                    )
                }
                _ => None,
            };
        // Validate index access method capabilities
        if let Some(method_raw) = &create.using_method {
            let method = method_raw.to_ascii_lowercase();
            let builtin_am = matches!(
                method.as_str(),
                "btree"
                    | "hash"
                    | "gist"
                    | "spgist"
                    | "gin"
                    | "brin"
                    | "hnsw"
                    | "ivfflat"
                    | "rum"
                    | "bloom"
            );
            if !builtin_am
                && !self.local.access_methods.contains_key(method_raw)
                && self.local.access_methods_authoritative
            {
                return MutationResult::conflict(format!(
                    "access method \"{method_raw}\" does not exist"
                ));
            }
            if create.unique
                && matches!(method.as_str(), "hash" | "brin" | "gin" | "gist" | "spgist")
            {
                return MutationResult::conflict(format!(
                    "access method \"{method_raw}\" does not support unique indexes"
                ));
            }
            if !create.included_columns.is_empty()
                && matches!(method.as_str(), "hash" | "brin" | "gin" | "spgist")
            {
                return MutationResult::conflict(format!(
                    "access method \"{method_raw}\" does not support included columns"
                ));
            }
            if method == "hash"
                && create.key_columns.len()
                    + create
                        .key_expressions
                        .iter()
                        .filter(|e| e.is_some())
                        .count()
                    > 1
            {
                return MutationResult::conflict(
                    "access method \"hash\" does not support multicolumn indexes".to_string(),
                );
            }
            if method == "gin"
                && create.key_opclasses.iter().all(Option::is_none)
                && let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&create.table)
            {
                for col_name in &create.key_columns {
                    if let Some(ty) = rel
                        .get_column(col_name)
                        .and_then(|c| c.data_type.as_deref())
                    {
                        let low = ty.trim().to_ascii_lowercase();
                        if matches!(
                            low.as_str(),
                            "smallint"
                                | "int2"
                                | "integer"
                                | "int4"
                                | "int"
                                | "bigint"
                                | "int8"
                                | "real"
                                | "float4"
                                | "double precision"
                                | "float8"
                                | "boolean"
                                | "bool"
                                | "date"
                                | "uuid"
                                | "bytea"
                        ) {
                            return MutationResult::conflict(format!(
                                "data type {ty} has no default operator class for access method \"gin\""
                            ));
                        }
                    }
                }
            }
        }
        if let Some(columns) = &target_columns {
            for column in create.key_columns.iter().chain(&create.included_columns) {
                if !columns.contains(column) {
                    return MutationResult::conflict(format!("column \"{column}\" does not exist"));
                }
            }
            if let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&create.table) {
                for column in create.key_columns.iter().chain(&create.included_columns) {
                    if rel.generated_columns.get(column).is_some_and(|g| {
                        g.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual
                    }) {
                        return MutationResult::conflict(format!(
                            "indexes on virtual generated columns are not supported (column \"{column}\")"
                        ));
                    }
                }
            }
            if let crate::_internal::model::index::IndexPredicate::Parsed(pred_ir) =
                &create.predicate
                && let Some(pred_cols) = pred_ir.referenced_columns()
            {
                for col in pred_cols {
                    if !columns.contains(&col) {
                        return MutationResult::conflict(format!(
                            "column \"{col}\" does not exist"
                        ));
                    }
                }
            }
        }
        // Reject non-IMMUTABLE temporal-to-text casts in index expressions (depends on DateStyle/TimeZone)
        if let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&create.table) {
            fn has_non_immutable_temporal_cast(
                ir: &crate::_internal::analysis::expr_ir::ExprIr,
                rel: &crate::_internal::model::relation::RelationState,
            ) -> bool {
                match ir {
                    crate::_internal::analysis::expr_ir::ExprIr::Cast { expr, target_type } => {
                        let target_low = target_type.trim().to_ascii_lowercase();
                        if matches!(
                            target_low.as_str(),
                            "text" | "varchar" | "character varying" | "bpchar" | "char"
                        ) && let Some(cols) = expr.referenced_columns()
                            && cols.iter().any(|c| {
                                rel.get_column(c)
                                    .and_then(|col| col.data_type.as_deref())
                                    .is_some_and(|dt| {
                                        let l = dt.to_ascii_lowercase();
                                        l.contains("timestamp")
                                            || l == "date"
                                            || l.starts_with("time")
                                    })
                            })
                        {
                            return true;
                        }
                        has_non_immutable_temporal_cast(expr, rel)
                    }
                    crate::_internal::analysis::expr_ir::ExprIr::BinaryOp {
                        left, right, ..
                    } => {
                        has_non_immutable_temporal_cast(left, rel)
                            || has_non_immutable_temporal_cast(right, rel)
                    }
                    crate::_internal::analysis::expr_ir::ExprIr::UnaryOp { expr, .. } => {
                        has_non_immutable_temporal_cast(expr, rel)
                    }
                    crate::_internal::analysis::expr_ir::ExprIr::FunctionCall { args, .. } => {
                        args.iter().any(|a| has_non_immutable_temporal_cast(a, rel))
                    }
                    _ => false,
                }
            }
            if create
                .key_expressions
                .iter()
                .flatten()
                .any(|ir| has_non_immutable_temporal_cast(ir, rel))
            {
                return MutationResult::conflict(
                    "functions in index expression must be marked IMMUTABLE".to_string(),
                );
            }
        }
        if create.has_bare_literal_key {
            return MutationResult::conflict(
                "index key cannot be a bare constant literal".to_string(),
            );
        }
        if create
            .key_expressions
            .iter()
            .flatten()
            .any(|ir| self.expr_calls_non_immutable_function(ir))
            || matches!(
                &create.predicate,
                crate::_internal::model::index::IndexPredicate::Parsed(ir)
                    if self.expr_calls_non_immutable_function(ir)
            )
        {
            return MutationResult::conflict(
                "functions in index expression and index predicate must be marked IMMUTABLE"
                    .to_string(),
            );
        }
        if create.unique
            && let Some(RelationOverlay::Present(relation)) =
                self.local.relations.get(&create.table)
            && relation.partition_type.is_some()
            && let Some(conflict) = Self::validate_partitioned_unique_key(
                &create.table,
                relation.partition_by.as_deref(),
                &relation.partition_keys,
                &create.key_columns,
                "UNIQUE INDEX",
            )
        {
            return conflict;
        }
        if create.concurrently
            && self
                .local
                .relations
                .get(&create.table)
                .and_then(|overlay| match overlay {
                    RelationOverlay::Present(relation) => relation.partition_type.as_deref(),
                    RelationOverlay::Dropped => None,
                })
                .is_some()
        {
            return MutationResult::conflict(format!(
                "CREATE INDEX CONCURRENTLY cannot run on partitioned table '{}'",
                create.table
            ));
        }
        self.snapshot_graph();
        // `ON ONLY` declines recursion into partitions: the parent stays
        // invalid while partitions exist (indexcmds.c's INDEX_CREATE_INVALID),
        // and is valid with none to cover.
        let partitions: Vec<ObjectId> = self
            .local
            .graph
            .partitions_of(&create.table)
            .into_iter()
            .cloned()
            .collect();
        let declined = create.only && !partitions.is_empty();
        let kind = DependencyKind::IndexOnRelation {
            definition: IndexDefinition {
                method: create
                    .using_method
                    .clone()
                    .or_else(|| Some("btree".to_string())),
                keys: self.resolved_statement_index_keys(create),
                included: index_keys(create.included_columns.clone()),
                expression_keys: create
                    .key_expressions
                    .iter()
                    .filter(|key| key.is_some())
                    .count(),
                unique: create.unique,
                nulls_not_distinct: Some(create.nulls_not_distinct),
                predicate: create.predicate.clone(),
                unestablished: false,
                valid: !declined,
                ready: true,
                live: true,
            },
            dependency_columns: create
                .key_columns
                .iter()
                .chain(&create.included_columns)
                .cloned()
                .collect(),
            dependency_columns_known: create.key_expressions.iter().all(Option::is_none)
                && !create.predicate.has_predicate(),
            is_concurrent: create.concurrently,
            is_immediate: true,
            eligibility_known: true,
        };
        self.local.graph.add_edge(DependencyEdge::new(
            create.id.clone(),
            create.table.clone(),
            kind.clone(),
        ));
        if !declined && !partitions.is_empty() {
            for partition in &partitions {
                self.ensure_partition_index_child(
                    &create.id,
                    partition,
                    &kind,
                    super::index_topology::ChildReuseRule::Creation,
                );
            }
            // `DefineIndex` invalidates the parent when any partition's
            // resulting child is invalid; the children were ensured above, so
            // coverage is exactly the invalidate-parent check.
            let covered = self.index_is_fully_attached(&create.id);
            self.snapshot_graph_full();
            self.local
                .graph
                .update_index_definition(&create.id, |stored| stored.valid = covered);
        }
        MutationResult::Applied
    }

    /// Validates and applies `DROP INDEX`, rejecting `CONCURRENTLY` inside transactions or with `CASCADE`,
    /// blocking drops of constraint-backing or partition-child indexes, and removing the index edge.
    pub(super) fn apply_drop_index(&mut self, drop: &DropIndex) -> MutationResult {
        if drop.concurrently && self.in_transaction() {
            return MutationResult::Conflict(ConflictKind::ConcurrentInTransaction);
        }
        if drop.concurrently && drop.cascade {
            return MutationResult::conflict(
                "DROP INDEX CONCURRENTLY cannot use CASCADE".to_string(),
            );
        }
        for id in &drop.ids {
            if let Some(result) = self.extension_member_drop_conflict(
                crate::_internal::model::extension::ExtensionMemberKind::Index,
                id,
                "index",
            ) {
                return result;
            }
        }
        // PostgreSQL resolves every target before it applies a multi-index
        // DROP. Preflight the complete statement so a later invalid target
        // cannot leave an earlier index removed from simulated state.
        let mut targets = Vec::new();
        for id in &drop.ids {
            match self.index_lookup(id) {
                IndexLookup::Present => {
                    if !targets.contains(id) {
                        targets.push(id.clone());
                    }
                }
                IndexLookup::AuthoritativelyAbsent if drop.if_exists => {}
                IndexLookup::AuthoritativelyAbsent => {
                    return MutationResult::conflict(format!("index '{}' does not exist", id));
                }
                IndexLookup::Unknown => {
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                }
                IndexLookup::WrongKind | IndexLookup::Tombstone => {
                    unreachable!("indexes have no overlay kind or tombstone")
                }
            }
        }

        if targets.is_empty() {
            return MutationResult::NoOp;
        }

        if targets.iter().any(|id| {
            self.baseline_scoped_family_object(
                id,
                crate::_internal::db::cache::CatalogFamily::Indexes,
            )
        }) {
            // Scoped index rows do not yet carry a complete backing-constraint
            // identity or every external dependency, so PostgreSQL's DROP
            // INDEX conflict semantics cannot be proven from the partial
            // graph. Leave the baseline unchanged until index ownership
            // coverage is object-complete.
            return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
        }

        for id in &targets {
            let Some(index_edge) = self.local.graph.edges().iter().find(|edge| {
                matches!(edge.kind, DependencyKind::IndexOnRelation { .. }) && edge.dependent == *id
            }) else {
                return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
            };
            let referenced_table = self.local.graph.resolve_rename(&index_edge.referenced);
            let resolved_index = self.local.graph.resolve_rename(id);
            if drop.concurrently
                && self
                    .local
                    .relations
                    .get(referenced_table)
                    .and_then(|overlay| match overlay {
                        RelationOverlay::Present(relation) => relation.partition_type.as_deref(),
                        RelationOverlay::Dropped => None,
                    })
                    .is_some()
            {
                return MutationResult::conflict(format!(
                    "DROP INDEX CONCURRENTLY cannot run on partitioned index '{}'",
                    id
                ));
            }
            let unresolved_constraint = self.baseline_indexes.contains(id)
                && self
                    .local
                    .constraints
                    .iter()
                    .any(|((table, _), constraint)| {
                        self.local.graph.resolve_rename(table) == referenced_table
                            && matches!(
                                constraint.kind,
                                crate::_internal::model::constraint::ConstraintKind::PrimaryKey
                                    | crate::_internal::model::constraint::ConstraintKind::Unique
                                    | crate::_internal::model::constraint::ConstraintKind::Exclusion
                            )
                            && constraint.backing_index.is_none()
                    });
            if unresolved_constraint {
                return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
            }
            let backs_constraint = self
                .local
                .constraints
                .iter()
                .any(|((table, _), constraint)| {
                    self.local.graph.resolve_rename(table) == referenced_table
                        && constraint.backing_index.as_ref() == Some(resolved_index)
                });
            if backs_constraint {
                return MutationResult::conflict(format!(
                    "cannot drop index '{}' because a constraint requires it",
                    id
                ));
            }
            if matches!(
                index_edge.kind,
                DependencyKind::IndexOnRelation {
                    eligibility_known: false,
                    ..
                }
            ) {
                return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
            }
        }
        // An attached child index cannot be dropped on its own. PostgreSQL
        // refuses unconditionally here: CASCADE does not help and IF EXISTS
        // does not downgrade it. A statement that drops the parent too is
        // exempt, because PostgreSQL applies a statement's targets as a batch.
        for target in &targets {
            if let Some(parent) = self.index_parent_of(target)
                && !targets.iter().any(|other| {
                    self.local.graph.resolve_rename(other)
                        == self.local.graph.resolve_rename(parent)
                })
            {
                return MutationResult::conflict(format!(
                    "cannot drop index '{}' because index '{}' requires it",
                    target.name, parent.name
                ));
            }
        }
        // An attached partition index goes with its parent, and an intermediate
        // partitioned index carries its own attached children.
        let mut attached_children: Vec<ObjectId> = Vec::new();
        let mut frontier: Vec<ObjectId> = targets.clone();
        while let Some(parent) = frontier.pop() {
            for child in self.index_partitions_of(&parent) {
                if !attached_children.contains(&child) {
                    frontier.push(child.clone());
                    attached_children.push(child);
                }
            }
        }
        let mut removed = targets.clone();
        removed.extend(attached_children);
        let table_indexes = self
            .local
            .graph
            .edges()
            .iter()
            .filter(|edge| {
                matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                    && removed.iter().any(|target| {
                        self.local.graph.resolve_rename(target)
                            == self.local.graph.resolve_rename(&edge.dependent)
                    })
            })
            .map(|edge| (edge.referenced.clone(), edge.dependent.name.clone()))
            .collect::<Vec<_>>();
        for (table, index_name) in table_indexes {
            self.snapshot_relation(&table);
            if let Some(RelationOverlay::Present(relation)) = self.local.relations.get_mut(&table) {
                relation.clear_index_settings(&index_name);
            }
        }
        self.snapshot_graph_full();
        let resolution_graph = self.local.graph.clone();
        let dropped = |id: &ObjectId| {
            removed.iter().any(|target| {
                resolution_graph.resolve_rename(target) == resolution_graph.resolve_rename(id)
            })
        };
        self.local.graph.retain_edges(|edge| match edge.kind {
            DependencyKind::IndexOnRelation { .. } => !dropped(&edge.dependent),
            DependencyKind::IndexPartitionOf => {
                !dropped(&edge.dependent) && !dropped(&edge.referenced)
            }
            _ => true,
        });
        MutationResult::Applied
    }

    /// Validates and applies `REINDEX` (`INDEX`, `TABLE`, `SCHEMA`, `DATABASE`, `SYSTEM`),
    /// enforcing `CONCURRENTLY` restrictions inside transactions and on system catalogs.
    pub(super) fn apply_reindex(
        &mut self,
        target: &Option<ReindexTargetMutation>,
        concurrently: bool,
    ) -> MutationResult {
        let reindex_is_concurrent = concurrently;
        if let Some(target) = target {
            // PostgreSQL gives `REINDEX SCHEMA`, `DATABASE` and `SYSTEM`
            // separate commit points per relation, so none of them can run
            // inside a transaction block. `CONCURRENTLY` is checked first and
            // names the form the user wrote.
            if matches!(
                target,
                ReindexTargetMutation::Database(_)
                    | ReindexTargetMutation::Schema(_)
                    | ReindexTargetMutation::System(_)
            ) {
                let form = match target {
                    ReindexTargetMutation::Schema(_) => "REINDEX SCHEMA",
                    ReindexTargetMutation::System(_) => "REINDEX SYSTEM",
                    _ => "REINDEX DATABASE",
                };
                // `PreventInTransactionBlock` only rejects inside an explicit
                // block, so a statement outside one is legal whatever its form.
                if self.in_transaction() {
                    return MutationResult::conflict(format!(
                        "{form} cannot run inside a transaction block"
                    ));
                }
                // Outside a block PostgreSQL still refuses a concurrent
                // system-catalog reindex, which is the form's own rule rather
                // than a transaction rule.
                if matches!(target, ReindexTargetMutation::System(_)) && reindex_is_concurrent {
                    return MutationResult::conflict(
                        "cannot reindex system catalogs concurrently".to_string(),
                    );
                }
                // `ReindexMultipleTables` resolves both of these forms to
                // `MyDatabaseId` and refuses a name that is not it. Analysis
                // has no session, so the name can only be checked against the
                // configured target; without one it cannot be resolved at all.
                if let Some(named) = reindex_target_database_name(target) {
                    match self.target_database() {
                        // PostgreSQL compares with `strcmp` against the name it
                        // reads from `pg_database`, so the comparison is exact.
                        Some(current) if current != named => {
                            return MutationResult::conflict(format!(
                                "can only reindex the currently open database, not '{named}'"
                            ));
                        }
                        Some(_) => {}
                        None => {
                            self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Statement);
                        }
                    }
                }
                // The catalog scope of these forms is not modeled, so which
                // relations they touch remains unknown.
                self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Statement);
            }
            // A catalog relation named directly cannot be rebuilt concurrently.
            if matches!(
                target,
                ReindexTargetMutation::Table(_) | ReindexTargetMutation::Index(_)
            ) && reindex_is_concurrent
                && self.target_is_catalog(target)
            {
                return MutationResult::conflict(
                    "cannot reindex system catalogs concurrently".to_string(),
                );
            }
            match target {
                ReindexTargetMutation::Database(_)
                | ReindexTargetMutation::Schema(_)
                | ReindexTargetMutation::System(_) => {}
                ReindexTargetMutation::Table(id) => {
                    if let Err(result) = self.ensure_relation_target(
                        id,
                        // PostgreSQL accepts a table, a materialized view, or a
                        // partitioned table, and refuses anything else.
                        |kind| {
                            // A partitioned table is modeled as a table, so
                            // the kind predicate is the same as PostgreSQL's.
                            matches!(
                                kind,
                                crate::_internal::model::relation::RelationKind::Table
                                    | crate::_internal::model::relation::RelationKind::MaterializedView
                            )
                        },
                        format!("reindexed relation '{}' does not exist", id),
                        format!("\"{}\" is not a table or materialized view", id),
                    ) {
                        return result;
                    }
                    // A partitioned table has no storage of its own, so its
                    // partitions are reindexed across commit points.
                    if self.relation_is_partitioned(id) && self.in_transaction() {
                        return MutationResult::conflict(
                            "REINDEX TABLE cannot run inside a transaction block".to_string(),
                        );
                    }
                }
                ReindexTargetMutation::Index(id) => {
                    if !self.index_is_present(id) {
                        // When the baseline covers indexes for this schema we
                        // can be certain the named index does not exist; return
                        // a hard conflict rather than silently tainting.
                        if self.baseline_covers_family_object(
                            id,
                            crate::_internal::db::cache::CatalogFamily::Indexes,
                        ) {
                            return MutationResult::conflict(format!(
                                "reindexed index '{}' does not exist",
                                id
                            ));
                        }
                        // No baseline coverage — we cannot prove it is absent.
                        self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
                    } else {
                        // REINDEX rebuilds a broken index; a partitioned parent
                        // only becomes valid once its partitions are attached.
                        self.mark_index_valid(id);
                    }
                }
            }
        } else {
            // Missing target implies parsing issue or unsupported target resolution.
            self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Statement);
        }

        // Reindex does not change relation metadata (columns, constraints, etc.) directly.
        // The rule engine checks for concurrency.
        MutationResult::Applied
    }

    /// Validates and applies `ALTER INDEX` actions (`RENAME TO`, `SET TABLESPACE`, `ATTACH PARTITION`,
    /// `[NO] DEPENDS ON EXTENSION`, `ALTER COLUMN ... SET STATISTICS`, `SET/RESET` reloptions).
    pub(super) fn apply_alter_index(&mut self, alter: &AlterIndexMutation) -> MutationResult {
        // Validate the index exists before applying any actions.
        if !self.index_is_present(&alter.index_id) {
            if alter.if_exists {
                return MutationResult::Applied;
            }
            if self.baseline_covers_family_object(
                &alter.index_id,
                crate::_internal::db::cache::CatalogFamily::Indexes,
            ) {
                return MutationResult::conflict(format!(
                    "index '{}' does not exist",
                    alter.index_id
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }

        for action in &alter.actions {
            match action {
                AlterIndexActionMutation::RenameTo { new_id } => {
                    let result = self.apply_rename_relation(&Rename {
                        old_id: alter.index_id.clone(),
                        new_id: new_id.clone(),
                        if_exists: false,
                    });
                    if !matches!(result, MutationResult::Applied) {
                        return result;
                    }
                }
                // Tablespace and reloptions are physical or advisory metadata
                // not tracked in the schema model, but SET options are still
                // validated against the access method's option table.
                AlterIndexActionMutation::SetTablespace {
                    tablespace_name: tablespace,
                } => {
                    if let Err(result) = self.validate_tablespace(tablespace, false) {
                        return result;
                    }
                }
                AlterIndexActionMutation::SetOptions { options } => {
                    if let Err(result) = self.validate_index_set_options(&alter.index_id, options) {
                        return result;
                    }
                }
                AlterIndexActionMutation::ResetOptions { options } => {
                    if let Err(result) = Self::reset_reloption_names(options) {
                        return result;
                    }
                }
                AlterIndexActionMutation::SetStatistics { column, target } => {
                    let result =
                        self.apply_alter_index_set_statistics(&alter.index_id, column, target);
                    if !matches!(result, MutationResult::Applied) {
                        return result;
                    }
                }
                AlterIndexActionMutation::AttachPartition { partition_id } => {
                    // The partition index must exist for the attach to succeed.
                    if !self.index_is_present(partition_id) {
                        if self.baseline_covers_family_object(
                            partition_id,
                            crate::_internal::db::cache::CatalogFamily::Indexes,
                        ) {
                            return MutationResult::conflict(format!(
                                "partition index '{}' does not exist",
                                partition_id
                            ));
                        }
                        return self.unresolved(EvidenceCode::UnknownObjectState);
                    }
                    let parent_name = alter.index_id.name.as_str();
                    let child_name = partition_id.name.as_str();
                    match self.index_attach_refusal(&alter.index_id, partition_id) {
                        None => {
                            // The attach path revalidates the parent, including
                            // when the child is already attached to it.
                            self.record_index_partition(&alter.index_id, partition_id);
                            self.validate_partitioned_index(&alter.index_id);
                        }
                        Some(AttachRefusal::AttachedElsewhere) => {
                            return MutationResult::conflict(format!(
                                "cannot attach index \"{child_name}\" as partition of index \"{parent_name}\""
                            ));
                        }
                        Some(AttachRefusal::DuplicateAttachment) => {
                            let partition_table = self
                                .index_table_of(partition_id)
                                .map(|table| table.to_string())
                                .unwrap_or_else(|| child_name.to_string());
                            return MutationResult::conflict(format!(
                                "another index is already attached for partition \"{partition_table}\""
                            ));
                        }
                        Some(AttachRefusal::NotAPartition) => {
                            let parent_table = self
                                .index_table_of(&alter.index_id)
                                .map(|table| table.to_string())
                                .unwrap_or_else(|| alter.index_id.to_string());
                            return MutationResult::conflict(format!(
                                "index \"{child_name}\" is not an index on any partition of table \"{parent_table}\""
                            ));
                        }
                        Some(AttachRefusal::MissingConstraint) => {
                            return MutationResult::conflict(format!(
                                "parent index \"{parent_name}\" has a constraint but partition index \"{child_name}\" does not"
                            ));
                        }
                        Some(AttachRefusal::PrimaryKeyNotNull { column }) => {
                            let partition_table = self
                                .index_table_of(partition_id)
                                .map(|table| table.to_string())
                                .unwrap_or_else(|| child_name.to_string());
                            return MutationResult::conflict(format!(
                                "invalid primary key definition: column \"{column}\" of relation \"{partition_table}\" is not marked NOT NULL"
                            ));
                        }
                        Some(AttachRefusal::DefinitionsDiffer) => {
                            return MutationResult::conflict(format!(
                                "cannot attach index \"{child_name}\" as partition of index \"{parent_name}\": the index definitions do not match"
                            ));
                        }
                        Some(AttachRefusal::EquivalenceUnknown) => {
                            return self.unresolved(EvidenceCode::UnmodeledState);
                        }
                    }
                }
                // Extension dependencies are managed by PostgreSQL's extension
                // machinery, which lives outside the schema catalog model.
                AlterIndexActionMutation::DependsOnExtension { .. }
                | AlterIndexActionMutation::NoDependsOnExtension { .. } => {
                    self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Statement);
                }
            }
        }

        MutationResult::Applied
    }

    /// PostgreSQL checks the range, then clamps above 10000, then the column.
    pub(super) fn apply_alter_index_set_statistics(
        &mut self,
        index: &ObjectId,
        column: &IndexStatisticsColumn,
        target: &StatisticsTarget,
    ) -> MutationResult {
        if let IndexStatisticsColumn::Number(col_num) = column
            && *col_num < 1
        {
            return MutationResult::conflict(format!("column number {col_num} must be positive"));
        }
        let StatisticsTarget::Value(value) = target else {
            return MutationResult::Applied;
        };
        if *value < SET_STATISTICS_MIN {
            return MutationResult::conflict(format!("statistics target {value} is too low"));
        }
        if *value > SET_STATISTICS_MAX {
            // Accepted and stored as 10000, so it does not match what was written.
            self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Statement);
        }
        match self.index_column_expression_status(index, column) {
            Some(Ok(false)) => {
                return MutationResult::conflict(format!(
                    "cannot alter statistics on non-expression column \"{column}\" of index \"{index}\""
                ));
            }
            Some(Err(msg)) => return MutationResult::conflict(msg),
            Some(Ok(true)) | None => {}
        }
        MutationResult::Applied
    }

    /// Classifies the target column of `ALTER INDEX ... ALTER COLUMN ... SET STATISTICS`:
    /// `Some(Ok(true))` for an expression key, `Some(Ok(false))` for a non-expression column,
    /// `Some(Err(msg))` for an out-of-range column number, or `None` when unestablished.
    fn index_column_expression_status(
        &self,
        index: &ObjectId,
        column: &IndexStatisticsColumn,
    ) -> Option<Result<bool, String>> {
        use crate::_internal::model::index::IndexKeyKind;

        self.local
            .graph
            .edges()
            .iter()
            .find(|edge| {
                matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                    && edge.dependent == *index
            })
            .and_then(|edge| match &edge.kind {
                DependencyKind::IndexOnRelation { definition, .. } => {
                    if definition.unestablished {
                        return None;
                    }
                    match column {
                        IndexStatisticsColumn::Number(col_num) => {
                            let pos = usize::try_from(*col_num - 1).ok()?;
                            let total = definition.keys.len() + definition.included.len();
                            if pos >= total {
                                return Some(Err(format!(
                                    "column number {col_num} of index \"{index}\" does not exist"
                                )));
                            }
                            let is_expr = definition
                                .keys
                                .get(pos)
                                .is_some_and(|k| matches!(k.kind, IndexKeyKind::Expression(_)));
                            Some(Ok(is_expr))
                        }
                        IndexStatisticsColumn::Name(col_name) => {
                            let is_plain_col = definition
                                .keys
                                .iter()
                                .chain(definition.included.iter())
                                .any(|k| {
                                    matches!(&k.kind, IndexKeyKind::Column(name) if name == col_name)
                                });
                            if is_plain_col || !definition.has_expression_keys() {
                                Some(Ok(false))
                            } else {
                                None
                            }
                        }
                    }
                }
                _ => unreachable!("index lookup matched an IndexOnRelation edge"),
            })
    }

    pub(super) fn apply_alter_index_all_in_tablespace(
        &mut self,
        _all: &AlterIndexAllInTablespaceMutation,
    ) -> MutationResult {
        // Tablespace placement (`pg_class.reltablespace`) is not modeled, so
        // this bulk relocation never changes modeled state. The names stay on
        // the mutation for diagnostics.
        MutationResult::Applied
    }
}
