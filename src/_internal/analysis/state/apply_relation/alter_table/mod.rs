//! Preflight validation and orchestration for `ALTER TABLE` actions.
//!
//! Validates target relation kind, column existence, constraint invariants, identity/generated
//! column rules, and storage/reloption settings before delegating to [`AnalysisState::commit_alter_table`].

use super::*;
use crate::_internal::analysis::mutations::AlterTable;
use crate::_internal::model::relation::Persistence;

mod column_dependencies;
mod commit;

type ImplicitAddSequence = (
    ObjectId,
    String,
    SequenceKind,
    Option<crate::_internal::analysis::mutations::IdentitySequenceOptionsMutation>,
);

struct AlterTableContext {
    recursive_rename_descendants: Vec<ObjectId>,
    relation_columns_known: bool,
    effective_fk_target_columns: Option<Vec<String>>,
    implicit_add: Option<(
        ObjectId,
        String,
        SequenceKind,
        Option<crate::_internal::analysis::mutations::IdentitySequenceOptionsMutation>,
    )>,
    owned_sequences_for_column: Vec<ObjectId>,
    drop_column_constraints: HashSet<(ObjectId, String)>,
    drop_column_indexes: HashSet<ObjectId>,
    drop_column_statistics: HashSet<ObjectId>,
    cascade_generated_columns: HashSet<String>,
    cascade_view_roots: HashSet<ObjectId>,
    cascade_routine_roots: HashSet<ObjectId>,
}

impl AnalysisState {
    /// Validate and apply one ALTER TABLE action, then update graph and cascade effects.
    pub(in crate::_internal::analysis::state) fn apply_alter_table(
        &mut self,
        alter: &AlterTable,
    ) -> MutationResult {
        self.apply_alter_table_internal(alter, false)
    }

    /// Internal `ALTER TABLE` entry point allowing `ALTER TYPE ... ATTRIBUTE` propagation onto typed tables.
    pub(in crate::_internal::analysis::state) fn apply_alter_table_internal(
        &mut self,
        alter: &AlterTable,
        allow_typed_table_structural_ddl: bool,
    ) -> MutationResult {
        // A column rename recurses into inheritance children, so collect the
        // closure once and use the same set for validation and application.
        let recursive_rename_descendants = if !alter.only
            && matches!(alter.action, AlterTableActionMutation::RenameColumn { .. })
        {
            self.inherited_descendants(&alter.id)
        } else {
            Vec::new()
        };
        if let AlterTableActionMutation::RenameColumn { from, to } = &alter.action
            && let Some(result) = self.validate_rename_column_descendants(
                &alter.id,
                from,
                to,
                &recursive_rename_descendants,
            )
        {
            return result;
        }
        if let AlterTableActionMutation::SetType { column, ty, .. } = &alter.action {
            // PG 15+: altering the data type of a column referenced in a publication WHERE row filter fails with 0A000.
            if self.pg_version().conservative_num() >= 150_000 {
                let resolved_table = self.local.graph.resolve_rename(&alter.id).clone();
                let mut targets = HashSet::from([resolved_table.clone()]);
                targets.extend(self.local.graph.partition_descendants(&resolved_table));
                targets.extend(self.inherited_descendants(&resolved_table));
                for pub_overlay in self.local.publications.values() {
                    if let crate::_internal::model::replication::PublicationOverlay::Present(
                        pub_state,
                    ) = pub_overlay
                        && let crate::_internal::analysis::facts::PublicationScope::Explicit(
                            objects,
                        ) = &pub_state.scope
                    {
                        for obj in objects {
                            if let crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                name: tbl_name,
                                columns: pub_cols,
                                row_filter,
                                ..
                            } = obj
                            {
                                let pub_tid = self.resolve_relation_id(tbl_name);
                                let resolved_pub_tid = self.local.graph.resolve_rename(&pub_tid);
                                if targets.contains(resolved_pub_tid) {
                                    if let Some(rf) = row_filter
                                        && crate::_internal::rules::replication::row_filter_columns(
                                            rf,
                                            &resolved_pub_tid.name,
                                        )
                                        .contains(column)
                                    {
                                        return MutationResult::conflict(format!(
                                            "cannot alter type of column \"{}\" used by publication \"{}\" WHERE clause",
                                            column, pub_state.name
                                        ));
                                    }
                                    if let Some(cols) = pub_cols
                                        && cols.iter().any(|c| c == column)
                                    {
                                        return MutationResult::conflict(format!(
                                            "cannot alter type of column \"{}\" used by publication \"{}\" column list",
                                            column, pub_state.name
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(((pub_name, _), _)) =
                    self.local
                        .publication_rel_columns
                        .iter()
                        .find(|((_, tid), cols)| {
                            targets.contains(self.local.graph.resolve_rename(tid))
                                && cols.contains(column)
                        })
                {
                    return MutationResult::conflict(format!(
                        "cannot alter type of column \"{}\" used by publication \"{}\" WHERE clause or column list",
                        column, pub_name
                    ));
                }
            }
            let mut targets = vec![alter.id.clone()];
            if !alter.only {
                targets.extend(self.inherited_descendants(&alter.id));
            }
            for target in &targets {
                if let Some(result) = self.check_column_set_type_dependents(target, column, ty) {
                    return result;
                }
            }
        }
        if alter.only
            && matches!(alter.action, AlterTableActionMutation::RenameColumn { .. })
            && self.local.graph.edges().iter().any(|edge| {
                matches!(
                    edge.kind,
                    DependencyKind::InheritanceOf
                        | DependencyKind::PartitionOf
                        | DependencyKind::PartitionDetachPending
                ) && self.local.graph.resolve_rename(&edge.referenced)
                    == self.local.graph.resolve_rename(&alter.id)
            })
        {
            return MutationResult::conflict(
                "inherited columns must be renamed in child tables too",
            );
        }
        let concurrent_detach = matches!(
            alter.action,
            AlterTableActionMutation::DetachPartition {
                mode: crate::_internal::analysis::facts::DetachPartitionMode::Concurrently,
                ..
            }
        );
        if concurrent_detach && self.in_transaction() {
            return MutationResult::conflict(
                "DETACH PARTITION CONCURRENTLY cannot run inside a transaction",
            );
        }
        if matches!(
            alter.action,
            AlterTableActionMutation::SetAccessMethod { .. }
        ) && let Some(version) = self.pg_version().num()
            && version < 150_000
        {
            return MutationResult::conflict(format!(
                "SET ACCESS METHOD requires PostgreSQL 15 or later, but the baseline reports {version}"
            ));
        }
        if matches!(
            alter.action,
            AlterTableActionMutation::SetGeneratedExpression { .. }
        ) && let Some(version) = self.pg_version().num()
            && version < 170_000
        {
            return MutationResult::conflict(format!(
                "SET EXPRESSION requires PostgreSQL 17 or later, but the baseline reports {version}"
            ));
        }
        if matches!(
            alter.action,
            AlterTableActionMutation::AddCheckConstraint {
                has_enforced_clause: true,
                ..
            } | AlterTableActionMutation::AddForeignKey {
                has_enforced_clause: true,
                ..
            } | AlterTableActionMutation::AlterConstraint {
                enforced: Some(_),
                ..
            }
        ) && let Some(version) = self.pg_version().num()
            && version < 180_000
        {
            return MutationResult::conflict(format!(
                "ENFORCED / NOT ENFORCED constraints require PostgreSQL 18 or later, but the baseline reports {version}"
            ));
        }
        if matches!(
            alter.action,
            AlterTableActionMutation::AddNotNullConstraint { .. }
        ) && let Some(version) = self.pg_version().num()
            && version < 180_000
        {
            return MutationResult::conflict(format!(
                "ADD CONSTRAINT ... NOT NULL requires PostgreSQL 18 or later, but the baseline reports {version}"
            ));
        }
        if matches!(
            alter.action,
            AlterTableActionMutation::AddUniqueConstraint {
                without_overlaps: true,
                ..
            } | AlterTableActionMutation::AddPrimaryKeyConstraint {
                without_overlaps: true,
                ..
            }
        ) && let Some(version) = self.pg_version().num()
            && version < 180_000
        {
            return MutationResult::conflict(format!(
                "WITHOUT OVERLAPS temporal constraints require PostgreSQL 18 or later, but the baseline reports {version}"
            ));
        }
        if matches!(
            alter.action,
            AlterTableActionMutation::AddColumn {
                generation: crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual,
                ..
            }
        ) && let Some(version) = self.pg_version().num()
            && version < 180_000
        {
            return MutationResult::conflict(format!(
                "GENERATED ... VIRTUAL columns require PostgreSQL 18 or later, but the baseline reports {version}"
            ));
        }
        if matches!(
            alter.action,
            AlterTableActionMutation::AddColumn {
                generation: crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                    | crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault,
                ..
            }
        ) && let Some(version) = self.pg_version().num()
            && version < 170_000
            && matches!(
                self.local.relations.get(&alter.id),
                Some(RelationOverlay::Present(r)) if r.partition_type.is_some()
            )
        {
            return MutationResult::conflict(format!(
                "adding an IDENTITY column to partitioned table '{}' requires PostgreSQL 17 or later, but the baseline reports {version}",
                alter.id
            ));
        }
        // `ALTER TABLE` is overloaded for views, materialized views and foreign
        // tables, but PostgreSQL admits each action only for specific relkinds
        // (`ATSimplePermissions`).  A partitioned table is a table for the
        // actions that include it and a distinct target for the ones that do not.
        match self.relation_lookup(&alter.id, |_| true) {
            ObjectLookup::Present => {}
            ObjectLookup::WrongKind => {
                return MutationResult::conflict(format!("object '{}' is not a table", alter.id));
            }
            ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                if alter.if_exists {
                    return MutationResult::NoOp;
                }
                return MutationResult::conflict(format!("relation '{}' does not exist", alter.id));
            }
            ObjectLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }
        let target = self
            .local
            .relations
            .get(&alter.id)
            .and_then(|overlay| match overlay {
                RelationOverlay::Present(relation) => Some((
                    relation.kind.clone(),
                    relation.partition_type.is_some(),
                    relation.of_type.is_some(),
                )),
                RelationOverlay::Dropped => None,
            });
        let Some((kind, partitioned, is_typed_table)) = target else {
            return self.unresolved(EvidenceCode::UnknownObjectState);
        };
        let partitioned_persistence = partitioned
            && matches!(
                alter.action,
                AlterTableActionMutation::SetPersistence { .. }
            );
        if partitioned_persistence && self.pg_version().num().is_none() {
            return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
        }
        if !alter_table_action_permits(&alter.action, &kind, partitioned)
            || (partitioned_persistence && self.pg_version().num().is_some_and(|v| v >= 180_000))
        {
            return MutationResult::conflict(format!(
                "ALTER action cannot be performed on relation '{}'",
                alter.id
            ));
        }
        if is_typed_table && !allow_typed_table_structural_ddl {
            let typed_err = match &alter.action {
                AlterTableActionMutation::AddColumn { .. } => {
                    Some("cannot add column to typed table")
                }
                AlterTableActionMutation::DropColumn { .. } => {
                    Some("cannot drop column from typed table")
                }
                AlterTableActionMutation::SetType { .. } => {
                    Some("cannot alter column type of typed table")
                }
                AlterTableActionMutation::RenameColumn { .. } => {
                    Some("cannot rename column of typed table")
                }
                _ => None,
            };
            if let Some(msg) = typed_err {
                return MutationResult::conflict(format!("{msg} '{}'", alter.id));
            }
        }
        // Cluster 1: PostgreSQL rejects ADD COLUMN directly on a partition.
        if matches!(alter.action, AlterTableActionMutation::AddColumn { .. }) {
            let resolved_tbl = self.local.graph.resolve_rename(&alter.id).clone();
            let is_partition = self.local.graph.edges().iter().any(|e| {
                self.dependency_edge_is_current(e)
                    && matches!(e.kind, DependencyKind::PartitionOf)
                    && self.local.graph.resolve_rename(&e.dependent) == &resolved_tbl
            });
            if is_partition {
                return MutationResult::conflict(format!(
                    "cannot add column to a partition '{}'",
                    alter.id
                ));
            }
        }
        // Cache V14: validate SET TABLESPACE against synced pg_tablespace (when authoritative)
        // and SET ACCESS METHOD against synced/built-in pg_am TABLE access methods.
        if let AlterTableActionMutation::SetTablespace { tablespace } = &alter.action
            && let Err(result) = self.validate_tablespace(tablespace, true)
        {
            return result;
        }
        if let AlterTableActionMutation::SetAccessMethod {
            access_method: Some(am),
        } = &alter.action
            && let Err(result) = self
                .validate_access_method(am, crate::_internal::db::cache::AccessMethodKind::Table)
        {
            return result;
        }
        // Wave 4: ADD CONSTRAINT ... UNIQUE NULLS NOT DISTINCT requires PostgreSQL 15+
        if let AlterTableActionMutation::AddUniqueConstraint {
            nulls_not_distinct: true,
            ..
        } = &alter.action
            && let Some(version) = self.pg_version().num()
            && version < 150_000
        {
            return MutationResult::conflict(format!(
                "UNIQUE NULLS NOT DISTINCT requires PostgreSQL 15 or later, but the baseline reports {version}"
            ));
        }
        // Wave 4: ALTER TABLE <partitioned> SET ACCESS METHOD requires PostgreSQL 17+
        if partitioned
            && matches!(
                alter.action,
                AlterTableActionMutation::SetAccessMethod { .. }
            )
            && let Some(version) = self.pg_version().num()
            && version < 170_000
        {
            return MutationResult::conflict(format!(
                "ALTER TABLE SET ACCESS METHOD on partitioned table '{}' requires PostgreSQL 17 or later, but the baseline reports {version}",
                alter.id
            ));
        }
        // Cluster 8: ADD CONSTRAINT ... USING INDEX is not supported on partitioned tables
        if partitioned
            && matches!(
                alter.action,
                AlterTableActionMutation::AddUniqueConstraint {
                    using_index: Some(_),
                    ..
                } | AlterTableActionMutation::AddPrimaryKeyConstraint {
                    using_index: Some(_),
                    ..
                }
            )
        {
            return MutationResult::conflict(format!(
                "ALTER TABLE / ADD CONSTRAINT USING INDEX is not supported on partitioned table '{}'",
                alter.id
            ));
        }
        // Default expression validation on ADD COLUMN / SET DEFAULT:
        // PG 18 uuidv4()/uuidv7() version gate, nextval() sequence existence, and unknown function calls.
        {
            let def_expr = match &alter.action {
                AlterTableActionMutation::AddColumn { default, .. }
                | AlterTableActionMutation::SetDefault { default, .. } => default.as_ref(),
                _ => None,
            };
            if let Some(expr) = def_expr {
                if let Some(version) = self.pg_version().num()
                    && version < 180_000
                    && (expr.calls_function("pg_catalog", "uuidv7")
                        || expr.calls_function("pg_catalog", "uuidv4"))
                {
                    return MutationResult::conflict(format!(
                        "uuidv4()/uuidv7() require PostgreSQL 18 or later, but the baseline reports {version}"
                    ));
                }
                if let Err(conflict) = self.validate_default_expr_calls(expr) {
                    return conflict;
                }
            }
        }
        // ERR-21: Ownership check when an explicit SET ROLE switched away from session_role.
        if self.local.current_role_known
            && self.local.session_role_known
            && self.local.current_role != self.local.session_role
            && let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&alter.id)
            && !rel.owner.name.is_empty()
            && rel.owner.name != self.local.current_role
        {
            let is_super = self
                .present_role(&self.local.current_role)
                .is_some_and(|r| r.is_superuser);
            let is_member = self
                .present_role(&self.local.current_role)
                .is_some_and(|r| {
                    r.member_of
                        .iter()
                        .any(|m| m.name.eq_ignore_ascii_case(&rel.owner.name))
                });
            if !is_super && !is_member {
                return MutationResult::conflict(format!("must be owner of table '{}'", alter.id));
            }
        }
        // QA-04: Validate unknown data type on ADD COLUMN when baseline is available.
        if let AlterTableActionMutation::AddColumn {
            ty: Some(ty_raw), ..
        } = &alter.action
            && self.baseline_is_available()
            && self.baseline_has_coverage(crate::_internal::db::cache::CatalogFamily::Types)
        {
            let trimmed = ty_raw.trim();
            let bare = trimmed.trim_end_matches("[]").trim();
            let (sch_opt, rel_name) = match bare.rsplit_once('.') {
                Some((s, n)) => (Some(s.trim().trim_matches('"')), n.trim().trim_matches('"')),
                None => (None, bare.trim_matches('"')),
            };
            let is_row_type = if let Some(s) = sch_opt {
                self.local
                    .relations
                    .contains_key(&ObjectId::new(s, rel_name))
            } else {
                self.local.search_path.iter().any(|e| {
                    e.name().is_some_and(|s| {
                        self.local
                            .relations
                            .contains_key(&ObjectId::new(s, rel_name))
                    })
                })
            };
            if !is_row_type && !self.declared_type_resolves(trimmed) {
                return MutationResult::conflict(format!("type \"{ty_raw}\" does not exist"));
            }
        }
        // QA-14a: Reject ALTER COLUMN TYPE directly on a partition child (inherited from parent).
        if let AlterTableActionMutation::SetType { column, .. } = &alter.action {
            let resolved_tbl = self.local.graph.resolve_rename(&alter.id).clone();
            let is_partition = self.local.graph.edges().iter().any(|e| {
                self.dependency_edge_is_current(e)
                    && matches!(e.kind, DependencyKind::PartitionOf)
                    && self.local.graph.resolve_rename(&e.dependent) == &resolved_tbl
            });
            if is_partition {
                return MutationResult::conflict(format!(
                    "cannot alter inherited column \"{column}\""
                ));
            }
        }
        // ERR-8 + QA-03: Reject provably non-assignment-castable type changes lacking USING,
        // AND reject SetType WITH USING when the column still has a DEFAULT that cannot auto-cast.
        if let AlterTableActionMutation::SetType {
            column,
            ty,
            has_using,
            ..
        } = &alter.action
            && let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&alter.id)
            && let Some(col_state) = rel.get_column(column)
            && let Some(old_raw) = col_state.data_type.as_deref()
        {
            let norm = |raw: &str| -> String {
                let c =
                    crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                        raw,
                        self.builtin_types(),
                    )
                    .render();
                let base = self.unwrap_domain_to_base(c);
                base.strip_prefix("pg_catalog.")
                    .unwrap_or(&base)
                    .split('(')
                    .next()
                    .unwrap_or(&base)
                    .trim()
                    .to_ascii_lowercase()
            };
            let old_b = norm(old_raw);
            let new_b = norm(ty);
            let text_src = matches!(
                old_b.as_str(),
                "text" | "varchar" | "bpchar" | "character varying" | "character" | "char"
            );
            let non_text_target = matches!(
                new_b.as_str(),
                "int2"
                    | "smallint"
                    | "int4"
                    | "integer"
                    | "int"
                    | "int8"
                    | "bigint"
                    | "numeric"
                    | "decimal"
                    | "float4"
                    | "real"
                    | "float8"
                    | "double precision"
                    | "bool"
                    | "boolean"
                    | "date"
                    | "timestamp"
                    | "timestamp without time zone"
                    | "timestamptz"
                    | "timestamp with time zone"
                    | "time"
                    | "time without time zone"
                    | "timetz"
                    | "time with time zone"
                    | "uuid"
                    | "json"
                    | "jsonb"
                    | "bytea"
                    | "inet"
                    | "cidr"
            );
            let incompatible_non_text = (matches!(
                old_b.as_str(),
                "json" | "jsonb" | "uuid" | "bool" | "boolean" | "date" | "bytea"
            ) && matches!(
                new_b.as_str(),
                "int2"
                    | "smallint"
                    | "int4"
                    | "integer"
                    | "int"
                    | "int8"
                    | "bigint"
                    | "numeric"
                    | "decimal"
                    | "float4"
                    | "real"
                    | "float8"
                    | "double precision"
            )) || (matches!(
                old_b.as_str(),
                "int2" | "smallint" | "int4" | "integer" | "int" | "int8" | "bigint"
            ) && matches!(new_b.as_str(), "bool" | "boolean"))
                || (old_b == "interval"
                    && matches!(new_b.as_str(), "timetz" | "time with time zone"))
                || (matches!(old_b.as_str(), "time" | "time without time zone")
                    && matches!(
                        new_b.as_str(),
                        "timestamp"
                            | "timestamp without time zone"
                            | "timestamptz"
                            | "timestamp with time zone"
                    ))
                || (matches!(old_b.as_str(), "timetz" | "time with time zone")
                    && matches!(
                        new_b.as_str(),
                        "interval" | "timestamptz" | "timestamp with time zone"
                    ))
                || (old_b == "uuid"
                    && matches!(
                        new_b.as_str(),
                        "bytea"
                            | "bool"
                            | "boolean"
                            | "date"
                            | "timestamp"
                            | "timestamp without time zone"
                            | "timestamptz"
                            | "timestamp with time zone"
                            | "time"
                            | "time without time zone"
                            | "timetz"
                            | "time with time zone"
                            | "json"
                            | "jsonb"
                    ))
                || (old_b == "bytea"
                    && matches!(
                        new_b.as_str(),
                        "uuid"
                            | "bool"
                            | "boolean"
                            | "date"
                            | "timestamp"
                            | "timestamp without time zone"
                            | "timestamptz"
                            | "timestamp with time zone"
                            | "time"
                            | "time without time zone"
                            | "timetz"
                            | "time with time zone"
                            | "json"
                            | "jsonb"
                    ))
                || (matches!(old_b.as_str(), "bit" | "varbit" | "bit varying")
                    && matches!(
                        new_b.as_str(),
                        "int2"
                            | "smallint"
                            | "int4"
                            | "integer"
                            | "int"
                            | "int8"
                            | "bigint"
                            | "numeric"
                            | "decimal"
                            | "float4"
                            | "real"
                            | "float8"
                            | "double precision"
                            | "bool"
                            | "boolean"
                            | "bytea"
                            | "uuid"
                            | "date"
                            | "timestamp"
                            | "timestamp without time zone"
                            | "timestamptz"
                            | "timestamp with time zone"
                            | "json"
                            | "jsonb"
                    ))
                || (matches!(
                    old_b.as_str(),
                    "int4range"
                        | "int8range"
                        | "numrange"
                        | "daterange"
                        | "tsrange"
                        | "tstzrange"
                        | "int4multirange"
                        | "int8multirange"
                        | "nummultirange"
                        | "datemultirange"
                        | "tsmultirange"
                        | "tstzmultirange"
                ) && matches!(
                    new_b.as_str(),
                    "int4range"
                        | "int8range"
                        | "numrange"
                        | "daterange"
                        | "tsrange"
                        | "tstzrange"
                        | "int4multirange"
                        | "int8multirange"
                        | "nummultirange"
                        | "datemultirange"
                        | "tsmultirange"
                        | "tstzmultirange"
                ) && old_b != new_b);
            let old_type_id = col_state
                .type_id
                .clone()
                .or_else(|| self.resolve_type_reference(old_raw));
            let new_type_id = self.resolve_type_reference(ty);
            let is_enum_id = |tid: &Option<crate::_internal::ast::identifiers::ObjectId>| {
                tid.as_ref()
                    .and_then(|id| self.local.types.get(id))
                    .is_some_and(|ov| {
                        matches!(
                            ov,
                            crate::_internal::model::types::TypeOverlay::Present(ts)
                                if matches!(ts.kind, crate::_internal::model::types::TypeKind::Enum { .. })
                        )
                    })
            };
            let source_is_enum = is_enum_id(&old_type_id);
            let target_is_enum = is_enum_id(&new_type_id);
            let different_enums = source_is_enum
                && target_is_enum
                && old_type_id != new_type_id
                && !self.local.casts.coerces_for_assignment(&old_b, &new_b);
            let non_auto_castable = (old_b != new_b
                && (text_src && (non_text_target || target_is_enum) || incompatible_non_text))
                || different_enums;
            if !*has_using && non_auto_castable {
                return MutationResult::conflict(format!(
                    "column '{}' cannot be cast automatically to type '{}'; specify a USING expression",
                    column, ty
                ));
            }
            let has_default = col_state.default.is_some() || col_state.default_expr_text.is_some();
            if *has_using && has_default && non_auto_castable {
                return MutationResult::conflict(format!(
                    "default for column \"{}\" cannot be cast automatically to type {}",
                    column, ty
                ));
            }
            // QA-06: Reject ALTER COLUMN TYPE when a dependent index has no default opclass for the new type.
            let new_base = new_b.as_str();
            for edge in self.local.graph.edges() {
                if !self.dependency_edge_is_current(edge)
                    || self.local.graph.resolve_rename(&edge.referenced) != &alter.id
                {
                    continue;
                }
                let DependencyKind::IndexOnRelation { definition, .. } = &edge.kind else {
                    continue;
                };
                if !definition.key_column_names().iter().any(|k| k == column) {
                    continue;
                }
                let has_explicit_opclass = definition.keys.iter().any(|k| {
                    matches!(
                        k.opclass,
                        crate::_internal::model::index::KeyOpclass::Explicit(_)
                    )
                });
                if has_explicit_opclass {
                    continue;
                }
                let am = definition
                    .method
                    .as_deref()
                    .unwrap_or("btree")
                    .to_ascii_lowercase();
                if am == "btree"
                    && matches!(
                        new_base,
                        "json" | "point" | "box" | "circle" | "polygon" | "path" | "line" | "lseg"
                    )
                {
                    return MutationResult::conflict(format!(
                        "data type {ty} has no default operator class for access method \"btree\""
                    ));
                }
                if am == "gin"
                    && matches!(
                        new_base,
                        "json"
                            | "text"
                            | "varchar"
                            | "character varying"
                            | "bpchar"
                            | "char"
                            | "smallint"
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
                    )
                {
                    return MutationResult::conflict(format!(
                        "data type {ty} has no default operator class for access method \"gin\""
                    ));
                }
            }
            // F-006: Reject ALTER COLUMN TYPE to a scalar type when an EXCLUDE constraint uses `&&` on that column.
            let scalar_without_overlap = matches!(
                new_base,
                "text"
                    | "varchar"
                    | "character varying"
                    | "bpchar"
                    | "char"
                    | "smallint"
                    | "int2"
                    | "integer"
                    | "int4"
                    | "int"
                    | "bigint"
                    | "int8"
                    | "numeric"
                    | "decimal"
                    | "real"
                    | "float4"
                    | "double precision"
                    | "float8"
                    | "boolean"
                    | "bool"
                    | "uuid"
                    | "date"
                    | "timestamp"
                    | "timestamp without time zone"
                    | "timestamptz"
                    | "timestamp with time zone"
                    | "time"
                    | "time without time zone"
                    | "timetz"
                    | "time with time zone"
                    | "bytea"
            );
            if scalar_without_overlap {
                for ((table_id, _), constraint) in &self.local.constraints {
                    if table_id == &alter.id
                        && constraint.kind == ConstraintKind::Exclusion
                        && constraint.definition.as_deref().is_some_and(|def| {
                            let col_low = column.to_ascii_lowercase();
                            let quoted = format!("\"{col_low}\"");
                            // Extract the top-level parenthesized element list of `EXCLUDE ... (...)`.
                            let inner = def
                                .find('(')
                                .and_then(|start| {
                                    let mut depth = 0usize;
                                    for (idx, ch) in def[start..].char_indices() {
                                        match ch {
                                            '(' => depth += 1,
                                            ')' => {
                                                depth = depth.saturating_sub(1);
                                                if depth == 0 {
                                                    return Some(&def[start + 1..start + idx]);
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                    None
                                })
                                .unwrap_or(def);
                            // Split exclusion elements only at top-level commas (outside nested parens).
                            let mut elems = Vec::new();
                            let mut depth = 0usize;
                            let mut elem_start = 0usize;
                            for (idx, ch) in inner.char_indices() {
                                match ch {
                                    '(' => depth += 1,
                                    ')' => depth = depth.saturating_sub(1),
                                    ',' if depth == 0 => {
                                        elems.push(&inner[elem_start..idx]);
                                        elem_start = idx + 1;
                                    }
                                    _ => {}
                                }
                            }
                            elems.push(&inner[elem_start..]);
                            elems.into_iter().any(|elem| {
                                let el = elem.to_ascii_lowercase();
                                let Some(with_pos) = el.find("with &&") else {
                                    return false;
                                };
                                let lhs = el[..with_pos]
                                    .trim()
                                    .trim_matches(|c| c == '(' || c == ')')
                                    .trim();
                                // Only match when the column itself is the direct operand of `WITH &&`,
                                // not an argument inside a function call like `int4range(a, b) WITH &&`.
                                lhs == col_low || lhs == quoted
                            })
                        })
                    {
                        return MutationResult::conflict(format!(
                            "operator does not exist: {ty} && {ty} (required by exclusion constraint \"{}\")",
                            constraint.name
                        ));
                    }
                }
            }
        }
        // ERR-9: Reject provably uncastable literal DEFAULT values on ADD COLUMN / SET DEFAULT.
        let check_default_literal = |ty_raw: &str,
                                     expr: &crate::_internal::analysis::expr_ir::ExprIr|
         -> Option<MutationResult> {
            let (lit, effective_ty) = match expr {
                crate::_internal::analysis::expr_ir::ExprIr::Literal(lit) => (lit.as_str(), ty_raw),
                crate::_internal::analysis::expr_ir::ExprIr::Cast {
                    expr: inner,
                    target_type,
                } => {
                    if let crate::_internal::analysis::expr_ir::ExprIr::Literal(lit) =
                        inner.as_ref()
                    {
                        (lit.as_str(), target_type.as_str())
                    } else {
                        return None;
                    }
                }
                _ => return None,
            };
            let ty_raw = effective_ty;
            let trimmed = lit.trim();
            if trimmed.eq_ignore_ascii_case("null") {
                return None;
            }
            let unquoted =
                if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
                    &trimmed[1..trimmed.len() - 1]
                } else {
                    return None;
                };
            let canon =
                crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                    ty_raw,
                    self.builtin_types(),
                )
                .render();
            let base = self.unwrap_domain_to_base(canon);
            let short = base
                .strip_prefix("pg_catalog.")
                .unwrap_or(&base)
                .split('(')
                .next()
                .unwrap_or(&base)
                .trim()
                .to_ascii_lowercase();
            let invalid = match short.as_str() {
                "int2" | "smallint" => unquoted.trim().parse::<i16>().is_err(),
                "int4" | "integer" | "int" => unquoted.trim().parse::<i32>().is_err(),
                "int8" | "bigint" => unquoted.trim().parse::<i64>().is_err(),
                "float4" | "real" | "float8" | "double precision" | "numeric" | "decimal" => {
                    let u = unquoted.trim().to_ascii_lowercase();
                    !matches!(u.as_str(), "nan" | "infinity" | "-infinity" | "+infinity")
                        && u.parse::<f64>().is_err()
                }
                "bool" | "boolean" => {
                    crate::_internal::analysis::settings::parse_guc_boolean(unquoted.trim())
                        .is_none()
                }
                "uuid" => {
                    let hex: String = unquoted
                        .chars()
                        .filter(|c| *c != '-' && *c != '{' && *c != '}')
                        .collect();
                    hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit())
                }
                "json" | "jsonb" => serde_json::from_str::<serde_json::Value>(unquoted).is_err(),
                "date" => {
                    let u = unquoted.trim().to_ascii_lowercase();
                    !matches!(
                        u.as_str(),
                        "now"
                            | "today"
                            | "tomorrow"
                            | "yesterday"
                            | "epoch"
                            | "infinity"
                            | "-infinity"
                    ) && !u.chars().any(|c| c.is_ascii_digit())
                }
                "timestamp"
                | "timestamp without time zone"
                | "timestamptz"
                | "timestamp with time zone" => {
                    let u = unquoted.trim().to_ascii_lowercase();
                    !matches!(
                        u.as_str(),
                        "now"
                            | "today"
                            | "tomorrow"
                            | "yesterday"
                            | "epoch"
                            | "infinity"
                            | "-infinity"
                    ) && !u.chars().any(|c| c.is_ascii_digit())
                }
                _ => false,
            };
            if invalid {
                Some(MutationResult::conflict(format!(
                    "invalid input syntax for type {}: {}",
                    ty_raw, lit
                )))
            } else {
                None
            }
        };
        if let AlterTableActionMutation::AddColumn {
            ty: Some(ty_raw),
            default: Some(expr),
            ..
        } = &alter.action
        {
            if let Some(err) = check_default_literal(ty_raw, expr) {
                return err;
            }
            if let Some(err) = self.check_tx_added_enum_default_expr(None, Some(ty_raw), expr) {
                return err;
            }
        }
        if let AlterTableActionMutation::SetDefault {
            column,
            default: Some(expr),
        } = &alter.action
            && let Some(RelationOverlay::Present(rel)) = self.local.relations.get(&alter.id)
            && let Some(col_meta) = rel.get_column(column)
        {
            if let Some(ty_raw) = col_meta.data_type.as_deref()
                && let Some(err) = check_default_literal(ty_raw, expr)
            {
                return err;
            }
            if let Some(err) = self.check_tx_added_enum_default_expr(
                col_meta.type_id.as_ref(),
                col_meta.data_type.as_deref(),
                expr,
            ) {
                return err;
            }
        }

        if let AlterTableActionMutation::OwnerTo { new_owner } = &alter.action {
            let Some((owner, known)) = self.role_fact_identity(new_owner) else {
                return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
            };
            if !known {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
            if known && self.local.roles_known && self.present_role(&owner).is_none() {
                return MutationResult::conflict(format!("role '{}' does not exist", owner));
            }
            if known && !self.local.roles_known {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
            self.snapshot_relation(&alter.id);
            let result = match self.local.relations.get_mut(&alter.id) {
                Some(RelationOverlay::Present(relation)) => {
                    relation.owner = ObjectId::new("", owner.clone());
                    MutationResult::Applied
                }
                _ => MutationResult::conflict(format!("relation '{}' does not exist", alter.id)),
            };
            if matches!(result, MutationResult::Applied) {
                self.transfer_owned_sequence_owners(&alter.id, &ObjectId::new("", owner));
            }
            return result;
        }

        // Validate all targets before taking snapshots or creating implicit
        // sequences. RelationState's low-level column helper intentionally
        // ignores missing names, but PostgreSQL rejects those ALTER TABLE
        // actions; silently continuing would make later state look valid.
        let Some(RelationOverlay::Present(relation)) = self.local.relations.get(&alter.id) else {
            return MutationResult::conflict(format!("relation '{}' does not exist", alter.id));
        };
        let relation_columns_known =
            !relation.columns.is_empty() || relation.estimated_rows.is_some();
        if let AlterTableActionMutation::SetRuleMode { rule_name, mode } = &alter.action {
            let Some(rule_name) = rule_name else {
                return self.unresolved_statement(EvidenceCode::UnsupportedSemantics);
            };
            if !relation.rules.contains_key(rule_name) {
                return MutationResult::conflict(format!(
                    "rule '{}' does not exist on relation '{}'",
                    rule_name, alter.id
                ));
            }
            self.snapshot_relation(&alter.id);
            let Some(RelationOverlay::Present(relation)) = self.local.relations.get_mut(&alter.id)
            else {
                unreachable!("relation presence was checked before rule mutation")
            };
            relation.rules.insert(rule_name.clone(), *mode);
            return MutationResult::Applied;
        }
        // Adding a column does not need to enumerate existing columns when the
        // baseline is incomplete; the new column is still represented in the
        // post-statement state.  Other column-targeting actions remain
        // conservative until their target list is known.
        if alter.only && partitioned {
            match &alter.action {
                AlterTableActionMutation::AddColumn { .. } => {
                    return MutationResult::conflict(
                        "cannot add column to only the partitioned table".to_string(),
                    );
                }
                AlterTableActionMutation::DropColumn { .. } => {
                    return MutationResult::conflict(
                        "cannot drop column from only the partitioned table".to_string(),
                    );
                }
                AlterTableActionMutation::SetType { .. } => {
                    return MutationResult::conflict(
                        "cannot alter data type of only the partitioned table".to_string(),
                    );
                }
                AlterTableActionMutation::DropNotNull { .. }
                    if !self.local.graph.partitions_of(&alter.id).is_empty() =>
                {
                    return MutationResult::conflict(
                        "cannot drop NOT NULL from only the partitioned table, when partitions exist"
                            .to_string(),
                    );
                }
                AlterTableActionMutation::SetNotNull { column } => {
                    let partitions: Vec<ObjectId> = self
                        .local
                        .graph
                        .partitions_of(&alter.id)
                        .into_iter()
                        .cloned()
                        .collect();
                    if partitions.iter().any(|pid| {
                        self.local.relations.get(pid).is_some_and(|ov| match ov {
                            RelationOverlay::Present(child) => {
                                child.get_column(column).is_some_and(|c| c.is_nullable)
                            }
                            RelationOverlay::Dropped => false,
                        })
                    }) {
                        return MutationResult::conflict(format!(
                            "cannot set NOT NULL on only partitioned table \"{}\" when partitions lack NOT NULL on column \"{}\"",
                            alter.id, column
                        ));
                    }
                }
                _ => {}
            }
        }
        if !relation_columns_known
            && matches!(
                alter.action,
                AlterTableActionMutation::DropColumn { .. }
                    | AlterTableActionMutation::RenameColumn { .. }
                    | AlterTableActionMutation::SetNotNull { .. }
                    | AlterTableActionMutation::DropNotNull { .. }
                    | AlterTableActionMutation::SetType { .. }
                    | AlterTableActionMutation::SetDefault { .. }
                    | AlterTableActionMutation::AddIdentity { .. }
                    | AlterTableActionMutation::DropIdentity { .. }
                    | AlterTableActionMutation::SetIdentityGeneration { .. }
                    | AlterTableActionMutation::SetStorage { .. }
                    | AlterTableActionMutation::SetCompression { .. }
                    | AlterTableActionMutation::SetStatistics { .. }
                    | AlterTableActionMutation::SetGeneratedExpression { .. }
                    | AlterTableActionMutation::DropGeneratedExpression { .. }
                    | AlterTableActionMutation::SetColumnOptions { .. }
                    | AlterTableActionMutation::ResetColumnOptions { .. }
            )
        {
            return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
        }
        if let Some(early) = self.preflight_alter_table_column_action(alter, partitioned) {
            return early;
        }
        if let Some(early) =
            self.preflight_alter_table_constraint_action(alter, relation_columns_known)
        {
            return early;
        }
        if let Some(early) = self.preflight_alter_table_hierarchy_and_table_action(alter) {
            return early;
        }
        let effective_fk_target_columns =
            match self.preflight_alter_table_triggers_and_fk_target(alter) {
                Ok(columns) => columns,
                Err(early) => return early,
            };
        let (implicit_add, owned_sequences_for_column) =
            match self.preflight_alter_table_sequences_and_using_index(alter) {
                Ok(pair) => pair,
                Err(early) => return early,
            };
        let drop_plan = match self.plan_drop_column_dependents(alter) {
            Ok(plan) => plan,
            Err(result) => return result,
        };
        let drop_column_constraints = drop_plan.constraints;
        let drop_column_indexes = drop_plan.indexes;
        let drop_column_statistics = drop_plan.statistics;
        let cascade_generated_columns = drop_plan.cascade_generated_columns;
        let cascade_view_roots = drop_plan.cascade_view_roots;
        let cascade_routine_roots = drop_plan.cascade_routine_roots;

        self.snapshot_relation(&alter.id);
        let context = AlterTableContext {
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
        };
        self.commit_alter_table(alter, context)
    }

    /// Validates column-level `ALTER TABLE` actions and table persistence transitions.
    fn preflight_alter_table_column_action(
        &mut self,
        alter: &AlterTable,
        _partitioned: bool,
    ) -> Option<MutationResult> {
        let Some(RelationOverlay::Present(relation)) = self.local.relations.get(&alter.id) else {
            return Some(MutationResult::conflict(format!(
                "relation '{}' does not exist",
                alter.id
            )));
        };
        let mut identity_descendant_evidence_incomplete = false;
        match &alter.action {
            AlterTableActionMutation::AddColumn {
                name,
                ty,
                default,
                generation,
                generated_expr,
                ..
            } if !relation.has_column(name)
                && ((matches!(
                    generation,
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                ) && ty.as_deref().is_some_and(|raw| self.type_is_domain(raw)))
                    || (default.is_some()
                        && matches!(
                            generation,
                            crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                                | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                        ))
                    || generated_expr.as_ref().is_some_and(|expr| {
                        self.expr_calls_non_immutable_function(expr)
                            || expr.referenced_columns().is_none_or(|refs| {
                                refs.iter().any(|r| {
                                    r == name
                                        || !relation.has_column(r)
                                        || relation.generated_columns.contains_key(r)
                                })
                            })
                    })) =>
            {
                if matches!(
                    generation,
                    crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                ) && ty.as_deref().is_some_and(|raw| self.type_is_domain(raw))
                {
                    return Some(MutationResult::conflict(format!(
                        "virtual generated column \"{name}\" cannot have a domain type"
                    )));
                }
                if default.is_some()
                    && matches!(
                        generation,
                        crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                            | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual
                    )
                {
                    return Some(MutationResult::conflict(format!(
                        "both default and generation expression specified for column \"{name}\" of table \"{}\"",
                        alter.id
                    )));
                }
                if let Some(expr) = generated_expr {
                    if self.expr_calls_non_immutable_function(expr) {
                        return Some(MutationResult::conflict(format!(
                            "generation expression for column \"{name}\" is not immutable"
                        )));
                    }
                    let Some(refs) = expr.referenced_columns() else {
                        return Some(self.unresolved_statement(EvidenceCode::UnsupportedSemantics));
                    };
                    if let Some(bad) = refs.iter().find(|r| {
                        *r == name
                            || !relation.has_column(r)
                            || relation.generated_columns.contains_key(*r)
                    }) {
                        return Some(MutationResult::conflict(format!(
                            "generated expression for '{}.{name}' references invalid column '{bad}'",
                            alter.id
                        )));
                    }
                }
            }
            AlterTableActionMutation::AddColumn {
                name,
                ty,
                if_not_exists,
                ..
            } if relation.has_column(name) => {
                return Some(if *if_not_exists {
                    MutationResult::NoOp
                } else {
                    MutationResult::conflict(format!(
                        "column '{}' already exists with type {}; this statement adds it again with type {}",
                        name,
                        relation
                            .columns
                            .iter()
                            .find(|column| column.name == *name)
                            .and_then(|column| column.data_type.as_deref())
                            .unwrap_or("unknown"),
                        ty.as_deref().unwrap_or("unknown"),
                    ))
                });
            }
            AlterTableActionMutation::DropColumn {
                name, if_exists, ..
            } if !relation.has_column(name) => {
                return Some(if *if_exists {
                    MutationResult::NoOp
                } else {
                    MutationResult::conflict(format!(
                        "column '{}' does not exist on relation '{}'",
                        name, alter.id
                    ))
                });
            }
            AlterTableActionMutation::DropColumn { name, .. }
                if relation
                    .column_inheritance
                    .get(name)
                    .is_some_and(|inh| inh.parent_count > 0) =>
            {
                return Some(MutationResult::conflict(format!(
                    "cannot drop inherited column \"{name}\""
                )));
            }
            AlterTableActionMutation::RenameColumn { from, to } => {
                if !relation.has_column(from) {
                    return Some(MutationResult::conflict(format!(
                        "column '{}' does not exist on relation '{}'",
                        from, alter.id
                    )));
                }
                if relation
                    .column_inheritance
                    .get(from)
                    .is_some_and(|inh| inh.parent_count > 0)
                {
                    return Some(MutationResult::conflict(format!(
                        "cannot rename inherited column \"{from}\""
                    )));
                }
                if relation.has_column(to) {
                    return Some(MutationResult::conflict(format!(
                        "column '{}' already exists on relation '{}'",
                        to, alter.id
                    )));
                }
                if relation.generated_columns.values().any(|generated| {
                    generated.expression.as_deref().is_none_or(|source| {
                        crate::_internal::analysis::expr_visitor::ExprVisitor::rename_column_source(
                            source,
                            &alter.id.name,
                            from,
                            to,
                        )
                        .is_none()
                    })
                }) {
                    return Some(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                }
            }
            AlterTableActionMutation::AddIdentity { column, .. } => {
                let Some(column_state) = relation.get_column(column) else {
                    return Some(MutationResult::conflict(format!(
                        "column '{}' does not exist on relation '{}'",
                        column, alter.id
                    )));
                };
                if self.local.graph.edges().iter().any(|edge| {
                    edge.dependent == alter.id
                        && matches!(
                            edge.kind,
                            DependencyKind::PartitionOf | DependencyKind::PartitionDetachPending
                        )
                }) {
                    return Some(MutationResult::conflict(
                        "cannot add identity to a column of a partition",
                    ));
                }
                if column_state.is_nullable {
                    return Some(MutationResult::conflict(format!(
                        "column '{}' of relation '{}' must be declared NOT NULL before identity can be added",
                        column, alter.id
                    )));
                }
                if relation.identity_columns.contains_key(column) {
                    return Some(MutationResult::conflict(format!(
                        "column '{}' of relation '{}' is already an identity column",
                        column, alter.id
                    )));
                }
                // PostgreSQL records generated columns in pg_attrdef, so the
                // default check fires before its generated-column check.
                let has_default = column_state.default.is_some()
                    || column_state.default_expr_text.is_some()
                    || relation.generated_columns.contains_key(column)
                    || column_state.generated == Some(true);
                let data_type = column_state.data_type.clone();
                if has_default {
                    return Some(MutationResult::conflict(format!(
                        "column '{}' of relation '{}' already has a default value",
                        column, alter.id
                    )));
                }
                let Some(data_type) = data_type else {
                    return Some(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                };
                if crate::_internal::analysis::state::apply_sequence::sequence_type(&data_type)
                    .is_none()
                {
                    return Some(MutationResult::conflict(
                        "identity column type must be smallint, integer, or bigint".to_string(),
                    ));
                }
                // Adding identity to a partitioned table recurses into every
                // existing partition, where a local default aborts the whole
                // statement (PostgreSQL's ATExecAddIdentity).
                let mut descendant_evidence_incomplete = false;
                for descendant in self.partition_descendants(&alter.id) {
                    let Some(RelationOverlay::Present(child)) =
                        self.local.relations.get(&descendant)
                    else {
                        descendant_evidence_incomplete = true;
                        continue;
                    };
                    let Some(child_column) = child.get_column(column) else {
                        descendant_evidence_incomplete = true;
                        continue;
                    };
                    if child_column.default.is_some()
                        || child.generated_columns.contains_key(column)
                        || child_column.generated == Some(true)
                    {
                        return Some(MutationResult::conflict(format!(
                            "column '{}' of relation '{}' already has a default value",
                            column, descendant
                        )));
                    }
                }
                identity_descendant_evidence_incomplete = descendant_evidence_incomplete;
            }
            AlterTableActionMutation::SetNotNull { column }
            | AlterTableActionMutation::AddNotNullConstraint { column, .. }
            | AlterTableActionMutation::DropNotNull { column }
            | AlterTableActionMutation::SetType { column, .. }
            | AlterTableActionMutation::SetDefault { column, .. }
            | AlterTableActionMutation::DropIdentity { column, .. }
            | AlterTableActionMutation::SetIdentityGeneration { column, .. }
            | AlterTableActionMutation::SetStorage { column, .. }
            | AlterTableActionMutation::SetCompression { column, .. }
            | AlterTableActionMutation::SetStatistics { column, .. }
            | AlterTableActionMutation::SetGeneratedExpression { column, .. }
            | AlterTableActionMutation::DropGeneratedExpression { column, .. }
            | AlterTableActionMutation::SetColumnOptions { column, .. }
            | AlterTableActionMutation::ResetColumnOptions { column, .. }
                if !relation.has_column(column) =>
            {
                return Some(MutationResult::conflict(format!(
                    "column '{}' does not exist on relation '{}'",
                    column, alter.id
                )));
            }
            AlterTableActionMutation::DropIdentity { column, if_exists }
                if !relation.identity_columns.contains_key(column) =>
            {
                return Some(if *if_exists {
                    MutationResult::NoOp
                } else {
                    MutationResult::conflict(format!(
                        "column \"{}\" of relation \"{}\" is not an identity column",
                        column, alter.id
                    ))
                });
            }
            AlterTableActionMutation::SetIdentityGeneration { column, .. }
                if !relation.identity_columns.contains_key(column) =>
            {
                return Some(MutationResult::conflict(format!(
                    "column \"{}\" of relation \"{}\" is not an identity column",
                    column, alter.id
                )));
            }
            AlterTableActionMutation::DropNotNull { column }
                if self.local.graph.edges().iter().any(|edge| {
                    self.dependency_edge_is_current(edge)
                        && self.local.graph.resolve_rename(&edge.dependent) == &alter.id
                        && matches!(
                            &edge.kind,
                            DependencyKind::ConstraintOnRelation {
                                is_primary: true,
                                columns,
                                ..
                            } if columns.contains(column)
                        )
                }) =>
            {
                return Some(MutationResult::conflict(format!(
                    "column \"{column}\" is in a primary key"
                )));
            }
            AlterTableActionMutation::DropNotNull { column }
                if self.local.graph.edges().iter().any(|edge| {
                    if !self.dependency_edge_is_current(edge)
                        || !matches!(
                            edge.kind,
                            DependencyKind::PartitionOf | DependencyKind::InheritanceOf
                        )
                        || self.local.graph.resolve_rename(&edge.dependent) != &alter.id
                    {
                        return false;
                    }
                    let parent_id = self.local.graph.resolve_rename(&edge.referenced);
                    matches!(
                        self.local.relations.get(parent_id),
                        Some(RelationOverlay::Present(parent))
                            if parent.get_column(column).is_some_and(|c| !c.is_nullable)
                    )
                }) =>
            {
                return Some(MutationResult::conflict(format!(
                    "column \"{column}\" is marked NOT NULL in parent table"
                )));
            }
            AlterTableActionMutation::SetDefault { column, .. }
            | AlterTableActionMutation::DropNotNull { column }
                if relation.identity_columns.contains_key(column) =>
            {
                return Some(MutationResult::conflict(format!(
                    "column \"{}\" of relation \"{}\" is an identity column",
                    column, alter.id
                )));
            }
            AlterTableActionMutation::SetDefault { column, .. }
                if relation.generated_columns.contains_key(column) =>
            {
                return Some(MutationResult::conflict(format!(
                    "column \"{}\" of relation \"{}\" is a generated column",
                    column, alter.id
                )));
            }
            AlterTableActionMutation::SetStorage { column, mode }
                if !mode.eq_ignore_ascii_case("PLAIN") && !mode.eq_ignore_ascii_case("DEFAULT") =>
            {
                if let Some(raw_dt) = relation
                    .get_column(column)
                    .and_then(|c| c.data_type.as_deref())
                {
                    let base_dt = self.unwrap_domain_base_type(raw_dt, false);
                    let parsed = ParsedDataType::parse(&base_dt, self.builtin_types());
                    let is_enum = self
                        .resolve_type_reference(&base_dt)
                        .and_then(|tid| self.local.types.get(&tid))
                        .is_some_and(|ov| {
                            matches!(
                                ov,
                                crate::_internal::model::types::TypeOverlay::Present(ts)
                                    if matches!(ts.kind, crate::_internal::model::types::TypeKind::Enum { .. })
                            )
                        });
                    if parsed.array_dimensions == 0 && (parsed.fixed_bits().is_some() || is_enum) {
                        return Some(MutationResult::conflict(format!(
                            "column data type {raw_dt} can only have storage PLAIN"
                        )));
                    }
                }
            }
            AlterTableActionMutation::SetCompression {
                method: Some(method),
                ..
            } if !method.eq_ignore_ascii_case("pglz") => {
                // lz4 availability is a PostgreSQL build capability, not a
                // catalog fact carried by V8. Do not claim an exact result.
                return Some(self.unresolved_statement(EvidenceCode::UnsupportedSemantics));
            }
            AlterTableActionMutation::SetGeneratedExpression { column, expr, .. } => {
                let Some(generated) = relation.generated_columns.get(column) else {
                    return Some(MutationResult::conflict(format!(
                        "column '{}.{}' is not a generated column",
                        alter.id, column
                    )));
                };
                if generated.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual
                {
                    if self.pg_version().num().is_some_and(|v| v < 190_000)
                        && self
                            .local
                            .constraints
                            .iter()
                            .any(|((table_id, _), constraint)| {
                                table_id == &alter.id && constraint.kind == ConstraintKind::Check
                            })
                    {
                        return Some(MutationResult::conflict(
                            "ALTER TABLE / SET EXPRESSION is not supported for virtual generated columns in tables with check constraints",
                        ));
                    }
                    if self.relation_is_in_any_publication(&alter.id) {
                        return Some(MutationResult::conflict(
                            "ALTER TABLE / SET EXPRESSION is not supported for virtual generated columns in tables that are part of a publication",
                        ));
                    }
                }
                if self.expr_calls_non_immutable_function(expr) {
                    return Some(MutationResult::conflict(format!(
                        "generation expression for column \"{column}\" is not immutable"
                    )));
                }
                let Some(references) = expr.referenced_columns() else {
                    return Some(self.unresolved_statement(EvidenceCode::UnsupportedSemantics));
                };
                if let Some(reference) = references.iter().find(|reference| {
                    *reference == column
                        || !relation.has_column(reference)
                        || relation.generated_columns.contains_key(*reference)
                }) {
                    return Some(MutationResult::conflict(format!(
                        "generated expression for '{}.{}' references invalid column '{}'",
                        alter.id, column, reference
                    )));
                }
            }
            AlterTableActionMutation::SetPersistence { persistence } => {
                if relation.persistence == Persistence::Temporary {
                    return Some(MutationResult::conflict(format!(
                        "cannot change logged status of table \"{}\" because it is temporary",
                        alter.id
                    )));
                }
                if relation.persistence == *persistence {
                    return Some(MutationResult::NoOp);
                }
                if *persistence == Persistence::Unlogged
                    && self.relation_is_in_any_publication(&alter.id)
                {
                    return Some(MutationResult::conflict(format!(
                        "cannot change table \"{}\" to unlogged because it is part of a publication",
                        alter.id
                    )));
                }
                let resolved_self = self.local.graph.resolve_rename(&alter.id);
                for edge in self.local.graph.edges() {
                    if !self.dependency_edge_is_current(edge)
                        || !matches!(edge.kind, DependencyKind::ForeignKey { .. })
                    {
                        continue;
                    }
                    let dependent = self.local.graph.resolve_rename(&edge.dependent);
                    let referenced = self.local.graph.resolve_rename(&edge.referenced);
                    if dependent == referenced {
                        continue;
                    }
                    if *persistence == Persistence::Unlogged && referenced == resolved_self {
                        if let Some(RelationOverlay::Present(other)) =
                            self.local.relations.get(dependent)
                            && other.persistence == Persistence::Permanent
                        {
                            return Some(MutationResult::conflict(format!(
                                "could not change table \"{}\" to unlogged because it references logged table \"{}\"",
                                alter.id, dependent
                            )));
                        }
                    } else if *persistence == Persistence::Permanent
                        && dependent == resolved_self
                        && let Some(RelationOverlay::Present(other)) =
                            self.local.relations.get(referenced)
                        && other.persistence == Persistence::Unlogged
                    {
                        return Some(MutationResult::conflict(format!(
                            "could not change table \"{}\" to logged because it references unlogged table \"{}\"",
                            alter.id, referenced
                        )));
                    }
                }
            }
            AlterTableActionMutation::DropGeneratedExpression { column, if_exists } => {
                match relation.generated_columns.get(column) {
                    None => {
                        return Some(if *if_exists {
                            MutationResult::NoOp
                        } else {
                            MutationResult::conflict(format!(
                                "column '{}.{}' has no generated expression",
                                alter.id, column
                            ))
                        });
                    }
                    Some(g)
                        if g.kind
                            == crate::_internal::model::relation::GeneratedColumnKind::Virtual =>
                    {
                        return Some(MutationResult::conflict(format!(
                            "ALTER TABLE / DROP EXPRESSION is not supported for virtual generated column \"{column}\""
                        )));
                    }
                    Some(_) => {}
                }
            }
            _ => {}
        }
        if identity_descendant_evidence_incomplete {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }
        None
    }

    /// Validates constraint creation, drop, rename, validation, and modification actions.
    fn preflight_alter_table_constraint_action(
        &mut self,
        alter: &AlterTable,
        relation_columns_known: bool,
    ) -> Option<MutationResult> {
        let Some(RelationOverlay::Present(relation)) = self.local.relations.get(&alter.id) else {
            return Some(MutationResult::conflict(format!(
                "relation '{}' does not exist",
                alter.id
            )));
        };
        match &alter.action {
            AlterTableActionMutation::DropConstraint {
                name,
                if_exists,
                cascade,
            } => {
                let member_id = ObjectId::new(
                    alter.id.schema.clone(),
                    format!("{}.{}", alter.id.name, name),
                );
                if let Some(result) = self.extension_member_drop_conflict(
                    crate::_internal::model::extension::ExtensionMemberKind::Constraint,
                    &member_id,
                    "constraint",
                ) {
                    return Some(result);
                }
                if !self
                    .local
                    .constraints
                    .contains_key(&(alter.id.clone(), name.clone()))
                {
                    return Some(
                        if *if_exists
                            && self.baseline_covers_family_object(
                                &alter.id,
                                crate::_internal::db::cache::CatalogFamily::Relations,
                            )
                        {
                            MutationResult::NoOp
                        } else if self.baseline_covers_family_object(
                            &alter.id,
                            crate::_internal::db::cache::CatalogFamily::Relations,
                        ) {
                            MutationResult::conflict(format!(
                                "constraint '{}' does not exist on relation '{}'",
                                name, alter.id
                            ))
                        } else {
                            self.unresolved(EvidenceCode::CatalogCoverageIncomplete)
                        },
                    );
                }
                if !*cascade
                    && let Some(constraint) = self
                        .local
                        .constraints
                        .get(&(alter.id.clone(), name.clone()))
                    && matches!(
                        constraint.kind,
                        ConstraintKind::PrimaryKey | ConstraintKind::Unique
                    )
                {
                    let resolved_table = self.local.graph.resolve_rename(&alter.id).clone();
                    let constraint_cols: HashSet<String> = self
                        .local
                        .graph
                        .edges()
                        .iter()
                        .filter_map(|e| match &e.kind {
                            DependencyKind::ConstraintOnRelation {
                                constraint_name,
                                columns,
                                ..
                            } if self.dependency_edge_is_current(e)
                                && self.local.graph.resolve_rename(&e.dependent)
                                    == &resolved_table
                                && constraint_name == name =>
                            {
                                Some(columns.iter().cloned())
                            }
                            _ => None,
                        })
                        .flatten()
                        .collect();
                    let referenced_by_fk = self.local.graph.edges().iter().any(|e| {
                        if !self.dependency_edge_is_current(e) {
                            return false;
                        }
                        if let DependencyKind::ForeignKey { to_columns, .. } = &e.kind
                            && self.local.graph.resolve_rename(&e.referenced) == &resolved_table
                        {
                            if constraint_cols.is_empty() || to_columns.is_empty() {
                                matches!(constraint.kind, ConstraintKind::PrimaryKey)
                            } else {
                                to_columns.iter().all(|c| constraint_cols.contains(c))
                            }
                        } else {
                            false
                        }
                    });
                    if referenced_by_fk {
                        return Some(MutationResult::conflict(format!(
                            "cannot drop constraint '{}' on table '{}' because other objects depend on it; use CASCADE",
                            name, alter.id
                        )));
                    }
                }
            }
            AlterTableActionMutation::ValidateConstraint {
                constraint_name: name,
            } => {
                let Some(constraint) = self
                    .local
                    .constraints
                    .get(&(alter.id.clone(), name.clone()))
                else {
                    return Some(MutationResult::conflict(format!(
                        "constraint '{}' does not exist on relation '{}'",
                        name, alter.id
                    )));
                };
                if !matches!(
                    constraint.kind,
                    ConstraintKind::Check | ConstraintKind::ForeignKey | ConstraintKind::NotNull
                ) {
                    return Some(MutationResult::conflict(format!(
                        "constraint \"{name}\" of relation \"{}\" is not a foreign key, check, or not-null constraint",
                        alter.id
                    )));
                }
                if !constraint.enforced {
                    return Some(MutationResult::conflict(format!(
                        "cannot validate constraint \"{name}\" on relation \"{}\" because it is NOT ENFORCED",
                        alter.id
                    )));
                }
                // PostgreSQL returns without a scan when the constraint is
                // already valid.
                if constraint.validated {
                    return Some(MutationResult::NoOp);
                }
            }
            AlterTableActionMutation::RenameConstraint { old_name, new_name } => {
                if !self
                    .local
                    .constraints
                    .contains_key(&(alter.id.clone(), old_name.clone()))
                {
                    return Some(MutationResult::conflict(format!(
                        "constraint '{}' does not exist on relation '{}'",
                        old_name, alter.id
                    )));
                }
                if self
                    .local
                    .constraints
                    .contains_key(&(alter.id.clone(), new_name.clone()))
                {
                    return Some(MutationResult::conflict(format!(
                        "constraint '{}' already exists on relation '{}'",
                        new_name, alter.id
                    )));
                }
                let constraint = &self.local.constraints[&(alter.id.clone(), old_name.clone())];
                if matches!(
                    constraint.kind,
                    ConstraintKind::PrimaryKey | ConstraintKind::Unique | ConstraintKind::Exclusion
                ) && let Some(index) = &constraint.backing_index
                {
                    return Some(self.apply_rename_relation(&Rename {
                        old_id: index.clone(),
                        new_id: ObjectId::new(index.schema.clone(), new_name.clone()),
                        if_exists: false,
                    }));
                }
            }
            AlterTableActionMutation::AddForeignKey {
                constraint_name,
                from_columns,
                not_valid,
                ..
            } => {
                if *not_valid
                    && relation.partition_type.is_some()
                    && self.pg_version().num().is_none_or(|v| v < 180_000)
                {
                    return Some(MutationResult::conflict(format!(
                        "cannot add NOT VALID foreign key on partitioned table \"{}\"",
                        alter.id
                    )));
                }
                let name = constraint_name.clone().unwrap_or_else(|| {
                    self.next_generated_constraint_name_avoiding(
                        &alter.id,
                        &alter.id.name,
                        Some(&from_columns.join("_")),
                        "fkey",
                        &HashSet::new(),
                    )
                });
                if self
                    .local
                    .constraints
                    .contains_key(&(alter.id.clone(), name.clone()))
                {
                    return Some(MutationResult::conflict(format!(
                        "constraint '{}' already exists on relation '{}'",
                        name, alter.id
                    )));
                }
            }
            AlterTableActionMutation::AddNotNullConstraint {
                constraint_name,
                column,
                not_valid,
                no_inherit,
            } => {
                if *no_inherit && relation.partition_type.is_some() {
                    return Some(MutationResult::conflict(format!(
                        "cannot define NOT NULL constraint with NO INHERIT on partitioned table \"{}\"",
                        alter.id
                    )));
                }
                if let Some(name) = constraint_name
                    && self
                        .local
                        .constraints
                        .contains_key(&(alter.id.clone(), name.clone()))
                {
                    return Some(MutationResult::conflict(format!(
                        "constraint '{}' already exists on relation '{}'",
                        name, alter.id
                    )));
                }
                if !*not_valid
                    && let Some((tbl, existing_name)) =
                        self.not_null_constraint_for_column(&alter.id, column)
                    && self
                        .local
                        .constraints
                        .get(&(tbl, existing_name.clone()))
                        .is_some_and(|c| !c.validated)
                {
                    return Some(MutationResult::conflict(format!(
                        "cannot add valid NOT NULL constraint on column \"{column}\": constraint \"{existing_name}\" is NOT VALID"
                    )));
                }
                if *not_valid {
                    let already_valid_not_null = self
                        .local
                        .relations
                        .get(&alter.id)
                        .and_then(|ov| match ov {
                            RelationOverlay::Present(rel) => rel.get_column(column),
                            RelationOverlay::Dropped => None,
                        })
                        .is_some_and(|col| !col.is_nullable)
                        && !self
                            .not_null_constraint_for_column(&alter.id, column)
                            .and_then(|(tbl, cname)| self.local.constraints.get(&(tbl, cname)))
                            .is_some_and(|c| !c.validated);
                    if already_valid_not_null {
                        return Some(MutationResult::conflict(format!(
                            "cannot add NOT VALID NOT NULL constraint on column \"{column}\" of relation \"{}\": column is already NOT NULL",
                            alter.id
                        )));
                    }
                }
            }
            AlterTableActionMutation::AddCheckConstraint {
                constraint_name,
                columns,
                columns_complete,
                has_subquery,
                is_deferrable,
                no_inherit,
                ..
            } => {
                if *has_subquery {
                    return Some(MutationResult::conflict(
                        "cannot use subquery in check constraint".to_string(),
                    ));
                }
                if *is_deferrable {
                    return Some(MutationResult::conflict(
                        "CHECK constraints cannot be marked DEFERRABLE".to_string(),
                    ));
                }
                if *no_inherit && relation.partition_type.is_some() {
                    return Some(MutationResult::conflict(format!(
                        "cannot add NO INHERIT constraint to partitioned table \"{}\"",
                        alter.id
                    )));
                }
                if alter.only && relation.partition_type.is_some() {
                    let has_partitions = self.local.graph.edges().iter().any(|edge| {
                        edge.referenced == alter.id
                            && matches!(
                                edge.kind,
                                DependencyKind::PartitionOf
                                    | DependencyKind::PartitionDetachPending
                            )
                    });
                    if has_partitions {
                        return Some(MutationResult::conflict(format!(
                            "cannot add NOT INHERITED constraint to partitioned table \"{}\" with existing partitions",
                            alter.id
                        )));
                    }
                }
                let has_column_facts =
                    !self.baseline_relation_is_known(&alter.id) || !relation.columns.is_empty();
                if has_column_facts
                    && relation.columns_complete
                    && *columns_complete
                    && let Some(missing) = columns
                        .iter()
                        .find(|c| *c != &alter.id.name && !relation.has_column(c))
                {
                    return Some(MutationResult::conflict(format!(
                        "column \"{missing}\" referenced in CHECK constraint does not exist on relation \"{}\"",
                        alter.id
                    )));
                }
                let name = constraint_name.clone().unwrap_or_else(|| {
                    self.next_generated_constraint_name_avoiding(
                        &alter.id,
                        &alter.id.name,
                        (*columns_complete && columns.len() == 1).then(|| columns[0].as_str()),
                        "check",
                        &HashSet::new(),
                    )
                });
                if self
                    .local
                    .constraints
                    .contains_key(&(alter.id.clone(), name.clone()))
                {
                    return Some(MutationResult::conflict(format!(
                        "constraint '{}' already exists on relation '{}'",
                        name, alter.id
                    )));
                }
            }
            AlterTableActionMutation::AddExcludeConstraint {
                constraint_name,
                columns,
                columns_complete,
                not_enforced,
                ..
            } => {
                if *not_enforced {
                    return Some(MutationResult::conflict(
                        "exclusion constraints cannot be marked NOT ENFORCED".to_string(),
                    ));
                }
                if relation.partition_type.is_some()
                    && (self.baseline_relation_is_known(&alter.id)
                        || self.local.graph.partitions_of(&alter.id).is_empty())
                {
                    return Some(MutationResult::conflict(format!(
                        "exclusion constraints are not supported on partitioned tables (\"{}\")",
                        alter.id
                    )));
                }
                let has_column_facts =
                    !self.baseline_relation_is_known(&alter.id) || !relation.columns.is_empty();
                if has_column_facts
                    && relation.columns_complete
                    && *columns_complete
                    && let Some(missing) = columns
                        .iter()
                        .find(|c| *c != &alter.id.name && !relation.has_column(c))
                {
                    return Some(MutationResult::conflict(format!(
                        "column \"{missing}\" referenced in EXCLUDE constraint does not exist on relation \"{}\"",
                        alter.id
                    )));
                }
                let name = constraint_name.clone().unwrap_or_else(|| {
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
                if self
                    .local
                    .constraints
                    .contains_key(&(alter.id.clone(), name.clone()))
                {
                    return Some(MutationResult::conflict(format!(
                        "constraint '{}' already exists on relation '{}'",
                        name, alter.id
                    )));
                }
            }
            AlterTableActionMutation::AddUniqueConstraint {
                constraint_name,
                columns,
                using_index,
                without_overlaps,
                ..
            }
            | AlterTableActionMutation::AddPrimaryKeyConstraint {
                constraint_name,
                columns,
                using_index,
                without_overlaps,
                ..
            } => {
                if using_index.is_none() {
                    if columns.is_empty() {
                        return Some(MutationResult::conflict(
                            "key constraint must name at least one column".to_string(),
                        ));
                    }
                    let mut key_columns = HashSet::new();
                    for column in columns {
                        if !key_columns.insert(column) {
                            return Some(MutationResult::conflict(format!(
                                "column '{}' appears more than once in a key constraint",
                                column
                            )));
                        }
                        if relation_columns_known && !relation.has_column(column) {
                            return Some(MutationResult::conflict(format!(
                                "constraint references column '{}' which does not exist on relation '{}'",
                                column, alter.id
                            )));
                        }
                        if relation.generated_columns.get(column).is_some_and(|g| {
                            g.kind
                                == crate::_internal::model::relation::GeneratedColumnKind::Virtual
                        }) {
                            let kind_label = if matches!(
                                &alter.action,
                                AlterTableActionMutation::AddPrimaryKeyConstraint { .. }
                            ) {
                                "PRIMARY KEY"
                            } else {
                                "UNIQUE"
                            };
                            return Some(MutationResult::conflict(format!(
                                "{kind_label} constraints on virtual generated columns are not supported (column \"{column}\")"
                            )));
                        }
                    }
                    if *without_overlaps
                        && let Some(last_col) = columns.last()
                        && let Some(ty) = relation
                            .get_column(last_col)
                            .and_then(|c| c.data_type.as_deref())
                        && self.type_is_range_or_multirange(ty) == Some(false)
                    {
                        return Some(MutationResult::conflict(format!(
                            "column \"{last_col}\" in WITHOUT OVERLAPS constraint must be a range or multirange type (got {ty})"
                        )));
                    }
                }
                if relation.partition_type.is_some() {
                    let effective_key_cols: Option<Vec<String>> = if let Some(idx_id) = using_index
                    {
                        self.local.graph.edges().iter().find_map(|edge| {
                            if edge.dependent == *idx_id
                                && let DependencyKind::IndexOnRelation { definition, .. } =
                                    &edge.kind
                            {
                                Some(definition.key_column_names())
                            } else {
                                None
                            }
                        })
                    } else {
                        Some(columns.clone())
                    };
                    let kind_label = if matches!(
                        &alter.action,
                        AlterTableActionMutation::AddPrimaryKeyConstraint { .. }
                    ) {
                        "PRIMARY KEY"
                    } else {
                        "UNIQUE"
                    };
                    if let Some(eff_cols) = effective_key_cols
                        && let Some(conflict) = Self::validate_partitioned_unique_key(
                            &alter.id,
                            relation.partition_by.as_deref(),
                            &relation.partition_keys,
                            &eff_cols,
                            kind_label,
                        )
                    {
                        return Some(conflict);
                    }
                }
                if matches!(
                    &alter.action,
                    AlterTableActionMutation::AddPrimaryKeyConstraint { .. }
                ) {
                    if self
                        .local
                        .constraints
                        .iter()
                        .any(|((table, _), constraint)| {
                            table == &alter.id && constraint.kind == ConstraintKind::PrimaryKey
                        })
                    {
                        return Some(MutationResult::conflict(format!(
                            "relation '{}' already has a primary key",
                            alter.id
                        )));
                    }
                    for column in columns {
                        if let Some((tbl, existing_name)) =
                            self.not_null_constraint_for_column(&alter.id, column)
                            && self
                                .local
                                .constraints
                                .get(&(tbl, existing_name))
                                .is_some_and(|c| !c.validated)
                        {
                            return Some(MutationResult::conflict(format!(
                                "cannot create primary key on column \"{column}\" with unvalidated NOT NULL constraint"
                            )));
                        }
                    }
                }
                let name = constraint_name
                    .clone()
                    .or_else(|| using_index.as_ref().map(|index| index.name.clone()))
                    .unwrap_or_else(|| {
                        let primary = matches!(
                            &alter.action,
                            AlterTableActionMutation::AddPrimaryKeyConstraint { .. }
                        );
                        let name2 = (!primary).then(|| columns.join("_"));
                        self.next_generated_relation_name_avoiding(
                            &alter.id.schema,
                            &alter.id.name,
                            name2.as_deref(),
                            if primary { "pkey" } else { "key" },
                            &HashSet::new(),
                        )
                        .name
                    });
                if self
                    .local
                    .constraints
                    .contains_key(&(alter.id.clone(), name.clone()))
                {
                    return Some(MutationResult::conflict(format!(
                        "constraint '{}' already exists on relation '{}'",
                        name, alter.id
                    )));
                }
                if using_index.is_none()
                    && self.relation_namespace_object_is_present(&ObjectId::new(
                        &alter.id.schema,
                        &name,
                    ))
                {
                    return Some(MutationResult::conflict(format!(
                        "constraint index '{}.{}' already exists",
                        alter.id.schema, name
                    )));
                }
            }
            AlterTableActionMutation::AlterConstraint {
                name,
                deferrable,
                initially_deferred,
                enforced,
                inherit,
            } => {
                let Some(name) = name else {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                    return Some(MutationResult::Applied);
                };
                let Some(existing) = self
                    .local
                    .constraints
                    .get(&(alter.id.clone(), name.clone()))
                else {
                    return Some(MutationResult::conflict(format!(
                        "constraint '{}' does not exist on relation '{}'",
                        name, alter.id
                    )));
                };
                let check_enforced_allowed = existing.kind == ConstraintKind::Check
                    && self.pg_version().num().is_none_or(|v| v >= 190_000);
                if enforced.is_some()
                    && existing.kind != ConstraintKind::ForeignKey
                    && !check_enforced_allowed
                {
                    return Some(MutationResult::conflict(format!(
                        "cannot alter enforceability of constraint \"{}\" of relation \"{}\"",
                        name, alter.id
                    )));
                }
                if (deferrable.is_some() || initially_deferred.is_some())
                    && existing.kind != ConstraintKind::ForeignKey
                {
                    return Some(MutationResult::conflict(format!(
                        "constraint \"{}\" of relation \"{}\" is not a foreign key constraint",
                        name, alter.id
                    )));
                }
                if inherit.is_some()
                    && (self.pg_version().num().is_some_and(|v| v < 180_000)
                        || existing.kind != ConstraintKind::NotNull)
                {
                    return Some(MutationResult::conflict(format!(
                        "cannot alter inheritability of constraint \"{}\" of relation \"{}\"",
                        name, alter.id
                    )));
                }
                let has_unmodeled_attrs =
                    deferrable.is_some() || initially_deferred.is_some() || inherit.is_some();
                if let Some(target_enforced) = *enforced {
                    let key = (alter.id.clone(), name.clone());
                    let enforced_changed = target_enforced != existing.enforced;
                    if !enforced_changed && !has_unmodeled_attrs {
                        return Some(MutationResult::NoOp);
                    }
                    if enforced_changed {
                        self.snapshot_constraint(&alter.id, name);
                        if let Some(c) = self.local.constraints.get_mut(&key) {
                            c.enforced = target_enforced;
                            // Switching NOT ENFORCED -> ENFORCED validates the FK in PG 18;
                            // switching ENFORCED -> NOT ENFORCED marks it unvalidated.
                            c.validated = target_enforced;
                        }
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
                                if let Some(c) = self.local.constraints.get_mut(&(pid, child_name))
                                {
                                    c.enforced = target_enforced;
                                    c.validated = target_enforced;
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
                return Some(MutationResult::Applied);
            }
            _ => {}
        }
        None
    }

    /// Validates `nextval('seq')` sequence references and unknown function calls in `DEFAULT` expressions.
    pub(super) fn validate_default_expr_calls(
        &self,
        expr: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> Result<(), MutationResult> {
        use crate::_internal::analysis::expr_ir::ExprIr;
        match expr {
            ExprIr::ColumnRef(col) => Err(MutationResult::conflict(format!(
                "cannot use column reference \"{col}\" in DEFAULT expression"
            ))),
            ExprIr::Sentinel(s) if s.contains("subquery") => Err(MutationResult::conflict(
                "cannot use subquery in DEFAULT expression".to_string(),
            )),
            ExprIr::Literal(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => Ok(()),
            ExprIr::Cast { expr, .. } | ExprIr::UnaryOp { expr, .. } => {
                self.validate_default_expr_calls(expr)
            }
            ExprIr::BinaryOp { left, right, .. } => {
                self.validate_default_expr_calls(left)?;
                self.validate_default_expr_calls(right)
            }
            ExprIr::FunctionCall { name, args } => {
                for arg in args {
                    self.validate_default_expr_calls(arg)?;
                }
                let (schema_opt, bare_raw) = match name.rsplit_once('.') {
                    Some((s, n)) => (Some(s.trim().trim_matches('"')), n.trim().trim_matches('"')),
                    None => (None, name.trim().trim_matches('"')),
                };
                let bare = bare_raw.to_ascii_lowercase();
                if bare == "nextval"
                    && schema_opt.is_none_or(|s| s.eq_ignore_ascii_case("pg_catalog"))
                {
                    let seq_lit = args.first().and_then(|arg| match arg {
                        ExprIr::Literal(lit) => Some(lit.as_str()),
                        ExprIr::Cast { expr, .. } => match expr.as_ref() {
                            ExprIr::Literal(lit) => Some(lit.as_str()),
                            _ => None,
                        },
                        _ => None,
                    });
                    if let Some(lit) = seq_lit {
                        let raw_seq = lit.trim().trim_matches('\'').trim();
                        if !raw_seq.is_empty() {
                            let (seq_sch, seq_name) = match raw_seq.rsplit_once('.') {
                                Some((s, n)) => {
                                    (Some(s.trim().trim_matches('"')), n.trim().trim_matches('"'))
                                }
                                None => (None, raw_seq.trim_matches('"')),
                            };
                            let resolved_id = if let Some(s) = seq_sch {
                                ObjectId::new(s, seq_name)
                            } else {
                                self.local
                                    .search_path
                                    .iter()
                                    .filter_map(|e| e.name())
                                    .map(|s| ObjectId::new(s, seq_name))
                                    .find(|id| self.local.sequences.contains_key(id))
                                    .unwrap_or_else(|| {
                                        let fallback = self
                                            .local
                                            .search_path
                                            .iter()
                                            .filter_map(|e| e.name())
                                            .next()
                                            .unwrap_or("public");
                                        ObjectId::new(fallback, seq_name)
                                    })
                            };
                            if matches!(
                                self.sequence_lookup(&resolved_id),
                                ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone
                            ) {
                                return Err(MutationResult::conflict(format!(
                                    "relation \"{raw_seq}\" does not exist"
                                )));
                            }
                        }
                    }
                }
                let schema_routines_authoritative = match schema_opt {
                    Some(s) => {
                        s.eq_ignore_ascii_case("pg_catalog")
                            || self
                                .baseline_coverage
                                .has(crate::_internal::db::cache::CatalogFamily::Routines)
                                && self.baseline_coverage.schema_scope.covers(s)
                            || self.local.schemas.contains_key(s)
                    }
                    None => self
                        .baseline_coverage
                        .has(crate::_internal::db::cache::CatalogFamily::Routines),
                };
                if self.baseline_is_available()
                    && schema_routines_authoritative
                    && !bare.starts_with('<')
                {
                    let is_sql_special = matches!(
                        bare.as_str(),
                        "coalesce"
                            | "nullif"
                            | "greatest"
                            | "least"
                            | "current_timestamp"
                            | "current_date"
                            | "current_time"
                            | "localtime"
                            | "localtimestamp"
                            | "current_user"
                            | "session_user"
                            | "system_user"
                            | "user"
                            | "current_role"
                            | "current_catalog"
                            | "current_schema"
                            | "extract"
                            | "overlay"
                            | "position"
                            | "substring"
                            | "trim"
                            | "array"
                            | "row"
                            | "cast"
                            | "json"
                            | "json_object"
                            | "json_array"
                            | "json_scalar"
                            | "json_serialize"
                            | "json_value"
                            | "json_query"
                            | "json_exists"
                            | "xmlconcat"
                            | "xmlelement"
                            | "xmlforest"
                            | "xmlpi"
                            | "xmlroot"
                            | "xmlexists"
                            | "xmlparse"
                            | "xmlserialize"
                            | "gen_random_uuid"
                            | "uuidv4"
                            | "uuidv7"
                    );
                    let is_builtin = crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine_for_version(
                        &bare,
                        self.pg_version().num(),
                    );
                    let is_user_fn = self.local.functions.values().any(|overlay| {
                        let crate::_internal::model::function::FunctionOverlay::Present(func) =
                            overlay
                        else {
                            return false;
                        };
                        func.id
                            .name
                            .split('(')
                            .next()
                            .unwrap_or(func.id.name.as_str())
                            .eq_ignore_ascii_case(&bare)
                            && schema_opt.is_none_or(|s| func.id.schema.eq_ignore_ascii_case(s))
                    });
                    if !is_sql_special && !is_builtin && !is_user_fn {
                        return Err(MutationResult::conflict(format!(
                            "function {name}() does not exist"
                        )));
                    }
                }
                Ok(())
            }
        }
    }

    /// Validates partition attach/detach, inheritance edges, clustering, replica identity, and typed-table bindings.
    fn preflight_alter_table_hierarchy_and_table_action(
        &mut self,
        alter: &AlterTable,
    ) -> Option<MutationResult> {
        match &alter.action {
            AlterTableActionMutation::AttachPartition {
                child,
                strategy,
                bound,
            } => {
                if let Some(bound_str) = bound.as_deref()
                    && let Err(err) =
                        self.validate_partition_bound_for_parent(&alter.id, child, bound_str)
                {
                    return Some(err);
                }
                if let Err(result) = self.ensure_relation_target(
                    child,
                    |kind| kind.is_table_like(),
                    format!("partition child relation '{}' does not exist", child),
                    format!("partition child '{}' is not a table", child),
                ) {
                    return Some(result);
                }
                let Some(RelationOverlay::Present(parent)) = self.local.relations.get(&alter.id)
                else {
                    unreachable!("alter target presence established above")
                };
                let Some(partition_type) = &parent.partition_type else {
                    return Some(MutationResult::conflict(format!(
                        "partition parent '{}' is not partitioned",
                        alter.id
                    )));
                };
                if strategy
                    .as_deref()
                    .is_some_and(|strategy| !strategy.eq_ignore_ascii_case(partition_type))
                {
                    return Some(MutationResult::conflict(format!(
                        "partition strategy for '{}' does not match parent '{}' ({})",
                        child, alter.id, partition_type
                    )));
                }
                if self.local.graph.check_partition_cycle(&alter.id, child) {
                    return Some(MutationResult::conflict(format!(
                        "attaching partition '{}' to '{}' would create a partition cycle",
                        child, alter.id
                    )));
                }
                let existing_parent = self.local.graph.edges().iter().find_map(|edge| {
                    (matches!(
                        edge.kind,
                        DependencyKind::PartitionOf | DependencyKind::PartitionDetachPending
                    ) && edge.dependent == *child)
                        .then_some(edge.referenced.clone())
                });
                if let Some(existing_parent) = existing_parent {
                    return Some(MutationResult::conflict(format!(
                        "partition '{}' is already attached to '{}'",
                        child, existing_parent
                    )));
                }
                if let Some(RelationOverlay::Present(child_relation)) =
                    self.local.relations.get(child)
                    && let Some(identity_column) = child_relation.identity_columns.keys().min()
                {
                    return Some(MutationResult::conflict(format!(
                        "table '{}' being attached contains an identity column '{}'",
                        child, identity_column
                    )));
                }
                match self.partition_attachment_is_compatible(&alter.id, child) {
                    Ok(true) => {}
                    Ok(false) => {
                        // Missing catalog detail should lower confidence, not
                        // erase the attachment from the transition state. The
                        // taint keeps downstream findings conservative while
                        // the mutation retains the edge and bound.
                        self.taint(
                            EvidenceCode::CatalogCoverageIncomplete,
                            EvidenceScope::Chain,
                        );
                    }
                    Err(reason) => return Some(MutationResult::conflict(reason)),
                }
            }
            AlterTableActionMutation::DetachPartition { child, mode } => {
                if matches!(
                    mode,
                    crate::_internal::analysis::facts::DetachPartitionMode::Concurrently
                ) {
                    let mut has_fk_ref = false;
                    for edge in self
                        .local
                        .graph
                        .edges()
                        .iter()
                        .filter(|edge| edge.referenced == alter.id)
                    {
                        if matches!(edge.kind, DependencyKind::ForeignKey { .. })
                            && self.dependency_edge_is_current(edge)
                        {
                            has_fk_ref = true;
                        }
                        if matches!(edge.kind, DependencyKind::PartitionDetachPending) {
                            return Some(MutationResult::conflict(format!(
                                "parent '{}' already has a partition pending detach",
                                alter.id
                            )));
                        }
                        if matches!(edge.kind, DependencyKind::PartitionOf)
                            && let Some(RelationOverlay::Present(partition)) =
                                self.local.relations.get(&edge.dependent)
                            && partition
                                .partition_bound
                                .as_deref()
                                .is_some_and(|bound| bound.trim().eq_ignore_ascii_case("DEFAULT"))
                        {
                            return Some(MutationResult::conflict(format!(
                                "cannot detach concurrently from '{}' while it has a default partition",
                                alter.id
                            )));
                        }
                    }
                    if has_fk_ref {
                        self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Statement);
                    }
                }
                if let Err(result) = self.ensure_relation_target(
                    child,
                    |kind| kind.is_table_like(),
                    format!("partition child relation '{}' does not exist", child),
                    format!("partition child '{}' is not a table", child),
                ) {
                    return Some(result);
                }
                let expected_kind = match mode {
                    crate::_internal::analysis::facts::DetachPartitionMode::Finalize => {
                        DependencyKind::PartitionDetachPending
                    }
                    crate::_internal::analysis::facts::DetachPartitionMode::Immediate
                    | crate::_internal::analysis::facts::DetachPartitionMode::Concurrently => {
                        DependencyKind::PartitionOf
                    }
                };
                if !self.local.graph.edges().iter().any(|edge| {
                    edge.kind == expected_kind
                        && edge.dependent == *child
                        && edge.referenced == alter.id
                }) {
                    let action = match mode {
                        crate::_internal::analysis::facts::DetachPartitionMode::Finalize => {
                            "has no pending concurrent detach from"
                        }
                        _ => "is not attached to",
                    };
                    return Some(MutationResult::conflict(format!(
                        "partition '{}' {} parent '{}'",
                        child, action, alter.id
                    )));
                }
            }
            AlterTableActionMutation::MergePartitions { sources, target } => {
                if self.pg_version().num().is_some_and(|v| v <= 199_999) {
                    return Some(MutationResult::conflict(
                        "MERGE PARTITIONS is not supported in PostgreSQL 14-19".to_string(),
                    ));
                }
                if sources.len() < 2 {
                    return Some(MutationResult::conflict(
                        "at least two partitions are required to merge".to_string(),
                    ));
                }
                let mut seen_sources = HashSet::new();
                for src in sources {
                    if !seen_sources.insert(src.clone()) {
                        return Some(MutationResult::conflict(format!(
                            "partition '{}' is specified more than once",
                            src
                        )));
                    }
                    if let Err(result) = self.ensure_relation_target(
                        src,
                        |kind| *kind == RelationKind::Table,
                        format!("partition '{}' does not exist", src),
                        format!("relation '{}' is not a leaf partition table", src),
                    ) {
                        return Some(result);
                    }
                    let is_child = self.local.graph.edges().iter().any(|edge| {
                        self.dependency_edge_is_current(edge)
                            && matches!(edge.kind, DependencyKind::PartitionOf)
                            && edge.dependent == *src
                            && edge.referenced == alter.id
                    });
                    if !is_child {
                        return Some(MutationResult::conflict(format!(
                            "relation '{}' is not a partition of '{}'",
                            src, alter.id
                        )));
                    }
                    let is_subpartitioned = matches!(
                        self.local.relations.get(src),
                        Some(RelationOverlay::Present(r)) if r.partition_type.is_some()
                    ) || self.local.graph.edges().iter().any(|edge| {
                        self.dependency_edge_is_current(edge)
                            && matches!(edge.kind, DependencyKind::PartitionOf)
                            && edge.referenced == *src
                    });
                    if is_subpartitioned {
                        return Some(MutationResult::conflict(format!(
                            "cannot merge partitioned table '{}': source partition must be a leaf partition",
                            src
                        )));
                    }
                }
                let target_reuses_source = sources.iter().any(|s| s == target);
                if !target_reuses_source {
                    if let Err(err) = self.ensure_schema_target(&target.schema) {
                        return Some(err);
                    }
                    if self.relation_namespace_is_taken(target) {
                        return Some(MutationResult::conflict(format!(
                            "relation '{}' already exists",
                            target
                        )));
                    }
                }
                if let Err(err) = self.compute_merged_partition_bound(&alter.id, sources) {
                    return Some(err);
                }
            }
            AlterTableActionMutation::SplitPartition { source, targets } => {
                if self.pg_version().num().is_some_and(|v| v <= 199_999) {
                    return Some(MutationResult::conflict(
                        "SPLIT PARTITION is not supported in PostgreSQL 14-19".to_string(),
                    ));
                }
                if targets.len() < 2 {
                    return Some(MutationResult::conflict(
                        "at least two target partitions are required to split".to_string(),
                    ));
                }
                if let Err(result) = self.ensure_relation_target(
                    source,
                    |kind| *kind == RelationKind::Table,
                    format!("partition '{}' does not exist", source),
                    format!("relation '{}' is not a leaf partition table", source),
                ) {
                    return Some(result);
                }
                let is_child = self.local.graph.edges().iter().any(|edge| {
                    self.dependency_edge_is_current(edge)
                        && matches!(edge.kind, DependencyKind::PartitionOf)
                        && edge.dependent == *source
                        && edge.referenced == alter.id
                });
                if !is_child {
                    return Some(MutationResult::conflict(format!(
                        "relation '{}' is not a partition of '{}'",
                        source, alter.id
                    )));
                }
                let is_subpartitioned = matches!(
                    self.local.relations.get(source),
                    Some(RelationOverlay::Present(r)) if r.partition_type.is_some()
                ) || self.local.graph.edges().iter().any(|edge| {
                    self.dependency_edge_is_current(edge)
                        && matches!(edge.kind, DependencyKind::PartitionOf)
                        && edge.referenced == *source
                });
                if is_subpartitioned {
                    return Some(MutationResult::conflict(format!(
                        "cannot split partitioned table '{}': source partition must be a leaf partition",
                        source
                    )));
                }
                let mut seen_targets = HashSet::new();
                for t in targets {
                    if !seen_targets.insert(t.id.clone()) {
                        return Some(MutationResult::conflict(format!(
                            "target partition '{}' is specified more than once",
                            t.id
                        )));
                    }
                    if t.id != *source {
                        if let Err(err) = self.ensure_schema_target(&t.id.schema) {
                            return Some(err);
                        }
                        if self.relation_namespace_is_taken(&t.id) {
                            return Some(MutationResult::conflict(format!(
                                "relation '{}' already exists",
                                t.id
                            )));
                        }
                    }
                }
                if let Err(err) = self.validate_split_partition_bounds(&alter.id, source, targets) {
                    return Some(err);
                }
            }
            AlterTableActionMutation::InheritTable { parent }
            | AlterTableActionMutation::NoInheritTable { parent } => {
                if let Err(result) = self.ensure_relation_target(
                    parent,
                    |kind| kind.is_table_like(),
                    format!("inheritance parent relation '{}' does not exist", parent),
                    format!("inheritance parent '{}' is not a table", parent),
                ) {
                    return Some(result);
                }
                let has_edge = self.local.graph.edges().iter().any(|edge| {
                    matches!(edge.kind, DependencyKind::InheritanceOf)
                        && edge.dependent == alter.id
                        && edge.referenced == *parent
                });
                match &alter.action {
                    AlterTableActionMutation::InheritTable { .. } if has_edge => {
                        return Some(MutationResult::conflict(format!(
                            "relation '{}' already inherits from '{}'",
                            alter.id, parent
                        )));
                    }
                    AlterTableActionMutation::NoInheritTable { .. } if !has_edge => {
                        return Some(MutationResult::conflict(format!(
                            "relation '{}' does not inherit from '{}'",
                            alter.id, parent
                        )));
                    }
                    AlterTableActionMutation::InheritTable { .. }
                        if self.local.graph.check_inheritance_cycle(parent, &alter.id) =>
                    {
                        return Some(MutationResult::conflict(format!(
                            "inheriting '{}' into '{}' would create an inheritance cycle",
                            parent, alter.id
                        )));
                    }
                    AlterTableActionMutation::InheritTable { .. } => {
                        let Some(RelationOverlay::Present(parent_relation)) =
                            self.local.relations.get(parent)
                        else {
                            unreachable!("inheritance parent presence was checked above")
                        };
                        let Some(RelationOverlay::Present(child_relation)) =
                            self.local.relations.get(&alter.id)
                        else {
                            unreachable!("alter target presence was checked above")
                        };
                        if child_relation.partition_type.is_some()
                            || parent_relation.partition_type.is_some()
                            || self.is_partition_child(&alter.id)
                            || self.is_partition_child(parent)
                        {
                            return Some(MutationResult::conflict(format!(
                                "cannot use INHERIT with partitioned table or partition (\"{}\" / \"{}\")",
                                alter.id, parent
                            )));
                        }
                        for parent_column in &parent_relation.columns {
                            let Some(child_column) = child_relation.get_column(&parent_column.name)
                            else {
                                return Some(MutationResult::conflict(format!(
                                    "relation '{}' lacks inherited column '{}'",
                                    alter.id, parent_column.name
                                )));
                            };
                            let compatible_type = match (
                                parent_column.type_id.as_ref(),
                                child_column.type_id.as_ref(),
                                parent_column.data_type.as_deref(),
                                child_column.data_type.as_deref(),
                            ) {
                                (Some(left), Some(right), _, _) => left == right,
                                (_, _, Some(left), Some(right)) => {
                                    left.trim().eq_ignore_ascii_case(right.trim())
                                }
                                _ => false,
                            };
                            if !compatible_type
                                || (!parent_column.is_nullable && child_column.is_nullable)
                                || parent_relation.generated_columns.get(&parent_column.name)
                                    != child_relation.generated_columns.get(&parent_column.name)
                            {
                                return Some(MutationResult::conflict(format!(
                                    "column '{}.{}' is incompatible with inheritance parent '{}'",
                                    alter.id, parent_column.name, parent
                                )));
                            }
                        }
                        for parent_constraint in
                            self.local.constraints.values().filter(|constraint| {
                                constraint.table_id == *parent
                                    && matches!(constraint.kind, ConstraintKind::Check)
                            })
                        {
                            let Some(child_constraint) = self
                                .local
                                .constraints
                                .get(&(alter.id.clone(), parent_constraint.name.clone()))
                            else {
                                return Some(MutationResult::conflict(format!(
                                    "relation '{}' lacks inherited CHECK constraint '{}'",
                                    alter.id, parent_constraint.name
                                )));
                            };
                            let definitions_match = parent_constraint
                                .definition
                                .as_deref()
                                .zip(child_constraint.definition.as_deref())
                                .is_some_and(|(parent_definition, child_definition)| {
                                    Self::normalized_constraint_expression(parent_definition)
                                        == Self::normalized_constraint_expression(child_definition)
                                });
                            if !matches!(child_constraint.kind, ConstraintKind::Check)
                                || !definitions_match
                            {
                                return Some(MutationResult::conflict(format!(
                                    "CHECK constraint '{}' is incompatible with inheritance parent '{}'",
                                    parent_constraint.name, parent
                                )));
                            }
                        }
                    }
                    _ => {}
                }
            }
            AlterTableActionMutation::SetCluster { index: Some(index) } => {
                let owned = self.local.graph.edges().iter().any(|edge| {
                    matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                        && edge.dependent == *index
                        && edge.referenced == alter.id
                });
                if !owned {
                    return Some(MutationResult::conflict(format!(
                        "index '{}' does not belong to relation '{}'",
                        index, alter.id
                    )));
                }
            }
            AlterTableActionMutation::SetReplicaIdentity {
                option:
                    crate::_internal::analysis::mutations::ReplicaIdentityMutation::UsingIndex(index),
            } => {
                let Some(edge) = self.local.graph.edges().iter().find(|edge| {
                    edge.dependent == *index
                        && edge.referenced == alter.id
                        && matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                }) else {
                    return Some(MutationResult::conflict(format!(
                        "replica identity index '{}' does not belong to relation '{}'",
                        index, alter.id
                    )));
                };
                let DependencyKind::IndexOnRelation {
                    definition,
                    dependency_columns_known,
                    is_immediate,
                    eligibility_known,
                    ..
                } = &edge.kind
                else {
                    unreachable!("index edge was checked above");
                };
                if !*eligibility_known || !*dependency_columns_known {
                    return Some(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                }
                let all_keys_not_null = self
                    .local
                    .relations
                    .get(&alter.id)
                    .and_then(|overlay| match overlay {
                        RelationOverlay::Present(relation) => {
                            Some(definition.key_column_names().iter().all(|column| {
                                relation
                                    .columns
                                    .iter()
                                    .find(|candidate| candidate.name == *column)
                                    .is_some_and(|column| !column.is_nullable)
                            }))
                        }
                        RelationOverlay::Dropped => None,
                    })
                    .unwrap_or(false);
                if !definition.is_usable()
                    || !definition.unique
                    || definition.has_predicate()
                    || definition.has_expression_keys()
                    || !*is_immediate
                    || !all_keys_not_null
                {
                    return Some(MutationResult::conflict(format!(
                        "index '{}' is not eligible for replica identity on relation '{}'",
                        index, alter.id
                    )));
                }
            }
            AlterTableActionMutation::SetOfType {
                type_id: Some(type_id),
            } => {
                if self
                    .local
                    .relations
                    .get(&alter.id)
                    .and_then(|overlay| match overlay {
                        RelationOverlay::Present(relation) => relation.of_type.as_ref(),
                        RelationOverlay::Dropped => None,
                    })
                    .is_some()
                {
                    return Some(MutationResult::conflict(format!(
                        "relation '{}' is already a typed table",
                        alter.id
                    )));
                }
                let Some(crate::_internal::model::types::TypeOverlay::Present(
                    crate::_internal::model::types::TypeState {
                        kind: crate::_internal::model::types::TypeKind::Composite { fields },
                        ..
                    },
                )) = self.local.types.get(type_id)
                else {
                    return Some(MutationResult::conflict(format!(
                        "type '{}' is not an existing composite type",
                        type_id
                    )));
                };
                let Some(RelationOverlay::Present(relation)) = self.local.relations.get(&alter.id)
                else {
                    return Some(self.unresolved(EvidenceCode::UnknownObjectState));
                };
                let matches_layout = relation.columns.len() == fields.len()
                    && relation.columns.iter().zip(fields).all(|(column, field)| {
                        column.name == field.name
                            && column.data_type.as_deref().is_some_and(|data_type| {
                                data_type
                                    .trim()
                                    .eq_ignore_ascii_case(field.data_type.trim())
                            })
                    });
                if !matches_layout {
                    return Some(MutationResult::conflict(format!(
                        "relation '{}' does not match composite type '{}' column layout",
                        alter.id, type_id
                    )));
                }
            }
            AlterTableActionMutation::SetOfType { type_id: None } => {
                let typed = self
                    .local
                    .relations
                    .get(&alter.id)
                    .and_then(|overlay| match overlay {
                        RelationOverlay::Present(relation) => relation.of_type.as_ref(),
                        RelationOverlay::Dropped => None,
                    });
                if typed.is_none() {
                    return Some(MutationResult::conflict(format!(
                        "relation '{}' is not a typed table",
                        alter.id
                    )));
                }
            }
            _ => {}
        }
        None
    }

    /// Handles trigger enable/disable actions and validates foreign-key target relation, key, and type compatibility.
    fn preflight_alter_table_triggers_and_fk_target(
        &mut self,
        alter: &AlterTable,
    ) -> Result<Option<Vec<String>>, MutationResult> {
        let trigger_mode = match &alter.action {
            AlterTableActionMutation::DisableTrigger { trigger_name } => Some((
                trigger_name.as_deref(),
                crate::_internal::model::trigger::TriggerEnableMode::Disabled,
            )),
            AlterTableActionMutation::EnableTrigger { trigger_name } => Some((
                trigger_name.as_deref(),
                crate::_internal::model::trigger::TriggerEnableMode::Origin,
            )),
            AlterTableActionMutation::SetTriggerMode { trigger_name, mode } => {
                Some((trigger_name.as_deref(), *mode))
            }
            _ => None,
        };
        if let Some((trigger_name, enabled_mode)) = trigger_mode {
            let all = trigger_name.is_none_or(|name| {
                name.eq_ignore_ascii_case("all") || name.eq_ignore_ascii_case("user")
            });
            let trigger_ids: Vec<ObjectId> = self
                .local
                .triggers
                .iter()
                .filter_map(|(id, overlay)| {
                    let TriggerOverlay::Present(trigger) = overlay else {
                        return None;
                    };
                    (trigger.table_id == alter.id
                        && (all || trigger_name == Some(trigger.name.as_str())))
                    .then(|| id.clone())
                })
                .collect();
            if trigger_ids.is_empty() && !all {
                return Err(MutationResult::conflict(format!(
                    "trigger '{}' does not exist on relation '{}'",
                    trigger_name.unwrap_or_default(),
                    alter.id
                )));
            }
            for trigger_id in trigger_ids {
                self.snapshot_trigger(&trigger_id);
                if let Some(TriggerOverlay::Present(trigger)) =
                    self.local.triggers.get_mut(&trigger_id)
                {
                    trigger.enabled_mode = enabled_mode;
                }
            }
            return Err(MutationResult::Applied);
        }

        let mut effective_fk_target_columns: Option<Vec<String>> = None;
        if let AlterTableActionMutation::AddForeignKey {
            to_table,
            from_columns,
            to_columns,
            unsupported_period_action,
            ..
        } = &alter.action
        {
            if let Some(action) = unsupported_period_action {
                return Err(MutationResult::conflict(format!(
                    "unsupported {action} action for foreign key constraint using PERIOD"
                )));
            }
            if from_columns.is_empty() {
                return Err(MutationResult::conflict(format!(
                    "foreign key on relation '{}' has no source columns",
                    alter.id
                )));
            }
            if !to_columns.is_empty() && from_columns.len() != to_columns.len() {
                return Err(MutationResult::conflict(format!(
                    "foreign key on '{}' has {} source columns but {} referenced columns",
                    alter.id,
                    from_columns.len(),
                    to_columns.len()
                )));
            }
            let mut source_columns = HashSet::new();
            if let Some(column) = from_columns
                .iter()
                .find(|column| !source_columns.insert(column.as_str()))
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key on '{}' repeats source column '{}'",
                    alter.id, column
                )));
            }
            let mut target_columns = HashSet::new();
            if let Some(column) = to_columns
                .iter()
                .find(|column| !target_columns.insert(column.as_str()))
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key on '{}' repeats referenced column '{}'",
                    alter.id, column
                )));
            }
            if let Some(RelationOverlay::Present(child)) = self.local.relations.get(&alter.id) {
                if (!self.baseline_relation_is_known(&alter.id) || !child.columns.is_empty())
                    && let Some(column) =
                        from_columns.iter().find(|column| !child.has_column(column))
                {
                    return Err(MutationResult::conflict(format!(
                        "foreign key column '{}' does not exist on relation '{}'",
                        column, alter.id
                    )));
                }
                if let Some(column) = from_columns.iter().find(|column| {
                    child.generated_columns.get(*column).is_some_and(|g| {
                        g.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual
                    })
                }) {
                    return Err(MutationResult::conflict(format!(
                        "foreign key constraints on virtual generated columns are not supported (column \"{column}\")"
                    )));
                }
            }

            self.ensure_relation_target(
                to_table,
                |kind| *kind == RelationKind::Table,
                format!(
                    "foreign key references relation '{}' which does not exist",
                    to_table
                ),
                format!("foreign key references '{}' which is not a table", to_table),
            )?;
            let Some(RelationOverlay::Present(parent)) = self.local.relations.get(to_table) else {
                return Err(self.unresolved(EvidenceCode::UnknownObjectState));
            };
            let target_columns_known =
                !self.baseline_relation_is_known(to_table) || !parent.columns.is_empty();
            if target_columns_known
                && let Some(column) = to_columns.iter().find(|column| !parent.has_column(column))
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key references column '{}.{}' which does not exist",
                    to_table, column
                )));
            }
            let target_keys = self.unique_keys_for_relation(to_table);
            let mut fk_evidence_unknown = target_keys.is_none();
            let referenced_columns = if to_columns.is_empty() {
                let primary_keys: Vec<&Vec<String>> = target_keys
                    .as_ref()
                    .map(|keys| {
                        keys.iter()
                            .filter_map(|(columns, is_primary)| is_primary.then_some(columns))
                            .collect()
                    })
                    .unwrap_or_default();
                if target_keys.is_some() && primary_keys.len() != 1 {
                    return Err(MutationResult::conflict(format!(
                        "foreign key on '{}' omits referenced columns but target '{}' has no single primary key",
                        alter.id, to_table
                    )));
                }
                primary_keys.first().cloned().cloned().unwrap_or_default()
            } else {
                to_columns.clone()
            };
            if let Some(column) = referenced_columns.iter().find(|column| {
                parent.generated_columns.get(*column).is_some_and(|g| {
                    g.kind == crate::_internal::model::relation::GeneratedColumnKind::Virtual
                })
            }) {
                return Err(MutationResult::conflict(format!(
                    "foreign key constraints referencing virtual generated columns are not supported (column \"{column}\")"
                )));
            }
            effective_fk_target_columns = Some(referenced_columns.clone());
            if let Some(keys) = target_keys.as_ref()
                && !keys
                    .iter()
                    .any(|(columns, _)| columns == &referenced_columns)
            {
                return Err(MutationResult::conflict(format!(
                    "foreign key on '{}' references columns on '{}' that are not backed by a primary key or unique key",
                    alter.id, to_table
                )));
            }
            let Some(child) =
                self.local
                    .relations
                    .get(&alter.id)
                    .and_then(|overlay| match overlay {
                        RelationOverlay::Present(relation) => Some(relation.clone()),
                        RelationOverlay::Dropped => None,
                    })
            else {
                unreachable!("alter target presence established above");
            };
            let source_types: Vec<Option<(Option<ObjectId>, Option<String>)>> = from_columns
                .iter()
                .map(|column| {
                    child
                        .get_column(column)
                        .map(|state| (state.type_id.clone(), state.data_type.clone()))
                })
                .collect();
            let target_types: Vec<Option<(Option<ObjectId>, Option<String>)>> = referenced_columns
                .iter()
                .map(|column| {
                    parent
                        .get_column(column)
                        .map(|state| (state.type_id.clone(), state.data_type.clone()))
                })
                .collect();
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
                let family_of = |ty: &str| -> &'static str {
                    let canon = crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                        ty,
                        self.builtin_types(),
                    )
                    .render();
                    let base = self.unwrap_domain_to_base(canon);
                    let short = base
                        .strip_prefix("pg_catalog.")
                        .unwrap_or(&base)
                        .split('(')
                        .next()
                        .unwrap_or(&base)
                        .trim();
                    match short {
                        "int2" | "int4" | "int8" | "smallint" | "integer" | "bigint"
                        | "numeric" | "decimal" | "float4" | "float8" | "real"
                        | "double precision" => "numeric",
                        "text" | "varchar" | "bpchar" | "character varying" | "character"
                        | "char" | "name" => "string",
                        "bool" | "boolean" => "boolean",
                        "uuid" => "uuid",
                        "date" | "timestamp" | "timestamptz" => "datetime",
                        "time" | "timetz" => "time",
                        "bytea" => "bytea",
                        "json" | "jsonb" => "json",
                        "inet" | "cidr" => "net",
                        _ => "",
                    }
                };
                let incompatible = source_types.iter().zip(&target_types).any(|(s, t)| {
                    if let (Some((_, Some(st))), Some((_, Some(tt)))) = (s, t) {
                        let sf = family_of(st);
                        let tf = family_of(tt);
                        !sf.is_empty() && !tf.is_empty() && sf != tf
                    } else {
                        false
                    }
                });
                if incompatible {
                    return Err(MutationResult::conflict(format!(
                        "foreign key constraint on '{}' cannot be implemented: incompatible column types",
                        alter.id
                    )));
                }
                return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
            }
            if type_evidence_unknown {
                fk_evidence_unknown = true;
            }
            if fk_evidence_unknown {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
        }
        Ok(effective_fk_target_columns)
    }

    /// Resolves implicit backing sequences, column-owned sequences, and `USING INDEX` constraint eligibility.
    fn preflight_alter_table_sequences_and_using_index(
        &mut self,
        alter: &AlterTable,
    ) -> Result<(Option<ImplicitAddSequence>, Vec<ObjectId>), MutationResult> {
        let implicit_add = match &alter.action {
            AlterTableActionMutation::AddColumn {
                name,
                generation,
                identity_sequence,
                ..
            } => match generation {
                crate::_internal::analysis::facts::ColumnGeneration::Serial => Some((
                    self.next_implicit_sequence_id(&alter.id, name, &HashSet::new()),
                    name.clone(),
                    SequenceKind::SerialLike,
                    None,
                )),
                crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                | crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault => Some((
                    identity_sequence
                        .as_ref()
                        .and_then(|options| options.sequence_name.clone())
                        .unwrap_or_else(|| {
                            self.next_implicit_sequence_id(&alter.id, name, &HashSet::new())
                        }),
                    name.clone(),
                    SequenceKind::Identity,
                    identity_sequence.clone(),
                )),
                crate::_internal::analysis::facts::ColumnGeneration::Ordinary
                | crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored
                | crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual => None,
            },
            AlterTableActionMutation::AddIdentity {
                column,
                identity_sequence,
                ..
            } => {
                if let Some(explicit_id) = &identity_sequence.sequence_name
                    && explicit_id.schema != alter.id.schema
                {
                    return Err(MutationResult::conflict(
                        "sequence must be in the same schema as the table".to_string(),
                    ));
                }
                Some((
                    identity_sequence.sequence_name.clone().unwrap_or_else(|| {
                        self.next_implicit_sequence_id(&alter.id, column, &HashSet::new())
                    }),
                    column.clone(),
                    SequenceKind::Identity,
                    Some(identity_sequence.clone()),
                ))
            }
            _ => None,
        };
        if let Some((sequence_id, _, _, _)) = &implicit_add
            && self.relation_namespace_is_taken(sequence_id)
        {
            return Err(MutationResult::conflict(format!(
                "relation '{}' already exists",
                sequence_id
            )));
        }
        let owned_sequences_for_column: Vec<ObjectId> = match &alter.action {
            AlterTableActionMutation::DropColumn { name, .. }
            | AlterTableActionMutation::DropIdentity { column: name, .. }
            | AlterTableActionMutation::RenameColumn { from: name, .. } => self
                .local
                .sequences
                .iter()
                .filter_map(|(id, overlay)| match overlay {
                    SequenceOverlay::Present(sequence)
                        if sequence.owned_by.as_ref()
                            == Some(&(alter.id.clone(), name.clone())) =>
                    {
                        Some(id.clone())
                    }
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };

        let using_index = match &alter.action {
            AlterTableActionMutation::AddUniqueConstraint { using_index, .. }
            | AlterTableActionMutation::AddPrimaryKeyConstraint { using_index, .. } => {
                using_index.as_ref()
            }
            _ => None,
        };
        if let Some(index) = using_index {
            let Some(edge) = self
                .local
                .graph
                .edges()
                .iter()
                .find(|edge| {
                    matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                        && edge.dependent == *index
                })
                .cloned()
            else {
                return Err(MutationResult::conflict(format!(
                    "constraint references index '{}' which does not exist",
                    index
                )));
            };
            if edge.referenced != alter.id {
                return Err(MutationResult::conflict(format!(
                    "constraint index '{}' belongs to relation '{}', not '{}'",
                    index, edge.referenced, alter.id
                )));
            }
            if let DependencyKind::IndexOnRelation {
                definition,
                eligibility_known,
                ..
            } = &edge.kind
            {
                if !*eligibility_known {
                    return Err(self.unresolved(EvidenceCode::CatalogCoverageIncomplete));
                }
                let is_btree = definition
                    .method
                    .as_deref()
                    .is_some_and(|method| method.eq_ignore_ascii_case("btree"));
                // A non-plain key means an explicit opclass, collation or sort
                // order, which a constraint index may not carry.
                if !definition.is_usable()
                    || !definition.unique
                    || definition.has_predicate()
                    || definition.has_expression_keys()
                    || !definition
                        .keys
                        .iter()
                        .all(crate::_internal::model::index::IndexKey::is_plain)
                    || !is_btree
                {
                    return Err(MutationResult::conflict(format!(
                        "constraint index '{}' must be unique and non-partial, live/valid/ready, a btree with simple columns, and use the default definition",
                        index
                    )));
                }
            }

            let constraint_name = match &alter.action {
                AlterTableActionMutation::AddUniqueConstraint {
                    constraint_name, ..
                }
                | AlterTableActionMutation::AddPrimaryKeyConstraint {
                    constraint_name, ..
                } => constraint_name
                    .clone()
                    .unwrap_or_else(|| index.name.clone()),
                _ => unreachable!("using_index is only valid for key constraints"),
            };
            let adopted_index = ObjectId::new(index.schema.clone(), constraint_name);
            if adopted_index != *index && self.relation_namespace_object_is_present(&adopted_index)
            {
                return Err(MutationResult::conflict(format!(
                    "constraint index '{}' already exists",
                    adopted_index
                )));
            }
        }
        Ok((implicit_add, owned_sequences_for_column))
    }
}
