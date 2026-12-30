//! State transitions for session and utility execution statements:
//! `COPY`, `CALL`, `EXPLAIN`, `PREPARE`, and `DEALLOCATE`.

use super::{AnalysisState, MutationResult, ObjectLookup};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::facts::DmlKind;
use crate::_internal::analysis::mutations::{
    CallMutation, CopyMutation, DeallocateMutation, ExplainMutation, PrepareMutation,
};
use crate::_internal::analysis::namespace::SearchPathEntry;
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::CatalogFamily;
use crate::_internal::model::function::{FunctionOverlay, ParameterMode, RoutineKind};
use crate::_internal::model::relation::{Persistence, RelationKind, RelationOverlay};
use std::collections::HashSet;

impl AnalysisState {
    pub(super) fn apply_copy(&mut self, copy: &CopyMutation) -> MutationResult {
        if let Some(on_error) = &copy.on_error {
            if !copy.is_from {
                return MutationResult::conflict(
                    "COPY ON_ERROR cannot be used with COPY TO".to_string(),
                );
            }
            let lower = on_error.to_ascii_lowercase();
            let set_null_allowed = self.pg_version().num().is_none_or(|v| v >= 190_000);
            if !matches!(lower.as_str(), "stop" | "ignore")
                && !(lower == "set_null" && set_null_allowed)
            {
                return MutationResult::conflict(format!(
                    "COPY ON_ERROR \"{on_error}\" not recognized"
                ));
            }
            if lower != "stop"
                && copy
                    .format
                    .as_deref()
                    .is_some_and(|fmt| fmt.eq_ignore_ascii_case("binary"))
            {
                return MutationResult::conflict(
                    "only ON_ERROR STOP is allowed in BINARY mode".to_string(),
                );
            }
        }
        if copy
            .format
            .as_deref()
            .is_some_and(|fmt| fmt.eq_ignore_ascii_case("json"))
        {
            if self.pg_version().num().is_some_and(|v| v < 190_000) {
                return MutationResult::conflict(
                    "COPY FORMAT json requires PostgreSQL 19 or later".to_string(),
                );
            }
            if copy.is_from {
                return MutationResult::conflict(
                    "COPY FORMAT json is only supported with COPY TO".to_string(),
                );
            }
        }
        if copy.force_array {
            if self.pg_version().num().is_some_and(|v| v < 190_000) {
                return MutationResult::conflict(
                    "COPY FORCE_ARRAY requires PostgreSQL 19 or later".to_string(),
                );
            }
            if copy.is_from
                || !copy
                    .format
                    .as_deref()
                    .is_some_and(|fmt| fmt.eq_ignore_ascii_case("json"))
            {
                return MutationResult::conflict(
                    "COPY FORCE_ARRAY is only allowed with COPY TO in JSON format".to_string(),
                );
            }
        }
        if let Some(header) = &copy.header {
            let trimmed = header.trim().to_ascii_lowercase();
            let is_bool_or_match = matches!(
                trimmed.as_str(),
                "true"
                    | "false"
                    | "on"
                    | "off"
                    | "yes"
                    | "no"
                    | "t"
                    | "f"
                    | "y"
                    | "n"
                    | "1"
                    | "0"
                    | "match"
            );
            if !is_bool_or_match && let Ok(n) = trimmed.parse::<i64>() {
                if n < 0 {
                    return MutationResult::conflict(format!(
                        "HEADER requires a non-negative integer, got {header}"
                    ));
                }
                if self.pg_version().num().is_some_and(|v| v < 190_000) {
                    return MutationResult::conflict(
                        "integer COPY HEADER requires PostgreSQL 19 or later".to_string(),
                    );
                }
            }
        }
        if copy.is_from
            && !copy.where_system_columns.is_empty()
            && self.pg_version().num().is_some_and(|v| v >= 190_000)
        {
            return MutationResult::conflict(format!(
                "system column \"{}\" is not supported in COPY FROM WHERE condition",
                copy.where_system_columns[0]
            ));
        }
        if let Some(reject_limit) = &copy.reject_limit {
            if !copy.is_from {
                return MutationResult::conflict(
                    "COPY REJECT_LIMIT cannot be used with COPY TO".to_string(),
                );
            }
            // PostgreSQL 19 COPY documents REJECT_LIMIT strictly with ON_ERROR = ignore.
            let on_error_allows_limit = copy
                .on_error
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("ignore"));
            if !on_error_allows_limit {
                return MutationResult::conflict(
                    "COPY REJECT_LIMIT requires ON_ERROR to be set to IGNORE".to_string(),
                );
            }
            let valid_limit = reject_limit
                .trim()
                .parse::<i64>()
                .ok()
                .is_some_and(|n| n > 0);
            if !valid_limit {
                return MutationResult::conflict(format!(
                    "REJECT_LIMIT ({reject_limit}) must be greater than zero"
                ));
            }
        }
        if copy.is_query {
            if copy.is_from {
                return MutationResult::conflict("COPY FROM cannot have a query".to_string());
            }
            if copy.has_where {
                return MutationResult::conflict(
                    "WHERE clause is not supported with COPY TO".to_string(),
                );
            }
            return MutationResult::NoOp;
        }

        if copy.has_where && !copy.is_from {
            return MutationResult::conflict(
                "WHERE clause is not supported with COPY TO".to_string(),
            );
        }

        let Some(target_id) = &copy.target_id else {
            return MutationResult::NoOp;
        };

        match self.relation_lookup(target_id, |_| true) {
            ObjectLookup::Present => {}
            ObjectLookup::WrongKind => {
                let dir = if copy.is_from { "to" } else { "from" };
                if self.sequence_is_present(target_id) {
                    return MutationResult::conflict(format!(
                        "cannot copy {dir} sequence \"{target_id}\""
                    ));
                }
                return MutationResult::conflict(format!(
                    "cannot copy {dir} relation \"{target_id}\""
                ));
            }
            ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                return MutationResult::conflict(format!(
                    "relation \"{target_id}\" does not exist"
                ));
            }
            ObjectLookup::Unknown => {
                if copy.is_from {
                    self.record_dml_activity(target_id, target_id.schema == "pg_temp");
                    self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
                }
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }

        let Some(RelationOverlay::Present(rel)) = self.local.relations.get(target_id).cloned()
        else {
            if copy.is_from {
                self.record_dml_activity(target_id, target_id.schema == "pg_temp");
                self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        };

        if copy.is_from {
            match rel.kind {
                RelationKind::View => {
                    if !self.has_view_dml_trigger(target_id, &rel, DmlKind::Insert) {
                        return MutationResult::conflict(format!(
                            "cannot copy to view \"{target_id}\""
                        ));
                    }
                }
                RelationKind::MaterializedView => {
                    return MutationResult::conflict(format!(
                        "cannot copy to materialized view \"{target_id}\""
                    ));
                }
                RelationKind::ForeignTable if copy.freeze => {
                    return MutationResult::conflict(format!(
                        "cannot perform COPY FREEZE on foreign table \"{target_id}\""
                    ));
                }
                _ => {}
            }
        } else {
            if rel.kind == RelationKind::View {
                return MutationResult::conflict(format!("cannot copy from view \"{target_id}\""));
            }
            if rel.partition_type.is_some() && self.pg_version().num().is_some_and(|v| v < 190_000)
            {
                return MutationResult::conflict(format!(
                    "cannot copy from partitioned table \"{target_id}\""
                ));
            }
        }

        let mut seen_cols = HashSet::new();
        for col_name in &copy.columns {
            if !seen_cols.insert(col_name.as_str()) {
                return MutationResult::conflict(format!(
                    "column \"{col_name}\" specified more than once"
                ));
            }
            let Some(col_state) = rel.columns.iter().find(|c| c.name == *col_name) else {
                if rel.columns_complete {
                    return MutationResult::conflict(format!(
                        "column \"{col_name}\" of relation \"{target_id}\" does not exist"
                    ));
                }
                continue;
            };
            if copy.is_from
                && (rel.generated_columns.contains_key(col_name)
                    || col_state.generated == Some(true))
            {
                return MutationResult::conflict(format!(
                    "column \"{col_name}\" is a generated column"
                ));
            }
        }

        if copy.is_from {
            let needs_row_update = rel.estimated_rows == Some(0);
            let needs_stats_invalidation = rel.generation == 0 && !rel.column_stats.is_empty();
            if needs_row_update || needs_stats_invalidation {
                self.snapshot_relation(target_id);
                if let Some(RelationOverlay::Present(target_rel)) =
                    self.local.relations.get_mut(target_id)
                {
                    if needs_row_update {
                        target_rel.estimated_rows = if target_rel.generation > 0 {
                            Some(1)
                        } else {
                            None
                        };
                    }
                    if needs_stats_invalidation {
                        target_rel.column_stats.clear();
                    }
                }
            }
            let is_temp_or_new = target_id.schema == "pg_temp"
                || rel.persistence == Persistence::Temporary
                || rel.generation > 0;
            self.record_dml_activity(target_id, is_temp_or_new);
            self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
            MutationResult::Applied
        } else {
            MutationResult::NoOp
        }
    }

    pub(super) fn apply_call(&mut self, call: &CallMutation) -> MutationResult {
        let candidate_schemas: Vec<String> = if let Some(schema) = &call.schema {
            vec![schema.clone()]
        } else {
            let mut schemas = Vec::new();
            for entry in &self.local.search_path {
                if let SearchPathEntry::Schema(s) = entry
                    && !schemas.contains(s)
                {
                    schemas.push(s.clone());
                }
            }
            schemas
        };

        let mut found_wrong_kind_schema: Option<String> = None;
        let mut earlier_non_proc_sigs: Vec<(Vec<String>, String)> = Vec::new();

        for schema in &candidate_schemas {
            let mut schema_procs: Vec<Vec<String>> = Vec::new();
            let mut schema_non_procs: Vec<Vec<String>> = Vec::new();

            for (fn_id, overlay) in &self.local.functions {
                if fn_id.schema != *schema {
                    continue;
                }
                let bare = fn_id
                    .name
                    .split_once('(')
                    .map(|(n, _)| n)
                    .unwrap_or(fn_id.name.as_str());
                if bare != call.name {
                    continue;
                }
                let fn_state = match overlay {
                    FunctionOverlay::Present(state) => state,
                    FunctionOverlay::Dropped => continue,
                };
                let has_variadic = fn_state
                    .parameters
                    .iter()
                    .any(|p| p.mode == ParameterMode::Variadic);
                let callable_param_count = fn_state
                    .parameters
                    .iter()
                    .filter(|p| p.mode != ParameterMode::Table)
                    .count();
                let max_args = callable_param_count.max(fn_state.arg_types.len());
                let min_args = max_args.saturating_sub(fn_state.default_count as usize);
                let arity_ok =
                    call.arg_count >= min_args && (has_variadic || call.arg_count <= max_args);
                if !arity_ok {
                    continue;
                }
                let sig: Vec<String> = fn_state.signature_arg_identities();
                if fn_state.routine_kind == RoutineKind::Procedure {
                    schema_procs.push(sig);
                } else {
                    schema_non_procs.push(sig);
                }
            }

            // PostgreSQL search_path resolution masks a later routine with the exact same
            // argument signature as an earlier function/aggregate/window routine.
            let unmasked_proc = schema_procs.iter().any(|proc_sig| {
                !earlier_non_proc_sigs
                    .iter()
                    .any(|(non_proc_sig, _)| non_proc_sig == proc_sig)
            });
            if unmasked_proc {
                self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
                return MutationResult::Applied;
            }
            if !schema_non_procs.is_empty() && found_wrong_kind_schema.is_none() {
                found_wrong_kind_schema = Some(schema.clone());
            }
            for sig in schema_non_procs {
                earlier_non_proc_sigs.push((sig, schema.clone()));
            }
        }

        let authoritative = if let Some(schema) = &call.schema {
            let probe = ObjectId::new(schema, &call.name);
            self.baseline_covers_family_object(&probe, CatalogFamily::Routines)
        } else {
            let has_unresolved = self
                .local
                .search_path
                .iter()
                .any(|e| matches!(e, SearchPathEntry::Unresolved { .. }));
            !has_unresolved
                && !candidate_schemas.is_empty()
                && candidate_schemas.iter().all(|schema| {
                    let probe = ObjectId::new(schema, &call.name);
                    self.baseline_covers_family_object(&probe, CatalogFamily::Routines)
                })
        };

        if authoritative {
            if let Some(schema) = found_wrong_kind_schema {
                return MutationResult::conflict(format!(
                    "\"{schema}.{}\" is not a procedure",
                    call.name
                ));
            }
            let display = match &call.schema {
                Some(s) => format!("{s}.{}", call.name),
                None => call.name.clone(),
            };
            return MutationResult::conflict(format!("procedure \"{display}\" does not exist"));
        }

        self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        self.unresolved(EvidenceCode::UnknownObjectState)
    }

    pub(super) fn apply_explain(&mut self, _explain: &ExplainMutation) -> MutationResult {
        MutationResult::NoOp
    }

    pub(super) fn apply_prepare(&mut self, prepare: &PrepareMutation) -> MutationResult {
        if self.local.prepared_statements.contains(&prepare.name) {
            return MutationResult::conflict(format!(
                "prepared statement \"{}\" already exists",
                prepare.name
            ));
        }
        if !prepare.body.is_empty() {
            // Validate the prepared body against a clone so parse/analyze errors fail PREPARE
            // without executing DML or mutating live catalog/row state.
            let mut probe = self.clone();
            probe.local.prepare_validation_only = true;
            for body_mutation in &prepare.body {
                if let MutationResult::Conflict(msg) = probe.apply(body_mutation, None) {
                    return MutationResult::Conflict(msg);
                }
            }
        }
        for rel_id in &prepare.query_relations {
            if rel_id.schema == "information_schema" {
                continue;
            }
            if (rel_id.schema == "pg_catalog" || rel_id.inferred_schema)
                && crate::_internal::model::builtin_routine::is_pg_catalog_relation_name_for_version(
                    &rel_id.name,
                    self.pg_version().num(),
                )
            {
                continue;
            }
            match self.relation_lookup(rel_id, |_| true) {
                ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                    return MutationResult::conflict(format!(
                        "relation '{}' does not exist",
                        rel_id
                    ));
                }
                ObjectLookup::Present | ObjectLookup::WrongKind | ObjectLookup::Unknown => {}
            }
        }
        const PG_SYSTEM_COLUMNS: &[&str] = &["ctid", "xmin", "xmax", "cmin", "cmax", "tableoid"];
        for col_dep in &prepare.query_columns {
            if let Some(col_name) = &col_dep.column {
                let target = self.local.graph.resolve_rename(&col_dep.relation);
                if self.relation_columns_complete(target)
                    && let Some(RelationOverlay::Present(rel)) = self.local.relations.get(target)
                    && !rel.columns.is_empty()
                    && !PG_SYSTEM_COLUMNS.contains(&col_name.as_str())
                    && !rel.has_column(col_name)
                {
                    return MutationResult::conflict(format!(
                        "column '{}.{}' does not exist",
                        target, col_name
                    ));
                }
            }
        }
        // PostgreSQL prepared statements are session-scoped and survive transaction ROLLBACK.
        self.local.prepared_statements.insert(prepare.name.clone());
        MutationResult::Applied
    }

    pub(super) fn apply_deallocate(&mut self, deallocate: &DeallocateMutation) -> MutationResult {
        match &deallocate.name {
            None => {
                self.local.prepared_statements.clear();
                MutationResult::Applied
            }
            Some(name) => {
                if self.local.prepared_statements.remove(name) {
                    MutationResult::Applied
                } else {
                    MutationResult::conflict(format!(
                        "prepared statement \"{name}\" does not exist"
                    ))
                }
            }
        }
    }

    pub(super) fn apply_repack(
        &mut self,
        table_id: Option<&ObjectId>,
        concurrently: bool,
        using_index: Option<&ObjectId>,
        invalid_option: Option<&str>,
    ) -> MutationResult {
        if self.pg_version().num().is_some_and(|v| v < 190_000) {
            return MutationResult::conflict("REPACK requires PostgreSQL 19 or later".to_string());
        }
        if let Some(opt) = invalid_option {
            return MutationResult::conflict(format!("unrecognized REPACK option \"{opt}\""));
        }
        if concurrently && self.in_transaction() {
            return MutationResult::Conflict(super::ConflictKind::ConcurrentInTransaction);
        }
        if table_id.is_none() {
            if concurrently {
                return MutationResult::conflict(
                    "REPACK (CONCURRENTLY) requires a table name".to_string(),
                );
            }
            if self.in_transaction() {
                return MutationResult::conflict(
                    "REPACK without a table name cannot run inside a transaction block".to_string(),
                );
            }
        }
        if let Some(id) = table_id {
            use crate::_internal::model::relation::{Persistence, RelationKind};
            match self.relation_lookup(id, |kind| {
                matches!(kind, RelationKind::Table | RelationKind::MaterializedView)
            }) {
                ObjectLookup::Present => {}
                ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                    return MutationResult::conflict(format!("relation \"{id}\" does not exist"));
                }
                ObjectLookup::WrongKind => {
                    return MutationResult::conflict(format!("cannot repack relation \"{id}\""));
                }
                ObjectLookup::Unknown => {
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                }
            }
            if let Some(RelationOverlay::Present(rel)) = self.local.relations.get(id) {
                let is_partitioned = rel.partition_type.is_some();
                if is_partitioned && self.in_transaction() {
                    return MutationResult::conflict(format!(
                        "REPACK on partitioned table \"{id}\" cannot run inside a transaction block"
                    ));
                }
                if concurrently {
                    if rel.kind == RelationKind::MaterializedView {
                        return MutationResult::conflict(format!(
                            "REPACK (CONCURRENTLY) cannot be used on materialized view \"{id}\""
                        ));
                    }
                    if is_partitioned {
                        return MutationResult::conflict(format!(
                            "REPACK (CONCURRENTLY) cannot be used on partitioned table \"{id}\""
                        ));
                    }
                    if rel.persistence == Persistence::Unlogged {
                        return MutationResult::conflict(format!(
                            "REPACK (CONCURRENTLY) cannot be used on unlogged table \"{id}\""
                        ));
                    }
                }
            }
            if let Some(idx_id) = using_index {
                let idx_target = if idx_id.schema == id.schema {
                    idx_id.clone()
                } else {
                    ObjectId::new(&id.schema, &idx_id.name)
                };
                if matches!(
                    self.index_lookup(&idx_target),
                    ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone
                ) {
                    return MutationResult::conflict(format!(
                        "index \"{}\" for table \"{id}\" does not exist",
                        idx_target.name
                    ));
                }
            }
        }
        MutationResult::NoOp
    }

    pub(super) fn apply_wait(&mut self) -> MutationResult {
        if self.pg_version().num().is_some_and(|v| v < 190_000) {
            return MutationResult::conflict(
                "WAIT FOR LSN requires PostgreSQL 19 or later".to_string(),
            );
        }
        MutationResult::NoOp
    }
}
