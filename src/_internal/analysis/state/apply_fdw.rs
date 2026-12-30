//! State transitions for foreign-data wrapper DDL:
//! `FOREIGN DATA WRAPPER`, `SERVER`, `USER MAPPING`, `FOREIGN TABLE`, and `IMPORT FOREIGN SCHEMA`.

use super::*;
use crate::_internal::analysis::facts::{
    AlterForeignDataWrapperActionFact, AlterForeignDataWrapperFact, AlterServerActionFact,
    AlterServerFact, AlterUserMappingFact, CreateForeignDataWrapperFact, CreateServerFact,
    CreateUserMappingFact, DropForeignDataWrapperFact, DropServerFact, DropUserMappingFact,
    ImportForeignSchemaFact, UserMappingRoleFact,
};
use crate::_internal::db::cache::{ForeignDataWrapperCache, ForeignServerCache};
use crate::_internal::model::relation::{RelationKind, RelationOverlay};

impl AnalysisState {
    fn resolve_fdw_support_routine(
        &mut self,
        qn: &crate::_internal::ast::identifiers::QualifiedName,
        is_handler: bool,
    ) -> Result<Option<ObjectId>, MutationResult> {
        let name = qn.name.resolve();
        let canonical_sig = if is_handler {
            format!("{name}()")
        } else {
            format!("{name}(text[],oid)")
        };
        let schema_filter = qn.schema.as_ref().map(|s| s.resolve());
        let search_schemas: Vec<String> = match &schema_filter {
            Some(s) => vec![s.clone()],
            None => self
                .local
                .search_path
                .iter()
                .filter_map(|e| e.name().map(str::to_string))
                .collect(),
        };
        let mut matched: Option<(ObjectId, String)> = None;
        'outer: for schema in &search_schemas {
            let mut schema_matches: Vec<(ObjectId, String)> = self
                .local
                .functions
                .iter()
                .filter_map(|(id, overlay)| {
                    let crate::_internal::model::function::FunctionOverlay::Present(f) = overlay
                    else {
                        return None;
                    };
                    if id.schema != *schema || f.bare_name() != name {
                        return None;
                    }
                    let sig_matches = if is_handler {
                        f.arg_types.is_empty()
                    } else {
                        f.arg_types.len() == 2
                            && f.arg_types[0].eq_ignore_ascii_case("text[]")
                            && f.arg_types[1].eq_ignore_ascii_case("oid")
                    };
                    (sig_matches || id.name == canonical_sig)
                        .then(|| (id.clone(), f.return_type.clone()))
                })
                .collect();
            schema_matches.sort_by(|a, b| a.0.cmp(&b.0));
            if let Some(found) = schema_matches.into_iter().next() {
                matched = Some(found);
                break 'outer;
            }
        }
        if let Some((found_id, return_type)) = matched {
            if is_handler {
                let ret = return_type.trim();
                if ret.is_empty() {
                    return Err(self.unresolved(EvidenceCode::UnknownObjectState));
                }
                let bare_ret = ret
                    .rsplit_once('.')
                    .map(|(_, t)| t.trim_matches('"'))
                    .unwrap_or_else(|| ret.trim_matches('"'));
                if !bare_ret.eq_ignore_ascii_case("fdw_handler") {
                    return Err(MutationResult::conflict(format!(
                        "function {} must return type fdw_handler",
                        qn.name.resolve()
                    )));
                }
            }
            return Ok(Some(found_id));
        }
        // Only reject missing routines when the routine catalog is authoritative for the searched schemas.
        let routines_authoritative = self
            .baseline_coverage
            .has(crate::_internal::db::cache::CatalogFamily::Routines);
        if routines_authoritative {
            let all_in_scope = search_schemas.iter().all(|s| {
                self.baseline_schemas
                    .as_ref()
                    .is_none_or(|scope| scope.contains(s))
            });
            if all_in_scope
                && !crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine(&name)
            {
                return Err(MutationResult::conflict(format!(
                    "function {} does not exist",
                    qn.name.resolve()
                )));
            }
        }
        let fallback_schema =
            schema_filter.unwrap_or_else(|| self.creation_schema().unwrap_or("public").to_string());
        Ok(Some(ObjectId::new(fallback_schema, canonical_sig)))
    }

    fn resolve_user_mapping_role_name(
        &mut self,
        role: &UserMappingRoleFact,
    ) -> Result<String, MutationResult> {
        match role {
            UserMappingRoleFact::Public => Ok("PUBLIC".to_string()),
            UserMappingRoleFact::Role(rf) => {
                self.validate_role_facts(std::slice::from_ref(rf))?;
                Ok(self
                    .role_fact_identity(rf)
                    .map(|(name, _)| name)
                    .unwrap_or_else(|| "current_user".to_string()))
            }
        }
    }

    /// Transitively drops `table_id` and every dependent relation, index, and routine in its cascade closure.
    pub(super) fn cascade_drop_relation_and_dependents(&mut self, table_id: &ObjectId) {
        let closure = self.get_cascade_closure(table_id);
        let dropped_rel_set: HashSet<ObjectId> =
            closure.dropped_relations.iter().cloned().collect();
        let dependent_routines: Vec<ObjectId> = self
            .local
            .graph
            .edges()
            .iter()
            .filter(|edge| {
                matches!(edge.kind, DependencyKind::RoutineUsesRelation { .. })
                    && dropped_rel_set.contains(&edge.referenced)
            })
            .map(|edge| edge.dependent.clone())
            .collect();
        self.snapshot_graph_full();
        for rel_id in closure.dropped_relations {
            self.snapshot_relation(&rel_id);
            self.local
                .relations
                .insert(rel_id.clone(), RelationOverlay::Dropped);
            self.local
                .graph
                .retain_edges(|edge| edge.dependent != rel_id && edge.referenced != rel_id);
        }
        for idx_id in closure.dropped_indexes {
            self.snapshot_relation(&idx_id);
            self.local
                .relations
                .insert(idx_id.clone(), RelationOverlay::Dropped);
            self.local
                .graph
                .retain_edges(|edge| edge.dependent != idx_id && edge.referenced != idx_id);
        }
        for routine_id in dependent_routines {
            self.snapshot_function(&routine_id);
            self.local.functions.insert(
                routine_id.clone(),
                crate::_internal::model::function::FunctionOverlay::Dropped,
            );
            self.local
                .graph
                .retain_edges(|edge| edge.dependent != routine_id && edge.referenced != routine_id);
        }
    }

    /// Cascade-drops all foreign tables and user mappings belonging to `server_name`, then removes the server.
    pub(super) fn cascade_drop_foreign_server(&mut self, server_name: &str) {
        let dependent_tables: Vec<ObjectId> = self
            .local
            .relations
            .iter()
            .filter_map(|(id, overlay)| match overlay {
                RelationOverlay::Present(rel)
                    if rel.kind == RelationKind::ForeignTable
                        && rel.foreign_server.as_deref() == Some(server_name) =>
                {
                    Some(id.clone())
                }
                _ => None,
            })
            .collect();
        for table_id in dependent_tables {
            self.cascade_drop_relation_and_dependents(&table_id);
        }
        let dependent_mappings: Vec<(String, String)> = self
            .local
            .user_mappings
            .iter()
            .filter(|(_, srv)| srv == server_name)
            .cloned()
            .collect();
        if !dependent_mappings.is_empty() {
            self.snapshot_user_mappings();
            for key in dependent_mappings {
                self.local.user_mappings.remove(&key);
            }
        }
        self.snapshot_foreign_servers();
        self.local.foreign_servers.remove(server_name);
    }

    /// Cascade-drops an FDW and every server, user mapping, and foreign table depending on it.
    pub(super) fn cascade_drop_foreign_data_wrapper(&mut self, fdw_name: &str) {
        let dependent_servers: Vec<String> = self
            .local
            .foreign_servers
            .values()
            .filter(|srv| srv.fdw_name == fdw_name)
            .map(|srv| srv.name.clone())
            .collect();
        for srv_name in dependent_servers {
            self.cascade_drop_foreign_server(&srv_name);
        }
        self.snapshot_foreign_data_wrappers();
        self.local.foreign_data_wrappers.remove(fdw_name);
    }

    pub(super) fn apply_create_foreign_data_wrapper(
        &mut self,
        fact: &CreateForeignDataWrapperFact,
    ) -> MutationResult {
        if self.local.foreign_data_wrappers.contains_key(&fact.name) {
            return MutationResult::conflict(format!(
                "foreign-data wrapper \"{}\" already exists",
                fact.name
            ));
        }
        let handler = match &fact.handler {
            Some(qn) => match self.resolve_fdw_support_routine(qn, true) {
                Ok(id) => id,
                Err(conflict) => return conflict,
            },
            None => None,
        };
        let validator = match &fact.validator {
            Some(qn) => match self.resolve_fdw_support_routine(qn, false) {
                Ok(id) => id,
                Err(conflict) => return conflict,
            },
            None => None,
        };
        self.snapshot_foreign_data_wrappers();
        self.local.foreign_data_wrappers.insert(
            fact.name.clone(),
            ForeignDataWrapperCache {
                name: fact.name.clone(),
                owner: self
                    .local
                    .current_role_known
                    .then(|| self.local.current_role.clone()),
                handler,
                validator,
                connection_handler: None,
            },
        );
        MutationResult::Applied
    }

    pub(super) fn apply_alter_foreign_data_wrapper(
        &mut self,
        fact: &AlterForeignDataWrapperFact,
    ) -> MutationResult {
        if !self.local.foreign_data_wrappers.contains_key(&fact.name) {
            if self.local.foreign_data_wrappers_authoritative {
                return MutationResult::conflict(format!(
                    "foreign-data wrapper \"{}\" does not exist",
                    fact.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        match &fact.action {
            AlterForeignDataWrapperActionFact::RenameTo(new_name) => {
                if new_name != &fact.name && self.local.foreign_data_wrappers.contains_key(new_name)
                {
                    return MutationResult::conflict(format!(
                        "foreign-data wrapper \"{new_name}\" already exists"
                    ));
                }
                self.snapshot_foreign_data_wrappers();
                if let Some(mut entry) = self.local.foreign_data_wrappers.remove(&fact.name) {
                    entry.name = new_name.clone();
                    self.local
                        .foreign_data_wrappers
                        .insert(new_name.clone(), entry);
                }
                if self
                    .local
                    .foreign_servers
                    .values()
                    .any(|srv| srv.fdw_name == fact.name)
                {
                    self.snapshot_foreign_servers();
                    for srv in self.local.foreign_servers.values_mut() {
                        if srv.fdw_name == fact.name {
                            srv.fdw_name = new_name.clone();
                        }
                    }
                }
            }
            AlterForeignDataWrapperActionFact::OwnerTo(owner) => {
                if let Err(res) = self.validate_role_facts(std::slice::from_ref(owner)) {
                    return res;
                }
                let owner_name = self.role_fact_identity(owner).map(|(n, _)| n);
                self.snapshot_foreign_data_wrappers();
                if let Some(entry) = self.local.foreign_data_wrappers.get_mut(&fact.name) {
                    entry.owner = owner_name;
                }
            }
            AlterForeignDataWrapperActionFact::Options { handler, validator } => {
                let resolved_handler = match handler {
                    Some(Some(qn)) => match self.resolve_fdw_support_routine(qn, true) {
                        Ok(id) => Some(id),
                        Err(conflict) => return conflict,
                    },
                    Some(None) => Some(None),
                    None => None,
                };
                let resolved_validator = match validator {
                    Some(Some(qn)) => match self.resolve_fdw_support_routine(qn, false) {
                        Ok(id) => Some(id),
                        Err(conflict) => return conflict,
                    },
                    Some(None) => Some(None),
                    None => None,
                };
                self.snapshot_foreign_data_wrappers();
                if let Some(entry) = self.local.foreign_data_wrappers.get_mut(&fact.name) {
                    if let Some(h) = resolved_handler {
                        entry.handler = h;
                    }
                    if let Some(v) = resolved_validator {
                        entry.validator = v;
                    }
                }
            }
        }
        MutationResult::Applied
    }

    pub(super) fn apply_drop_foreign_data_wrapper(
        &mut self,
        fact: &DropForeignDataWrapperFact,
    ) -> MutationResult {
        let mut present_names = Vec::new();
        for name in &fact.names {
            if !self.local.foreign_data_wrappers.contains_key(name) {
                if fact.if_exists {
                    continue;
                }
                if self.local.foreign_data_wrappers_authoritative {
                    return MutationResult::conflict(format!(
                        "foreign-data wrapper \"{name}\" does not exist"
                    ));
                }
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            if !fact.cascade
                && let Some(srv) = self
                    .local
                    .foreign_servers
                    .values()
                    .find(|srv| srv.fdw_name == *name)
            {
                return MutationResult::conflict(format!(
                    "cannot drop foreign-data wrapper \"{name}\" because server \"{}\" depends on it; use CASCADE",
                    srv.name
                ));
            }
            present_names.push(name.clone());
        }
        if present_names.is_empty() {
            return MutationResult::NoOp;
        }
        for name in present_names {
            self.cascade_drop_foreign_data_wrapper(&name);
        }
        MutationResult::Applied
    }

    pub(super) fn apply_create_server(&mut self, fact: &CreateServerFact) -> MutationResult {
        if self.local.foreign_servers.contains_key(&fact.name) {
            if fact.if_not_exists {
                return MutationResult::NoOp;
            }
            return MutationResult::conflict(format!("server \"{}\" already exists", fact.name));
        }
        if !self
            .local
            .foreign_data_wrappers
            .contains_key(&fact.fdw_name)
            && self.local.foreign_data_wrappers_authoritative
        {
            return MutationResult::conflict(format!(
                "foreign-data wrapper \"{}\" does not exist",
                fact.fdw_name
            ));
        }
        self.snapshot_foreign_servers();
        self.local.foreign_servers.insert(
            fact.name.clone(),
            ForeignServerCache {
                name: fact.name.clone(),
                fdw_name: fact.fdw_name.clone(),
                server_type: fact.server_type.clone(),
                server_version: fact.server_version.clone(),
                owner: self
                    .local
                    .current_role_known
                    .then(|| self.local.current_role.clone()),
            },
        );
        MutationResult::Applied
    }

    pub(super) fn apply_alter_server(&mut self, fact: &AlterServerFact) -> MutationResult {
        if !self.local.foreign_servers.contains_key(&fact.name) {
            if self.local.foreign_servers_authoritative {
                return MutationResult::conflict(format!(
                    "server \"{}\" does not exist",
                    fact.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        let mut current_name = fact.name.clone();
        for action in &fact.actions {
            match action {
                AlterServerActionFact::Version(ver) => {
                    self.snapshot_foreign_servers();
                    if let Some(srv) = self.local.foreign_servers.get_mut(&current_name) {
                        srv.server_version = ver.clone();
                    }
                }
                AlterServerActionFact::Options => {}
                AlterServerActionFact::OwnerTo(owner) => {
                    if let Err(res) = self.validate_role_facts(std::slice::from_ref(owner)) {
                        return res;
                    }
                    let owner_name = self.role_fact_identity(owner).map(|(n, _)| n);
                    self.snapshot_foreign_servers();
                    if let Some(srv) = self.local.foreign_servers.get_mut(&current_name) {
                        srv.owner = owner_name;
                    }
                }
                AlterServerActionFact::RenameTo(new_name) => {
                    if new_name != &current_name
                        && self.local.foreign_servers.contains_key(new_name)
                    {
                        return MutationResult::conflict(format!(
                            "server \"{new_name}\" already exists"
                        ));
                    }
                    self.snapshot_foreign_servers();
                    if let Some(mut srv) = self.local.foreign_servers.remove(&current_name) {
                        srv.name = new_name.clone();
                        self.local.foreign_servers.insert(new_name.clone(), srv);
                    }
                    let old_mappings: Vec<(String, String)> = self
                        .local
                        .user_mappings
                        .iter()
                        .filter(|(_, s)| s == &current_name)
                        .cloned()
                        .collect();
                    if !old_mappings.is_empty() {
                        self.snapshot_user_mappings();
                        for (role, old_srv) in old_mappings {
                            self.local.user_mappings.remove(&(role.clone(), old_srv));
                            self.local.user_mappings.insert((role, new_name.clone()));
                        }
                    }
                    let dep_tables: Vec<ObjectId> = self
                        .local
                        .relations
                        .iter()
                        .filter_map(|(id, overlay)| match overlay {
                            RelationOverlay::Present(rel)
                                if rel.foreign_server.as_deref() == Some(current_name.as_str()) =>
                            {
                                Some(id.clone())
                            }
                            _ => None,
                        })
                        .collect();
                    for tid in dep_tables {
                        self.snapshot_relation(&tid);
                        if let Some(RelationOverlay::Present(rel)) =
                            self.local.relations.get_mut(&tid)
                        {
                            rel.foreign_server = Some(new_name.clone());
                        }
                    }
                    current_name = new_name.clone();
                }
            }
        }
        MutationResult::Applied
    }

    pub(super) fn apply_drop_server(&mut self, fact: &DropServerFact) -> MutationResult {
        let mut present_names = Vec::new();
        for name in &fact.names {
            if !self.local.foreign_servers.contains_key(name) {
                if fact.if_exists {
                    continue;
                }
                if self.local.foreign_servers_authoritative {
                    return MutationResult::conflict(format!("server \"{name}\" does not exist"));
                }
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            if !fact.cascade {
                if let Some((role, _)) =
                    self.local.user_mappings.iter().find(|(_, srv)| srv == name)
                {
                    return MutationResult::conflict(format!(
                        "cannot drop server \"{name}\" because user mapping for \"{role}\" depends on it; use CASCADE"
                    ));
                }
                if let Some((rel_id, _)) = self.local.relations.iter().find(|(_, overlay)| {
                    matches!(
                        overlay,
                        RelationOverlay::Present(rel)
                            if rel.kind == RelationKind::ForeignTable
                                && rel.foreign_server.as_deref() == Some(name.as_str())
                    )
                }) {
                    return MutationResult::conflict(format!(
                        "cannot drop server \"{name}\" because foreign table '{}' depends on it; use CASCADE",
                        rel_id
                    ));
                }
                if self.baseline_schemas.is_some() {
                    return self.unresolved(EvidenceCode::CatalogCoverageIncomplete);
                }
            }
            present_names.push(name.clone());
        }
        if present_names.is_empty() {
            return MutationResult::NoOp;
        }
        for name in present_names {
            self.cascade_drop_foreign_server(&name);
        }
        MutationResult::Applied
    }

    pub(super) fn apply_create_user_mapping(
        &mut self,
        fact: &CreateUserMappingFact,
    ) -> MutationResult {
        if !self.local.foreign_servers.contains_key(&fact.server_name) {
            if self.local.foreign_servers_authoritative {
                return MutationResult::conflict(format!(
                    "server \"{}\" does not exist",
                    fact.server_name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        let role = match self.resolve_user_mapping_role_name(&fact.role) {
            Ok(r) => r,
            Err(conflict) => return conflict,
        };
        let key = (role.clone(), fact.server_name.clone());
        if self.local.user_mappings.contains(&key) {
            if fact.if_not_exists {
                return MutationResult::NoOp;
            }
            return MutationResult::conflict(format!(
                "user mapping \"{role}\" already exists for server \"{}\"",
                fact.server_name
            ));
        }
        self.snapshot_user_mappings();
        self.local.user_mappings.insert(key);
        MutationResult::Applied
    }

    pub(super) fn apply_alter_user_mapping(
        &mut self,
        fact: &AlterUserMappingFact,
    ) -> MutationResult {
        if !self.local.foreign_servers.contains_key(&fact.server_name)
            && self.local.foreign_servers_authoritative
        {
            return MutationResult::conflict(format!(
                "server \"{}\" does not exist",
                fact.server_name
            ));
        }
        let role = match self.resolve_user_mapping_role_name(&fact.role) {
            Ok(r) => r,
            Err(conflict) => return conflict,
        };
        let key = (role.clone(), fact.server_name.clone());
        if !self.local.user_mappings.contains(&key) {
            if self.local.user_mappings_authoritative {
                return MutationResult::conflict(format!(
                    "user mapping \"{role}\" does not exist for server \"{}\"",
                    fact.server_name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        MutationResult::Applied
    }

    pub(super) fn apply_drop_user_mapping(&mut self, fact: &DropUserMappingFact) -> MutationResult {
        if !self.local.foreign_servers.contains_key(&fact.server_name) {
            if fact.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.foreign_servers_authoritative {
                return MutationResult::conflict(format!(
                    "server \"{}\" does not exist",
                    fact.server_name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        let role = match self.resolve_user_mapping_role_name(&fact.role) {
            Ok(r) => r,
            Err(conflict) => return conflict,
        };
        let key = (role.clone(), fact.server_name.clone());
        if !self.local.user_mappings.contains(&key) {
            if fact.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.user_mappings_authoritative {
                return MutationResult::conflict(format!(
                    "user mapping \"{role}\" does not exist for server \"{}\"",
                    fact.server_name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        self.snapshot_user_mappings();
        self.local.user_mappings.remove(&key);
        MutationResult::Applied
    }

    pub(super) fn apply_create_foreign_table(
        &mut self,
        table: &crate::_internal::analysis::mutations::Mutation,
        server_name: &str,
    ) -> MutationResult {
        if !self.local.foreign_servers.contains_key(server_name)
            && self.local.foreign_servers_authoritative
        {
            return MutationResult::conflict(format!("server \"{server_name}\" does not exist"));
        }
        let target_id = match table {
            crate::_internal::analysis::mutations::Mutation::CreateTable(spec) => spec.id.clone(),
            _ => return self.unresolved(EvidenceCode::UnmodeledState),
        };
        let res = self.apply(table, None);
        if matches!(res, MutationResult::Applied)
            && let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(&target_id)
        {
            rel.kind = RelationKind::ForeignTable;
            rel.foreign_server = Some(server_name.to_string());
            rel.estimated_rows = None;
        }
        res
    }

    pub(super) fn apply_alter_foreign_table(
        &mut self,
        target: &ObjectId,
        if_exists: bool,
        has_unsupported_action: bool,
    ) -> MutationResult {
        match self.local.relations.get(target) {
            Some(RelationOverlay::Present(rel)) => {
                if rel.kind != RelationKind::ForeignTable {
                    return MutationResult::conflict(format!(
                        "\"{}\" is not a foreign table",
                        target.name
                    ));
                }
            }
            Some(RelationOverlay::Dropped) | None => {
                if if_exists {
                    return MutationResult::NoOp;
                }
                if self.relation_absence_is_authoritative(target) {
                    return MutationResult::conflict(format!(
                        "foreign table \"{}\" does not exist",
                        target.name
                    ));
                }
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }
        if has_unsupported_action {
            return self.unresolved(EvidenceCode::UnmodeledState);
        }
        MutationResult::Applied
    }

    pub(super) fn apply_drop_foreign_table(
        &mut self,
        targets: &[ObjectId],
        if_exists: bool,
        cascade: bool,
    ) -> MutationResult {
        let mut present = Vec::new();
        for id in targets {
            match self.local.relations.get(id) {
                Some(RelationOverlay::Present(rel)) => {
                    if rel.kind != RelationKind::ForeignTable {
                        return MutationResult::conflict(format!(
                            "\"{}\" is not a foreign table",
                            id.name
                        ));
                    }
                    present.push(id.clone());
                }
                Some(RelationOverlay::Dropped) | None => {
                    if if_exists {
                        continue;
                    }
                    if self.relation_absence_is_authoritative(id) {
                        return MutationResult::conflict(format!(
                            "foreign table \"{}\" does not exist",
                            id.name
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                }
            }
        }
        if present.is_empty() {
            return MutationResult::NoOp;
        }
        let target_set: HashSet<ObjectId> = present.iter().cloned().collect();
        for id in &present {
            if !cascade {
                let dependent = self
                    .local
                    .graph
                    .cascade_edges(id)
                    .into_iter()
                    .find(|edge| !target_set.contains(&edge.dependent));
                if let Some(edge) = dependent {
                    return MutationResult::conflict(format!(
                        "cannot drop foreign table '{}' because '{}' depends on it; use CASCADE",
                        id, edge.dependent
                    ));
                }
                let routine_dep = self.local.graph.edges().iter().find(|edge| {
                    matches!(edge.kind, DependencyKind::RoutineUsesRelation { .. })
                        && edge.referenced == *id
                        && !target_set.contains(&edge.dependent)
                });
                if let Some(edge) = routine_dep {
                    return MutationResult::conflict(format!(
                        "cannot drop foreign table '{}' because function '{}' depends on it; use CASCADE",
                        id, edge.dependent
                    ));
                }
            }
        }
        for id in present {
            if cascade {
                self.cascade_drop_relation_and_dependents(&id);
            } else {
                self.snapshot_relation(&id);
                self.local
                    .relations
                    .insert(id.clone(), RelationOverlay::Dropped);
                self.snapshot_graph_full();
                self.local
                    .graph
                    .retain_edges(|edge| edge.dependent != id && edge.referenced != id);
            }
        }
        MutationResult::Applied
    }

    pub(super) fn apply_import_foreign_schema(
        &mut self,
        fact: &ImportForeignSchemaFact,
    ) -> MutationResult {
        if !self.local.foreign_servers.contains_key(&fact.server_name)
            && self.local.foreign_servers_authoritative
        {
            return MutationResult::conflict(format!(
                "server \"{}\" does not exist",
                fact.server_name
            ));
        }
        if let Err(conflict) = self.ensure_schema_target(&fact.local_schema) {
            return conflict;
        }
        // The remote server's table list and column definitions cannot be known statically.
        self.unresolved(EvidenceCode::UnmodeledState)
    }
}
