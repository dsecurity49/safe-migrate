//! State transitions for operators, operator families, and operator classes.

use crate::_internal::analysis::facts::{
    AlterOperatorActionFact, AlterOperatorClassActionFact, AlterOperatorClassFact,
    AlterOperatorFact, AlterOperatorFamilyActionFact, AlterOperatorFamilyFact,
    CreateOperatorClassFact, CreateOperatorFact, CreateOperatorFamilyFact, DropOperatorClassFact,
    DropOperatorFact, DropOperatorFamilyFact,
};
use crate::_internal::analysis::state::{AnalysisState, EvidenceCode, MutationResult};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::{OperatorCache, OpfamilyCache};
use crate::_internal::model::index::ResolvedName;
use crate::_internal::model::opclass::OpclassEntry;
impl AnalysisState {
    pub(in crate::_internal::analysis::state) fn apply_create_operator(
        &mut self,
        fact: &CreateOperatorFact,
    ) -> MutationResult {
        let id = self.resolve_extensibility_object_id(&fact.name);
        if let Err(conflict) = self.ensure_schema_target(&id.schema) {
            return conflict;
        }
        let left = Self::normalize_op_arg_type(fact.left_type.as_deref());
        let right = Self::normalize_op_arg_type(fact.right_type.as_deref());
        let key = (
            id.schema.clone(),
            id.name.clone(),
            left.clone(),
            right.clone(),
        );
        if self.local.operators.contains_key(&key) {
            return MutationResult::conflict(format!(
                "operator {}.{} already exists",
                id.schema, id.name
            ));
        }
        let procedure = if let Some(qn) = fact.procedure.as_ref() {
            let pid = self.resolve_extensibility_object_id(qn);
            let mut norm_args = Vec::new();
            if let Some(ref l) = left {
                norm_args.push(
                    crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                        l,
                        self.builtin_types(),
                    )
                    .render(),
                );
            }
            if let Some(ref r) = right {
                norm_args.push(
                    crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                        r,
                        self.builtin_types(),
                    )
                    .render(),
                );
            }
            let mut proc_id = ObjectId::new(
                pid.schema.clone(),
                format!("{}({})", pid.name, norm_args.join(",")),
            );
            let is_builtin = qn
                .schema
                .as_ref()
                .map(|s| s.resolve())
                .as_deref()
                .is_none_or(|s| s == "pg_catalog")
                && crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine_for_version(
                    &pid.name,
                    self.pg_version().num(),
                );
            let mut found_local = matches!(
                self.local.functions.get(&proc_id),
                Some(crate::_internal::model::function::FunctionOverlay::Present(
                    _
                ))
            );
            if !found_local && qn.schema.is_none() {
                for entry in self.routine_search_path() {
                    if let Some(sch) = entry.searched_schema() {
                        let candidate = ObjectId::new(sch, proc_id.name.clone());
                        if matches!(
                            self.local.functions.get(&candidate),
                            Some(crate::_internal::model::function::FunctionOverlay::Present(
                                _
                            ))
                        ) {
                            proc_id = candidate;
                            found_local = true;
                            break;
                        }
                    }
                }
            }
            if !found_local && !is_builtin {
                let provable = match qn.schema.as_ref().map(|s| s.resolve()) {
                    Some(ref schema) => self.routine_catalog_authoritative_for_schema(schema),
                    None => {
                        let path = self.routine_search_path();
                        !path.is_empty()
                            && path.iter().all(|entry| match entry.searched_schema() {
                                Some("pg_catalog") => true,
                                Some(schema) => {
                                    self.routine_catalog_authoritative_for_schema(schema)
                                }
                                None => false,
                            })
                    }
                };
                if provable {
                    return MutationResult::conflict(format!(
                        "function {}({}) does not exist",
                        pid.name,
                        norm_args.join(", ")
                    ));
                }
            }
            Some(proc_id)
        } else {
            None
        };
        self.snapshot_operators();
        self.local.operators.insert(
            key,
            OperatorCache {
                schema: id.schema,
                name: id.name,
                left_type: left,
                right_type: right,
                owner: Some(self.local.current_role.clone()),
                procedure,
            },
        );
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_alter_operator(
        &mut self,
        fact: &AlterOperatorFact,
    ) -> MutationResult {
        let Some(key) = self.lookup_operator_key(&fact.sig) else {
            if self.local.operators_authoritative {
                return MutationResult::conflict(format!(
                    "operator {} does not exist",
                    fact.sig.name.name.resolve()
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        };
        match &fact.action {
            AlterOperatorActionFact::OwnerTo(role) => {
                if let Err(res) = self.validate_role_facts(std::slice::from_ref(role)) {
                    return res;
                }
                let owner = self
                    .role_fact_identity(role)
                    .map(|(n, _)| n)
                    .unwrap_or_else(|| self.local.current_role.clone());
                self.snapshot_operators();
                if let Some(entry) = self.local.operators.get_mut(&key) {
                    entry.owner = Some(owner);
                }
            }
            AlterOperatorActionFact::SetSchema(new_schema) => {
                if let Err(conflict) = self.ensure_schema_target(new_schema) {
                    return conflict;
                }
                let new_key = (
                    new_schema.clone(),
                    key.1.clone(),
                    key.2.clone(),
                    key.3.clone(),
                );
                if self.local.operators.contains_key(&new_key) {
                    return MutationResult::conflict(format!(
                        "operator {}.{} already exists",
                        new_schema, key.1
                    ));
                }
                self.snapshot_operators();
                if let Some(mut entry) = self.local.operators.remove(&key) {
                    entry.schema = new_schema.clone();
                    self.local.operators.insert(new_key.clone(), entry);
                }
                // Update view-to-operator dependency keys.
                let needs_dep_update = self
                    .local
                    .view_operator_deps
                    .values()
                    .any(|ops| ops.contains(&key));
                if needs_dep_update {
                    self.snapshot_view_operator_deps();
                    for ops in self.local.view_operator_deps.values_mut() {
                        for op in ops.iter_mut() {
                            if *op == key {
                                *op = new_key.clone();
                            }
                        }
                    }
                }
            }
            AlterOperatorActionFact::SetOptions => {}
        }
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_drop_operator(
        &mut self,
        fact: &DropOperatorFact,
    ) -> MutationResult {
        let mut present = Vec::new();
        for sig in &fact.sigs {
            match self.lookup_operator_key(sig) {
                Some(key) => present.push(key),
                None => {
                    if fact.if_exists {
                        continue;
                    }
                    if self.local.operators_authoritative {
                        return MutationResult::conflict(format!(
                            "operator {} does not exist",
                            sig.name.name.resolve()
                        ));
                    }
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                }
            }
        }
        if present.is_empty() {
            return MutationResult::NoOp;
        }
        // Check view-to-operator dependencies before dropping.
        for key in &present {
            let dependent_views: Vec<ObjectId> = self
                .local
                .view_operator_deps
                .iter()
                .filter_map(|(view_id, ops)| {
                    let is_present = matches!(
                        self.local.relations.get(view_id),
                        Some(crate::_internal::model::relation::RelationOverlay::Present(
                            _
                        ))
                    );
                    if is_present && ops.contains(key) {
                        Some(view_id.clone())
                    } else {
                        None
                    }
                })
                .collect();
            if !dependent_views.is_empty() && !fact.cascade {
                return MutationResult::conflict(format!(
                    "cannot drop operator {}.{} because view {} depends on it; use CASCADE",
                    key.0, key.1, dependent_views[0]
                ));
            }
        }
        for key in present {
            if fact.cascade {
                let dependent_views: Vec<ObjectId> = self
                    .local
                    .view_operator_deps
                    .iter()
                    .filter_map(|(view_id, ops)| {
                        if ops.contains(&key) {
                            Some(view_id.clone())
                        } else {
                            None
                        }
                    })
                    .collect();
                for view_id in dependent_views {
                    self.cascade_drop_relation_and_dependents(&view_id);
                }
                self.snapshot_view_operator_deps();
                for ops in self.local.view_operator_deps.values_mut() {
                    ops.retain(|op| op != &key);
                }
                self.local
                    .view_operator_deps
                    .retain(|_, ops| !ops.is_empty());
            }
            self.snapshot_operators();
            self.local.operators.remove(&key);
        }
        MutationResult::Applied
    }

    // ── Operator Families & Operator Classes ──────────────────────────────

    pub(in crate::_internal::analysis::state) fn apply_create_operator_family(
        &mut self,
        fact: &CreateOperatorFamilyFact,
    ) -> MutationResult {
        let id = self.resolve_extensibility_object_id(&fact.name);
        if let Err(conflict) = self.ensure_schema_target(&id.schema) {
            return conflict;
        }
        if self.local.access_methods_authoritative
            && !self.local.access_methods.contains_key(&fact.method)
        {
            return MutationResult::conflict(format!(
                "access method \"{}\" does not exist",
                fact.method
            ));
        }
        let key = (id.schema.clone(), id.name.clone(), fact.method.clone());
        if self.local.opfamilies.contains_key(&key) {
            return MutationResult::conflict(format!(
                "operator family \"{}\" for access method \"{}\" already exists",
                id.name, fact.method
            ));
        }
        self.snapshot_opfamilies();
        self.local.opfamilies.insert(
            key,
            OpfamilyCache {
                schema: id.schema,
                name: id.name,
                method: fact.method.clone(),
                owner: Some(self.local.current_role.clone()),
            },
        );
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_alter_operator_family(
        &mut self,
        fact: &AlterOperatorFamilyFact,
    ) -> MutationResult {
        let id = self.lookup_opfamily_id(&fact.name, &fact.method);
        let key = (id.schema.clone(), id.name.clone(), fact.method.clone());
        if !self.local.opfamilies.contains_key(&key) {
            if self.local.opfamilies_authoritative {
                return MutationResult::conflict(format!(
                    "operator family \"{}\" for access method \"{}\" does not exist",
                    id.name, fact.method
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        match &fact.action {
            AlterOperatorFamilyActionFact::AddMembers
            | AlterOperatorFamilyActionFact::DropMembers => {}
            AlterOperatorFamilyActionFact::RenameTo(new_name) => {
                let new_key = (id.schema.clone(), new_name.clone(), fact.method.clone());
                if self.local.opfamilies.contains_key(&new_key) {
                    return MutationResult::conflict(format!(
                        "operator family \"{new_name}\" for access method \"{}\" already exists",
                        fact.method
                    ));
                }
                self.snapshot_opfamilies();
                if let Some(mut entry) = self.local.opfamilies.remove(&key) {
                    entry.name = new_name.clone();
                    self.local.opfamilies.insert(new_key, entry);
                }
                if self
                    .local
                    .opclasses
                    .has_in_family(&id.schema, &id.name, &fact.method)
                {
                    self.snapshot_opclasses();
                    self.local.opclasses = self.local.opclasses.remap_family(
                        &id.schema,
                        &id.name,
                        &id.schema,
                        new_name,
                        &fact.method,
                    );
                }
            }
            AlterOperatorFamilyActionFact::OwnerTo(role) => {
                if let Err(res) = self.validate_role_facts(std::slice::from_ref(role)) {
                    return res;
                }
                let owner = self
                    .role_fact_identity(role)
                    .map(|(n, _)| n)
                    .unwrap_or_else(|| self.local.current_role.clone());
                self.snapshot_opfamilies();
                if let Some(entry) = self.local.opfamilies.get_mut(&key) {
                    entry.owner = Some(owner);
                }
            }
            AlterOperatorFamilyActionFact::SetSchema(new_schema) => {
                if let Err(conflict) = self.ensure_schema_target(new_schema) {
                    return conflict;
                }
                let new_key = (new_schema.clone(), id.name.clone(), fact.method.clone());
                if self.local.opfamilies.contains_key(&new_key) {
                    return MutationResult::conflict(format!(
                        "operator family \"{}\" for access method \"{}\" already exists in schema \"{new_schema}\"",
                        id.name, fact.method
                    ));
                }
                self.snapshot_opfamilies();
                if let Some(mut entry) = self.local.opfamilies.remove(&key) {
                    entry.schema = new_schema.clone();
                    self.local.opfamilies.insert(new_key, entry);
                }
                if self
                    .local
                    .opclasses
                    .has_in_family(&id.schema, &id.name, &fact.method)
                {
                    self.snapshot_opclasses();
                    self.local.opclasses = self.local.opclasses.remap_family(
                        &id.schema,
                        &id.name,
                        new_schema,
                        &id.name,
                        &fact.method,
                    );
                }
            }
        }
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_drop_operator_family(
        &mut self,
        fact: &DropOperatorFamilyFact,
    ) -> MutationResult {
        let id = self.lookup_opfamily_id(&fact.name, &fact.method);
        let key = (id.schema.clone(), id.name.clone(), fact.method.clone());
        if !self.local.opfamilies.contains_key(&key) {
            if fact.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.opfamilies_authoritative {
                return MutationResult::conflict(format!(
                    "operator family \"{}\" for access method \"{}\" does not exist",
                    id.name, fact.method
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        if let Some(result) = self.extension_member_drop_conflict(
            crate::_internal::model::extension::ExtensionMemberKind::Unmodeled(
                "operator family".to_string(),
            ),
            &id,
            "operator family",
        ) {
            return result;
        }
        if self.local.extensions.values().any(|overlay| {
            matches!(
                overlay,
                crate::_internal::model::extension::ExtensionOverlay::Present(ext)
                    if ext.members.iter().any(|m| {
                        m.kind
                            == crate::_internal::model::extension::ExtensionMemberKind::Unmodeled(
                                "pg_opfamily".to_string(),
                            )
                    })
            )
        }) {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                crate::_internal::analysis::evidence::EvidenceScope::Chain,
            );
        }
        let has_classes = self
            .local
            .opclasses
            .has_in_family(&id.schema, &id.name, &fact.method);
        if has_classes && !fact.cascade {
            return MutationResult::conflict(format!(
                "cannot drop operator family \"{}\" because operator classes depend on it; use CASCADE",
                id.name
            ));
        }
        if has_classes {
            self.snapshot_opclasses();
            self.local.opclasses =
                self.local
                    .opclasses
                    .drop_by_family(&id.schema, &id.name, &fact.method);
        }
        self.snapshot_opfamilies();
        self.local.opfamilies.remove(&key);
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_create_operator_class(
        &mut self,
        fact: &CreateOperatorClassFact,
    ) -> MutationResult {
        let id = self.resolve_extensibility_object_id(&fact.name);
        if let Err(conflict) = self.ensure_schema_target(&id.schema) {
            return conflict;
        }
        if self.local.access_methods_authoritative
            && !self.local.access_methods.contains_key(&fact.method)
        {
            return MutationResult::conflict(format!(
                "access method \"{}\" does not exist",
                fact.method
            ));
        }
        let family_id = match &fact.family {
            Some(f) => {
                let fid = self.resolve_extensibility_object_id(f);
                let fkey = (fid.schema.clone(), fid.name.clone(), fact.method.clone());
                if self.local.opfamilies_authoritative && !self.local.opfamilies.contains_key(&fkey)
                {
                    return MutationResult::conflict(format!(
                        "operator family \"{}\" for access method \"{}\" does not exist",
                        fid.name, fact.method
                    ));
                }
                fid
            }
            None => {
                // PostgreSQL implicitly creates an opfamily with the same name if absent.
                let fkey = (id.schema.clone(), id.name.clone(), fact.method.clone());
                if !self.local.opfamilies.contains_key(&fkey) {
                    self.snapshot_opfamilies();
                    self.local.opfamilies.insert(
                        fkey,
                        OpfamilyCache {
                            schema: id.schema.clone(),
                            name: id.name.clone(),
                            method: fact.method.clone(),
                            owner: Some(self.local.current_role.clone()),
                        },
                    );
                }
                id.clone()
            }
        };
        if self.local.opclasses.has(&id.schema, &id.name, &fact.method) {
            return MutationResult::conflict(format!(
                "operator class \"{}\" for access method \"{}\" already exists",
                id.name, fact.method
            ));
        }
        self.snapshot_opclasses();
        self.local.opclasses = self.local.opclasses.insert_one(OpclassEntry {
            name: id.name,
            namespace: id.schema,
            family: ResolvedName {
                schema: family_id.schema,
                name: family_id.name,
            },
            intype: fact.data_type.to_ascii_lowercase(),
            aliases: Vec::new(),
            method: fact.method.clone(),
            is_default: fact.is_default,
        });
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_alter_operator_class(
        &mut self,
        fact: &AlterOperatorClassFact,
    ) -> MutationResult {
        let id = self.lookup_opclass_id(&fact.name, &fact.method);
        if !self.local.opclasses.has(&id.schema, &id.name, &fact.method) {
            if self.local.opclasses_authoritative {
                return MutationResult::conflict(format!(
                    "operator class \"{}\" for access method \"{}\" does not exist",
                    id.name, fact.method
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        match &fact.action {
            AlterOperatorClassActionFact::RenameTo(new_name) => {
                if self.local.opclasses.has(&id.schema, new_name, &fact.method) {
                    return MutationResult::conflict(format!(
                        "operator class \"{new_name}\" for access method \"{}\" already exists",
                        fact.method
                    ));
                }
                let updated =
                    self.local
                        .opclasses
                        .rename_one(&id.schema, &id.name, new_name, &fact.method);
                self.snapshot_opclasses();
                self.local.opclasses = updated;
            }
            AlterOperatorClassActionFact::OwnerTo(role) => {
                if let Err(res) = self.validate_role_facts(std::slice::from_ref(role)) {
                    return res;
                }
            }
            AlterOperatorClassActionFact::SetSchema(new_schema) => {
                if let Err(conflict) = self.ensure_schema_target(new_schema) {
                    return conflict;
                }
                if self.local.opclasses.has(new_schema, &id.name, &fact.method) {
                    return MutationResult::conflict(format!(
                        "operator class \"{}\" for access method \"{}\" already exists in schema \"{new_schema}\"",
                        id.name, fact.method
                    ));
                }
                let updated =
                    self.local
                        .opclasses
                        .move_one(&id.schema, &id.name, new_schema, &fact.method);
                self.snapshot_opclasses();
                self.local.opclasses = updated;
            }
        }
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_drop_operator_class(
        &mut self,
        fact: &DropOperatorClassFact,
    ) -> MutationResult {
        let id = self.lookup_opclass_id(&fact.name, &fact.method);
        if !self.local.opclasses.has(&id.schema, &id.name, &fact.method) {
            if fact.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.opclasses_authoritative {
                return MutationResult::conflict(format!(
                    "operator class \"{}\" for access method \"{}\" does not exist",
                    id.name, fact.method
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        if let Some(result) = self.extension_member_drop_conflict(
            crate::_internal::model::extension::ExtensionMemberKind::Unmodeled(
                "operator class".to_string(),
            ),
            &id,
            "operator class",
        ) {
            return result;
        }
        if self.local.extensions.values().any(|overlay| {
            matches!(
                overlay,
                crate::_internal::model::extension::ExtensionOverlay::Present(ext)
                    if ext.members.iter().any(|m| {
                        m.kind
                            == crate::_internal::model::extension::ExtensionMemberKind::Unmodeled(
                                "pg_opclass".to_string(),
                            )
                    })
            )
        }) {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                crate::_internal::analysis::evidence::EvidenceScope::Chain,
            );
        }
        let updated = self
            .local
            .opclasses
            .drop_one(&id.schema, &id.name, &fact.method);
        self.snapshot_opclasses();
        self.local.opclasses = updated;
        MutationResult::Applied
    }

    // ── Collations ────────────────────────────────────────────────────────
}
